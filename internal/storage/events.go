package storage

import (
	"database/sql"
	"errors"
	"fmt"

	"github.com/mi66mc/murm-relay/internal/protocol"
)

// AdmitResult describes the atomic outcome of POST /events storage.
type AdmitResult struct {
	ID            string
	AlreadyStored bool
	RetainUntil   *int64
	AdmissionSeq  int64
}

// LookupServable checks whether an event ID is currently stored AND servable
// (not past max_retention_seconds) without evaluating admission policy.
func (s *Store) LookupServable(id string) (bool, *int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.nowFn().Unix()

	var retainUntil sql.NullInt64
	err := s.db.QueryRow(`
		SELECT retain_until
		FROM events
		WHERE id = ?
		  AND (max_retain_until IS NULL OR max_retain_until > ?)
	`, id, now).Scan(&retainUntil)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil, nil
	}
	if err != nil {
		return false, nil, err
	}
	var ptr *int64
	if retainUntil.Valid {
		v := retainUntil.Int64
		ptr = &v
	}
	return true, ptr, nil
}

// GetEvent fetches a locally servable event's canonical JSON and retain_until.
func (s *Store) GetEvent(id string) ([]byte, *int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.nowFn().Unix()

	var raw []byte
	var retainUntil sql.NullInt64
	err := s.db.QueryRow(`
		SELECT raw_json, retain_until
		FROM events
		WHERE id = ?
		  AND (max_retain_until IS NULL OR max_retain_until > ?)
	`, id, now).Scan(&raw, &retainUntil)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, ErrNotFound
	}
	if err != nil {
		return nil, nil, err
	}
	var ptr *int64
	if retainUntil.Valid {
		v := retainUntil.Int64
		ptr = &v
	}
	return raw, ptr, nil
}

// AdmitEvent atomically stores a verified event, records admission order, and
// updates 3-state publication_states (reclaiming orphan tombstones before
// rejecting under budget pressure).
func (s *Store) AdmitEvent(ev *protocol.Event, pubMeta *protocol.PublicationMeta, policy protocol.KindPolicy) (*AdmitResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.nowFn().Unix()
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	// Evict any expired events and expired orphan tombstones first.
	if err := s.sweepTx(tx, now); err != nil {
		return nil, err
	}

	// Re-check servable duplicate inside the transaction.
	var existingRetain sql.NullInt64
	var existingSeq int64
	err = tx.QueryRow(`
		SELECT admission_seq, retain_until
		FROM events
		WHERE id = ?
		  AND (max_retain_until IS NULL OR max_retain_until > ?)
	`, ev.ID, now).Scan(&existingSeq, &existingRetain)
	if err == nil {
		var ptr *int64
		if existingRetain.Valid {
			v := existingRetain.Int64
			ptr = &v
		}
		return &AdmitResult{
			ID:            ev.ID,
			AlreadyStored: true,
			RetainUntil:   ptr,
			AdmissionSeq:  existingSeq,
		}, nil
	} else if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}

	// Enforce storage byte budget before acknowledging.
	if s.maxStorageBytes > 0 {
		var usedBytes int64
		if err := tx.QueryRow(`SELECT COALESCE(SUM(size_bytes), 0) FROM events`).Scan(&usedBytes); err != nil {
			return nil, err
		}
		if usedBytes+int64(len(ev.Canonical)) > s.maxStorageBytes {
			return nil, ErrStorageFull
		}
	}

	var retainUntil *int64
	var retainVal any
	if policy.RetentionSeconds != nil {
		v := now + *policy.RetentionSeconds
		retainUntil = &v
		retainVal = v
	}
	var maxRetainVal any
	if policy.MaxRetentionSeconds != nil {
		maxRetainVal = now + *policy.MaxRetentionSeconds
	}

	var pubVal, revVal, statusVal any
	if pubMeta != nil {
		pubVal = pubMeta.Publication
		revVal = pubMeta.Revision
		statusVal = pubMeta.Status
	}

	// If this is a publication, check/update publication_states before committing.
	if pubMeta != nil {
		if err := s.ensurePublicationSlotTx(tx, ev.Signer, ev.Kind, pubMeta.Publication); err != nil {
			return nil, err
		}
	}

	res, err := tx.Exec(`
		INSERT INTO events (
			id, signer, kind, created_at, admitted_at,
			retain_until, max_retain_until,
			publication, revision, status,
			raw_json, size_bytes
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, ev.ID, ev.Signer, ev.Kind, ev.CreatedAt, now,
		retainVal, maxRetainVal,
		pubVal, revVal, statusVal,
		ev.Canonical, len(ev.Canonical))
	if err != nil {
		return nil, fmt.Errorf("insert event: %w", err)
	}
	seq, err := res.LastInsertId()
	if err != nil {
		return nil, err
	}

	if pubMeta != nil {
		if err := s.upsertPublicationStateTx(tx, ev, pubMeta, now); err != nil {
			return nil, err
		}
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}

	return &AdmitResult{
		ID:            ev.ID,
		AlreadyStored: false,
		RetainUntil:   retainUntil,
		AdmissionSeq:  seq,
	}, nil
}

// SweepExpired runs expiration of past-max_retention_seconds events, updates
// affected publication_states (Active -> Protected Tombstone -> Orphan Tombstone),
// and garbage-collects expired orphan tombstones.
func (s *Store) SweepExpired() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.nowFn().Unix()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := s.sweepTx(tx, now); err != nil {
		return err
	}
	return tx.Commit()
}

type pubKey struct {
	signer      string
	kind        int64
	publication string
}

func (s *Store) sweepTx(tx *sql.Tx, now int64) error {
	// 1. Identify publications affected by expiring events.
	rows, err := tx.Query(`
		SELECT DISTINCT signer, kind, publication
		FROM events
		WHERE max_retain_until IS NOT NULL
		  AND max_retain_until <= ?
		  AND publication IS NOT NULL
	`, now)
	if err != nil {
		return err
	}
	var affected []pubKey
	for rows.Next() {
		var k pubKey
		if err := rows.Scan(&k.signer, &k.kind, &k.publication); err != nil {
			_ = rows.Close()
			return err
		}
		affected = append(affected, k)
	}
	if err := rows.Close(); err != nil {
		return err
	}

	// 2. Delete expired events.
	if _, err := tx.Exec(`
		DELETE FROM events
		WHERE max_retain_until IS NOT NULL AND max_retain_until <= ?
	`, now); err != nil {
		return err
	}

	// 3. Recompute 3-state fields for each affected publication.
	for _, pk := range affected {
		var winID string
		var existingTombExp sql.NullInt64
		err := tx.QueryRow(`
			SELECT win_id, tombstone_expires_at
			FROM publication_states
			WHERE signer = ? AND kind = ? AND publication = ?
		`, pk.signer, pk.kind, pk.publication).Scan(&winID, &existingTombExp)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return err
		}

		var winExists int
		if err := tx.QueryRow(`SELECT COUNT(1) FROM events WHERE id = ?`, winID).Scan(&winExists); err != nil {
			return err
		}
		var lowerCount int
		if err := tx.QueryRow(`
			SELECT COUNT(1) FROM events
			WHERE signer = ? AND kind = ? AND publication = ? AND id != ?
		`, pk.signer, pk.kind, pk.publication, winID).Scan(&lowerCount); err != nil {
			return err
		}

		var tombExp any
		if winExists == 0 && lowerCount == 0 {
			// Transition to Orphan Tombstone (no revisions servable locally).
			if existingTombExp.Valid {
				tombExp = existingTombExp.Int64
			} else {
				tombExp = now + s.publicationTombstoneSeconds
			}
		}

		if _, err := tx.Exec(`
			UPDATE publication_states
			SET win_servable = ?, lower_retained_count = ?, tombstone_expires_at = ?, updated_at = ?
			WHERE signer = ? AND kind = ? AND publication = ?
		`, winExists, lowerCount, tombExp, now, pk.signer, pk.kind, pk.publication); err != nil {
			return err
		}
	}

	// 4. Garbage-collect expired orphan tombstones.
	if _, err := tx.Exec(`
		DELETE FROM publication_states
		WHERE win_servable = 0
		  AND lower_retained_count = 0
		  AND tombstone_expires_at IS NOT NULL
		  AND tombstone_expires_at <= ?
	`, now); err != nil {
		return err
	}

	return nil
}

func (s *Store) ensurePublicationSlotTx(tx *sql.Tx, signer string, kind int64, publication string) error {
	var exists int
	if err := tx.QueryRow(`
		SELECT COUNT(1) FROM publication_states
		WHERE signer = ? AND kind = ? AND publication = ?
	`, signer, kind, publication).Scan(&exists); err != nil {
		return err
	}
	if exists > 0 {
		return nil
	}

	var total int64
	if err := tx.QueryRow(`SELECT COUNT(1) FROM publication_states`).Scan(&total); err != nil {
		return err
	}
	if total < s.maxPublicationStates {
		return nil
	}

	// MIP-03 / MIP-04: under budget pressure, reclaim oldest ORPHAN tombstone first
	// (win_servable = 0 AND lower_retained_count = 0). Never evict Active or Protected!
	var oSigner, oPub string
	var oKind int64
	err := tx.QueryRow(`
		SELECT signer, kind, publication
		FROM publication_states
		WHERE win_servable = 0 AND lower_retained_count = 0
		ORDER BY updated_at ASC
		LIMIT 1
	`).Scan(&oSigner, &oKind, &oPub)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrPublicationStateBudgetFull
	}
	if err != nil {
		return err
	}

	if _, err := tx.Exec(`
		DELETE FROM publication_states
		WHERE signer = ? AND kind = ? AND publication = ?
	`, oSigner, oKind, oPub); err != nil {
		return err
	}
	return nil
}

func (s *Store) upsertPublicationStateTx(tx *sql.Tx, ev *protocol.Event, pm *protocol.PublicationMeta, now int64) error {
	var winRev int64
	var winID string
	var winServable, lowerCount int
	err := tx.QueryRow(`
		SELECT win_revision, win_id, win_servable, lower_retained_count
		FROM publication_states
		WHERE signer = ? AND kind = ? AND publication = ?
	`, ev.Signer, ev.Kind, pm.Publication).Scan(&winRev, &winID, &winServable, &lowerCount)

	if errors.Is(err, sql.ErrNoRows) {
		_, err = tx.Exec(`
			INSERT INTO publication_states (
				signer, kind, publication,
				win_revision, win_id, win_status, win_created_at,
				win_servable, lower_retained_count, tombstone_expires_at, updated_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, 1, 0, NULL, ?)
		`, ev.Signer, ev.Kind, pm.Publication, pm.Revision, ev.ID, pm.Status, ev.CreatedAt, now)
		return err
	}
	if err != nil {
		return err
	}

	cmp := protocol.ComparePublicationPreference(pm.Revision, ev.ID, winRev, winID)
	if cmp > 0 {
		// New event is the new winner! Old winner (if still servable) becomes a lower revision.
		newLower := lowerCount + winServable
		_, err = tx.Exec(`
			UPDATE publication_states
			SET win_revision = ?, win_id = ?, win_status = ?, win_created_at = ?,
			    win_servable = 1, lower_retained_count = ?, tombstone_expires_at = NULL, updated_at = ?
			WHERE signer = ? AND kind = ? AND publication = ?
		`, pm.Revision, ev.ID, pm.Status, ev.CreatedAt, newLower, now, ev.Signer, ev.Kind, pm.Publication)
		return err
	}
	if cmp < 0 {
		// Lower revision admitted late: keep higher winner intact, increment lower_retained_count
		// (converting any Orphan Tombstone back to Protected Tombstone!).
		_, err = tx.Exec(`
			UPDATE publication_states
			SET lower_retained_count = lower_retained_count + 1,
			    tombstone_expires_at = NULL,
			    updated_at = ?
			WHERE signer = ? AND kind = ? AND publication = ?
		`, now, ev.Signer, ev.Kind, pm.Publication)
		return err
	}
	// cmp == 0 means the previously expired winner itself was re-admitted!
	_, err = tx.Exec(`
		UPDATE publication_states
		SET win_servable = 1, tombstone_expires_at = NULL, updated_at = ?
		WHERE signer = ? AND kind = ? AND publication = ?
	`, now, ev.Signer, ev.Kind, pm.Publication)
	return err
}

// PublicationStateCount returns counts of (total, active, protected, orphan) for diagnostics/tests.
func (s *Store) PublicationStateCounts() (total, active, protected, orphan int64, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	err = s.db.QueryRow(`
		SELECT
			COUNT(1),
			COALESCE(SUM(CASE WHEN win_servable = 1 THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN win_servable = 0 AND lower_retained_count > 0 THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN win_servable = 0 AND lower_retained_count = 0 THEN 1 ELSE 0 END), 0)
		FROM publication_states
	`).Scan(&total, &active, &protected, &orphan)
	return
}
