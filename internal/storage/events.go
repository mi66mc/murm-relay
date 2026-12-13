package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/mi66mc/murm-relay/internal/protocol"
	"github.com/mi66mc/murm-relay/internal/storage/dbgen"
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

	row, err := s.q.LookupServableEvent(context.Background(), dbgen.LookupServableEventParams{
		ID:             id,
		MaxRetainUntil: sql.NullInt64{Int64: now, Valid: true},
	})
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil, nil
	}
	if err != nil {
		return false, nil, err
	}
	return true, nullInt64Ptr(row.RetainUntil), nil
}

// GetEvent fetches a locally servable event's canonical JSON and retain_until.
func (s *Store) GetEvent(id string) ([]byte, *int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.nowFn().Unix()

	row, err := s.q.GetServableEvent(context.Background(), dbgen.GetServableEventParams{
		ID:             id,
		MaxRetainUntil: sql.NullInt64{Int64: now, Valid: true},
	})
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, ErrNotFound
	}
	if err != nil {
		return nil, nil, err
	}
	return row.RawJson, nullInt64Ptr(row.RetainUntil), nil
}

// AdmitEvent atomically stores a verified event, records admission order, and
// updates 3-state publication_states (reclaiming orphan tombstones before
// rejecting under budget pressure).
func (s *Store) AdmitEvent(ev *protocol.Event, pubMeta *protocol.PublicationMeta, policy protocol.KindPolicy) (*AdmitResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	ctx := context.Background()
	now := s.nowFn().Unix()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	qtx := s.q.WithTx(tx)

	// Evict any expired events and expired orphan tombstones first.
	if err := s.sweepTx(ctx, qtx, now); err != nil {
		return nil, err
	}

	// Re-check servable duplicate inside the transaction.
	existing, err := qtx.LookupServableEvent(ctx, dbgen.LookupServableEventParams{
		ID:             ev.ID,
		MaxRetainUntil: sql.NullInt64{Int64: now, Valid: true},
	})
	if err == nil {
		return &AdmitResult{
			ID:            ev.ID,
			AlreadyStored: true,
			RetainUntil:   nullInt64Ptr(existing.RetainUntil),
			AdmissionSeq:  existing.AdmissionSeq,
		}, nil
	} else if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}

	// Enforce storage byte budget before acknowledging.
	if s.maxStorageBytes > 0 {
		usedBytes, err := qtx.SumEventBytes(ctx)
		if err != nil {
			return nil, err
		}
		if usedBytes+int64(len(ev.Canonical)) > s.maxStorageBytes {
			return nil, ErrStorageFull
		}
	}

	var retainUntil *int64
	var retainNull sql.NullInt64
	if policy.RetentionSeconds != nil {
		v := now + *policy.RetentionSeconds
		retainUntil = &v
		retainNull = sql.NullInt64{Int64: v, Valid: true}
	}
	var maxRetainNull sql.NullInt64
	if policy.MaxRetentionSeconds != nil {
		maxRetainNull = sql.NullInt64{Int64: now + *policy.MaxRetentionSeconds, Valid: true}
	}

	var pubNull, statusNull sql.NullString
	var revNull sql.NullInt64
	if pubMeta != nil {
		pubNull = sql.NullString{String: pubMeta.Publication, Valid: true}
		revNull = sql.NullInt64{Int64: pubMeta.Revision, Valid: true}
		statusNull = sql.NullString{String: pubMeta.Status, Valid: true}

		if err := s.ensurePublicationSlotTx(ctx, qtx, ev.Signer, ev.Kind, pubMeta.Publication); err != nil {
			return nil, err
		}
	}

	seq, err := qtx.InsertEvent(ctx, dbgen.InsertEventParams{
		ID:             ev.ID,
		Signer:         ev.Signer,
		Kind:           ev.Kind,
		CreatedAt:      ev.CreatedAt,
		AdmittedAt:     now,
		RetainUntil:    retainNull,
		MaxRetainUntil: maxRetainNull,
		Publication:    pubNull,
		Revision:       revNull,
		Status:         statusNull,
		RawJson:        ev.Canonical,
		SizeBytes:      int64(len(ev.Canonical)),
	})
	if err != nil {
		return nil, fmt.Errorf("insert event: %w", err)
	}

	if pubMeta != nil {
		if err := s.upsertPublicationStateTx(ctx, qtx, ev, pubMeta, now); err != nil {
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
	ctx := context.Background()
	now := s.nowFn().Unix()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := s.sweepTx(ctx, s.q.WithTx(tx), now); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) sweepTx(ctx context.Context, qtx *dbgen.Queries, now int64) error {
	nowNull := sql.NullInt64{Int64: now, Valid: true}

	// 1. Identify publications affected by expiring events.
	affected, err := qtx.ListAffectedExpiringPublications(ctx, nowNull)
	if err != nil {
		return err
	}

	// 2. Delete expired events.
	if err := qtx.DeleteExpiredEvents(ctx, nowNull); err != nil {
		return err
	}

	// 3. Recompute 3-state fields for each affected publication.
	for _, pk := range affected {
		if !pk.Publication.Valid {
			continue
		}
		state, err := qtx.GetPublicationState(ctx, dbgen.GetPublicationStateParams{
			Signer:      pk.Signer,
			Kind:        pk.Kind,
			Publication: pk.Publication.String,
		})
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return err
		}

		winExists, err := qtx.CountEventByID(ctx, state.WinID)
		if err != nil {
			return err
		}
		lowerCount, err := qtx.CountLowerRevisions(ctx, dbgen.CountLowerRevisionsParams{
			Signer:      pk.Signer,
			Kind:        pk.Kind,
			Publication: pk.Publication,
			ID:          state.WinID,
		})
		if err != nil {
			return err
		}

		var tombExp sql.NullInt64
		if winExists == 0 && lowerCount == 0 {
			if state.TombstoneExpiresAt.Valid {
				tombExp = state.TombstoneExpiresAt
			} else {
				tombExp = sql.NullInt64{Int64: now + s.publicationTombstoneSeconds, Valid: true}
			}
		}

		if err := qtx.UpdatePublicationStateSweep(ctx, dbgen.UpdatePublicationStateSweepParams{
			WinServable:        winExists,
			LowerRetainedCount: lowerCount,
			TombstoneExpiresAt: tombExp,
			UpdatedAt:          now,
			Signer:             pk.Signer,
			Kind:               pk.Kind,
			Publication:        pk.Publication.String,
		}); err != nil {
			return err
		}
	}

	// 4. Garbage-collect expired orphan tombstones.
	return qtx.DeleteExpiredOrphanTombstones(ctx, nowNull)
}

func (s *Store) ensurePublicationSlotTx(ctx context.Context, qtx *dbgen.Queries, signer string, kind int64, publication string) error {
	exists, err := qtx.CountPublicationStateExists(ctx, dbgen.CountPublicationStateExistsParams{
		Signer:      signer,
		Kind:        kind,
		Publication: publication,
	})
	if err != nil {
		return err
	}
	if exists > 0 {
		return nil
	}

	total, err := qtx.CountAllPublicationStates(ctx)
	if err != nil {
		return err
	}
	if total < s.maxPublicationStates {
		return nil
	}

	// MIP-03 / MIP-04: under budget pressure, reclaim oldest ORPHAN tombstone first
	// (win_servable = 0 AND lower_retained_count = 0). Never evict Active or Protected!
	orphan, err := qtx.GetOldestOrphanTombstone(ctx)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrPublicationStateBudgetFull
	}
	if err != nil {
		return err
	}

	return qtx.DeletePublicationState(ctx, dbgen.DeletePublicationStateParams{
		Signer:      orphan.Signer,
		Kind:        orphan.Kind,
		Publication: orphan.Publication,
	})
}

func (s *Store) upsertPublicationStateTx(ctx context.Context, qtx *dbgen.Queries, ev *protocol.Event, pm *protocol.PublicationMeta, now int64) error {
	state, err := qtx.GetPublicationState(ctx, dbgen.GetPublicationStateParams{
		Signer:      ev.Signer,
		Kind:        ev.Kind,
		Publication: pm.Publication,
	})
	if errors.Is(err, sql.ErrNoRows) {
		return qtx.InsertPublicationState(ctx, dbgen.InsertPublicationStateParams{
			Signer:       ev.Signer,
			Kind:         ev.Kind,
			Publication:  pm.Publication,
			WinRevision:  pm.Revision,
			WinID:        ev.ID,
			WinStatus:    pm.Status,
			WinCreatedAt: ev.CreatedAt,
			UpdatedAt:    now,
		})
	}
	if err != nil {
		return err
	}

	cmp := protocol.ComparePublicationPreference(pm.Revision, ev.ID, state.WinRevision, state.WinID)
	if cmp > 0 {
		return qtx.UpdatePublicationStateWinner(ctx, dbgen.UpdatePublicationStateWinnerParams{
			WinRevision:        pm.Revision,
			WinID:              ev.ID,
			WinStatus:          pm.Status,
			WinCreatedAt:       ev.CreatedAt,
			LowerRetainedCount: state.LowerRetainedCount + state.WinServable,
			UpdatedAt:          now,
			Signer:             ev.Signer,
			Kind:               ev.Kind,
			Publication:        pm.Publication,
		})
	}
	if cmp < 0 {
		return qtx.IncrementPublicationLowerCount(ctx, dbgen.IncrementPublicationLowerCountParams{
			UpdatedAt:   now,
			Signer:      ev.Signer,
			Kind:        ev.Kind,
			Publication: pm.Publication,
		})
	}
	return qtx.MarkPublicationWinnerServable(ctx, dbgen.MarkPublicationWinnerServableParams{
		UpdatedAt:   now,
		Signer:      ev.Signer,
		Kind:        ev.Kind,
		Publication: pm.Publication,
	})
}

// PublicationStateCounts returns counts of (total, active, protected, orphan) for diagnostics/tests.
func (s *Store) PublicationStateCounts() (total, active, protected, orphan int64, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	row, err := s.q.GetPublicationStateCounts(context.Background())
	if err != nil {
		return 0, 0, 0, 0, err
	}
	return row.TotalCount, row.ActiveCount, row.ProtectedCount, row.OrphanCount, nil
}

func nullInt64Ptr(v sql.NullInt64) *int64 {
	if !v.Valid {
		return nil
	}
	x := v.Int64
	return &x
}
