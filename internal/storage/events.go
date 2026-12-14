package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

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

// AdmitEvent is a convenience wrapper around AdmitEventValidated for kind 1 publications.
func (s *Store) AdmitEvent(ev *protocol.Event, pubMeta *protocol.PublicationMeta, policy protocol.KindPolicy) (*AdmitResult, error) {
	var kv *protocol.KindValidation
	if pubMeta != nil {
		kv = &protocol.KindValidation{
			Entity: &protocol.EntityMeta{
				Slot:     pubMeta.Publication,
				Revision: pubMeta.Revision,
				Status:   pubMeta.Status,
			},
		}
	}
	return s.AdmitEventValidated(ev, kv, policy)
}

// AdmitEventValidated atomically stores a verified event, records admission order,
// updates 3-state revision tracking across kinds 0/1/2/4/5, and enforces MIP-10
// delegation grants and revocation-safe recomputation.
func (s *Store) AdmitEventValidated(ev *protocol.Event, kv *protocol.KindValidation, policy protocol.KindPolicy) (*AdmitResult, error) {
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

	logicalAuthor := ev.Signer
	var delIDNull sql.NullString
	var expNull sql.NullInt64
	var pubNull, statusNull sql.NullString
	var revNull sql.NullInt64

	var entity *protocol.EntityMeta
	if kv != nil && kv.Entity != nil {
		entity = kv.Entity
		if entity.DelegationID != "" {
			master, ok, rerr := s.resolveDelegationTx(ctx, qtx, ev.Signer, ev.Kind, entity.Status, entity.DelegationID)
			if rerr != nil {
				return nil, rerr
			}
			if ok {
				logicalAuthor = master
				delIDNull = sql.NullString{String: entity.DelegationID, Valid: true}
			}
		}
		if entity.ExpiresAt != nil {
			expNull = sql.NullInt64{Int64: *entity.ExpiresAt, Valid: true}
		}
		pubNull = sql.NullString{String: entity.Slot, Valid: true}
		revNull = sql.NullInt64{Int64: entity.Revision, Valid: true}
		statusNull = sql.NullString{String: entity.Status, Valid: true}

		if err := s.ensurePublicationSlotTx(ctx, qtx, logicalAuthor, ev.Kind, entity.Slot); err != nil {
			return nil, err
		}
	}

	seq, err := qtx.InsertEvent(ctx, dbgen.InsertEventParams{
		ID:             ev.ID,
		Signer:         ev.Signer,
		LogicalAuthor:  logicalAuthor,
		DelegationID:   delIDNull,
		Kind:           ev.Kind,
		CreatedAt:      ev.CreatedAt,
		AdmittedAt:     now,
		RetainUntil:    retainNull,
		MaxRetainUntil: maxRetainNull,
		ExpiresAt:      expNull,
		Publication:    pubNull,
		Revision:       revNull,
		Status:         statusNull,
		RawJson:        ev.Canonical,
		SizeBytes:      int64(len(ev.Canonical)),
	})
	if err != nil {
		return nil, fmt.Errorf("insert event: %w", err)
	}

	if entity != nil {
		if err := s.upsertPublicationStateTx(ctx, qtx, ev, logicalAuthor, delIDNull, entity, now); err != nil {
			return nil, err
		}
	}

	if kv != nil && kv.Delegation != nil {
		if err := s.recordDelegationTx(ctx, qtx, ev, kv.Delegation); err != nil {
			return nil, err
		}
	}

	if kv != nil && kv.Revocation != nil {
		if err := s.applyRevocationTx(ctx, qtx, ev, kv.Revocation, now); err != nil {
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

func (s *Store) resolveDelegationTx(ctx context.Context, qtx *dbgen.Queries, deviceSigner string, kind int64, status, delegationID string) (string, bool, error) {
	del, err := qtx.GetDelegation(ctx, delegationID)
	if errors.Is(err, sql.ErrNoRows) {
		// Out-of-order revocation check: if this delegation_id is already revoked, reject immediately.
		revByID, rerr := qtx.CountRevocationByDelegationID(ctx, sql.NullString{String: delegationID, Valid: true})
		if rerr != nil {
			return "", false, rerr
		}
		if revByID > 0 {
			return "", false, ErrUnauthorizedDelegation
		}
		// Unknown grant (out-of-order arrival): fail safe without attributing to any master.
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	if del.Delegate != deviceSigner {
		return "", false, ErrUnauthorizedDelegation
	}
	if status == "withdrawn" && del.CanWithdraw == 0 {
		return "", false, ErrUnauthorizedDelegation
	}
	var allowed []int64
	if err := json.Unmarshal([]byte(del.AllowedKindsJson), &allowed); err != nil {
		return "", false, ErrUnauthorizedDelegation
	}
	if !slices.Contains(allowed, kind) {
		return "", false, ErrUnauthorizedDelegation
	}
	revCount, err := qtx.CountRevocationMatch(ctx, dbgen.CountRevocationMatchParams{
		Master:            del.Master,
		RevokedDelegation: sql.NullString{String: delegationID, Valid: true},
		RevokedDelegate:   sql.NullString{String: deviceSigner, Valid: true},
	})
	if err != nil {
		return "", false, err
	}
	if revCount > 0 {
		return "", false, ErrUnauthorizedDelegation
	}
	return del.Master, true, nil
}

func (s *Store) recordDelegationTx(ctx context.Context, qtx *dbgen.Queries, ev *protocol.Event, dm *protocol.DelegationMeta) error {
	kindsJSON, err := json.Marshal(dm.AllowedKinds)
	if err != nil {
		return err
	}
	var canW int64
	if dm.CanWithdraw {
		canW = 1
	}
	var nb, na sql.NullInt64
	if dm.NotBefore != nil {
		nb = sql.NullInt64{Int64: *dm.NotBefore, Valid: true}
	}
	if dm.NotAfter != nil {
		na = sql.NullInt64{Int64: *dm.NotAfter, Valid: true}
	}
	return qtx.InsertDelegation(ctx, dbgen.InsertDelegationParams{
		DelegationID:     ev.ID,
		Master:           ev.Signer,
		Delegate:         dm.Delegate,
		AllowedKindsJson: string(kindsJSON),
		CanWithdraw:      canW,
		NotBefore:        nb,
		NotAfter:         na,
		CreatedAt:        ev.CreatedAt,
	})
}

func (s *Store) applyRevocationTx(ctx context.Context, qtx *dbgen.Queries, ev *protocol.Event, rm *protocol.RevocationMeta, now int64) error {
	var revDelID, revDelKey sql.NullString
	if rm.RevokedDelegation != "" {
		revDelID = sql.NullString{String: rm.RevokedDelegation, Valid: true}
	}
	if rm.RevokedDelegate != "" {
		revDelKey = sql.NullString{String: rm.RevokedDelegate, Valid: true}
	}
	if err := qtx.InsertRevocation(ctx, dbgen.InsertRevocationParams{
		RevocationID:      ev.ID,
		Master:            ev.Signer,
		RevokedDelegation: revDelID,
		RevokedDelegate:   revDelKey,
		AdmittedAt:        now,
	}); err != nil {
		return err
	}

	// MIP-10 revocation-safe precedence: immediately recompute any publication_states
	// currently won by the revoked delegation or device key so even a forged
	// MAX_SAFE_INTEGER revision cannot block master or a fresh delegate.
	affected, err := qtx.ListPubStatesByRevokedGrant(ctx, dbgen.ListPubStatesByRevokedGrantParams{
		Signer:          ev.Signer,
		Column2:         rm.RevokedDelegation,
		WinDelegationID: revDelID,
		Column4:         rm.RevokedDelegate,
		WinSigner:       rm.RevokedDelegate,
	})
	if err != nil {
		return err
	}

	nowNull := sql.NullInt64{Int64: now, Valid: true}
	for _, slot := range affected {
		pubNull := sql.NullString{String: slot.Publication, Valid: true}
		winner, err := qtx.GetBestNonRevokedRevisionForSlot(ctx, dbgen.GetBestNonRevokedRevisionForSlotParams{
			LogicalAuthor:  slot.Signer,
			Kind:           slot.Kind,
			Publication:    pubNull,
			MaxRetainUntil: nowNull,
		})
		if errors.Is(err, sql.ErrNoRows) {
			// No non-revoked revisions exist for this slot -> clear the compromised state
			// so master or a new delegate can cleanly publish or restore.
			if derr := qtx.DeletePublicationState(ctx, dbgen.DeletePublicationStateParams{
				Signer:      slot.Signer,
				Kind:        slot.Kind,
				Publication: slot.Publication,
			}); derr != nil {
				return derr
			}
			continue
		}
		if err != nil {
			return err
		}

		nonRevokedLower, err := qtx.CountNonRevokedLowerRevisions(ctx, dbgen.CountNonRevokedLowerRevisionsParams{
			LogicalAuthor:  slot.Signer,
			Kind:           slot.Kind,
			Publication:    pubNull,
			ID:             winner.ID,
			MaxRetainUntil: nowNull,
		})
		if err != nil {
			return err
		}

		if err := qtx.UpdatePublicationStateWinner(ctx, dbgen.UpdatePublicationStateWinnerParams{
			WinRevision:        winner.Revision.Int64,
			WinID:              winner.ID,
			WinStatus:          winner.Status.String,
			WinCreatedAt:       winner.CreatedAt,
			WinSigner:          winner.Signer,
			WinDelegationID:    winner.DelegationID,
			LowerRetainedCount: nonRevokedLower,
			UpdatedAt:          now,
			Signer:             slot.Signer,
			Kind:               slot.Kind,
			Publication:        slot.Publication,
		}); err != nil {
			return err
		}
	}

	return nil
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

	// 1. Identify entities affected by expiring events.
	affected, err := qtx.ListAffectedExpiringPublications(ctx, nowNull)
	if err != nil {
		return err
	}

	// 2. Delete expired events.
	if err := qtx.DeleteExpiredEvents(ctx, nowNull); err != nil {
		return err
	}

	// 3. Recompute 3-state fields for each affected entity.
	for _, pk := range affected {
		if !pk.Publication.Valid {
			continue
		}
		state, err := qtx.GetPublicationState(ctx, dbgen.GetPublicationStateParams{
			Signer:      pk.LogicalAuthor,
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
			LogicalAuthor: pk.LogicalAuthor,
			Kind:          pk.Kind,
			Publication:   pk.Publication,
			ID:            state.WinID,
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
			Signer:             pk.LogicalAuthor,
			Kind:               pk.Kind,
			Publication:        pk.Publication.String,
		}); err != nil {
			return err
		}
	}

	// 4. Garbage-collect expired orphan tombstones.
	return qtx.DeleteExpiredOrphanTombstones(ctx, nowNull)
}

func (s *Store) ensurePublicationSlotTx(ctx context.Context, qtx *dbgen.Queries, logicalAuthor string, kind int64, slot string) error {
	exists, err := qtx.CountPublicationStateExists(ctx, dbgen.CountPublicationStateExistsParams{
		Signer:      logicalAuthor,
		Kind:        kind,
		Publication: slot,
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

func (s *Store) upsertPublicationStateTx(ctx context.Context, qtx *dbgen.Queries, ev *protocol.Event, logicalAuthor string, delIDNull sql.NullString, em *protocol.EntityMeta, now int64) error {
	state, err := qtx.GetPublicationState(ctx, dbgen.GetPublicationStateParams{
		Signer:      logicalAuthor,
		Kind:        ev.Kind,
		Publication: em.Slot,
	})
	if errors.Is(err, sql.ErrNoRows) {
		return qtx.InsertPublicationState(ctx, dbgen.InsertPublicationStateParams{
			Signer:          logicalAuthor,
			Kind:            ev.Kind,
			Publication:     em.Slot,
			WinRevision:     em.Revision,
			WinID:           ev.ID,
			WinStatus:       em.Status,
			WinCreatedAt:    ev.CreatedAt,
			WinSigner:       ev.Signer,
			WinDelegationID: delIDNull,
			UpdatedAt:       now,
		})
	}
	if err != nil {
		return err
	}

	cmp := protocol.ComparePublicationPreference(em.Revision, ev.ID, state.WinRevision, state.WinID)
	if cmp > 0 {
		return qtx.UpdatePublicationStateWinner(ctx, dbgen.UpdatePublicationStateWinnerParams{
			WinRevision:        em.Revision,
			WinID:              ev.ID,
			WinStatus:          em.Status,
			WinCreatedAt:       ev.CreatedAt,
			WinSigner:          ev.Signer,
			WinDelegationID:    delIDNull,
			LowerRetainedCount: state.LowerRetainedCount + state.WinServable,
			UpdatedAt:          now,
			Signer:             logicalAuthor,
			Kind:               ev.Kind,
			Publication:        em.Slot,
		})
	}
	if cmp < 0 {
		return qtx.IncrementPublicationLowerCount(ctx, dbgen.IncrementPublicationLowerCountParams{
			UpdatedAt:   now,
			Signer:      logicalAuthor,
			Kind:        ev.Kind,
			Publication: em.Slot,
		})
	}
	return qtx.MarkPublicationWinnerServable(ctx, dbgen.MarkPublicationWinnerServableParams{
		UpdatedAt:   now,
		Signer:      logicalAuthor,
		Kind:        ev.Kind,
		Publication: em.Slot,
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
