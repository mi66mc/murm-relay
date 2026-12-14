package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"

	"github.com/mi66mc/murm-relay/internal/protocol"
	"github.com/mi66mc/murm-relay/internal/storage/dbgen"
)

// GetPeerSyncCursor retrieves the persisted opaque sync cursor for a peer.
// Returns ("", false, nil) when no cursor has been saved yet.
func (s *Store) GetPeerSyncCursor(peerURL string) (string, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	cur, err := s.q.GetPeerSyncCursor(context.Background(), peerURL)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return cur, true, nil
}

// UpsertPeerSyncCursor persists the latest verified sync cursor for a peer.
func (s *Store) UpsertPeerSyncCursor(peerURL, cur string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.q.UpsertPeerSyncCursor(context.Background(), dbgen.UpsertPeerSyncCursorParams{
		PeerUrl:   peerURL,
		Cursor:    cur,
		UpdatedAt: s.nowFn().Unix(),
	})
}

// DeletePeerSyncCursor removes a persisted peer cursor (e.g. on 410 cursor_expired).
func (s *Store) DeletePeerSyncCursor(peerURL string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.q.DeletePeerSyncCursor(context.Background(), peerURL)
}

// ExportBundle streams all currently servable events to w as canonical LF-terminated
// .murm NDJSON lines (MIP-06) in bounded SQLite chunks ordered by admission_seq ASC.
func (s *Store) ExportBundle(w io.Writer, maxJSONDepth int) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if maxJSONDepth <= 0 {
		maxJSONDepth = 32
	}

	ctx := context.Background()
	now := s.nowFn().Unix()
	var afterSeq int64
	exported := 0

	for {
		rows, err := s.q.ListSyncEventsAfterSeq(ctx, dbgen.ListSyncEventsAfterSeqParams{
			AdmissionSeq: afterSeq,
			Limit:        syncBatchSize,
		})
		if err != nil {
			return exported, err
		}
		if len(rows) == 0 {
			break
		}

		for _, row := range rows {
			afterSeq = row.AdmissionSeq
			if row.MaxRetainUntil.Valid && row.MaxRetainUntil.Int64 <= now {
				continue
			}
			ev, err := protocol.ParseAndVerifyEvent(row.RawJson, maxJSONDepth)
			if err != nil {
				continue
			}
			if err := protocol.WriteBundleEvent(w, ev); err != nil {
				return exported, err
			}
			exported++
		}

		if int64(len(rows)) < syncBatchSize {
			break
		}
	}

	return exported, nil
}

// ListActiveRelayAnnouncements returns active, non-expired, published kind 4
// signed relay announcements for MIP-06 GET /relays.
func (s *Store) ListActiveRelayAnnouncements(limit int64) ([]json.RawMessage, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if limit <= 0 || limit > 200 {
		limit = 100
	}
	nowNull := sql.NullInt64{Int64: s.nowFn().Unix(), Valid: true}
	rows, err := s.q.ListActiveRelayAnnouncements(context.Background(), dbgen.ListActiveRelayAnnouncementsParams{
		MaxRetainUntil: nowNull,
		ExpiresAt:      nowNull,
		Limit:          limit,
	})
	if err != nil {
		return nil, err
	}
	out := make([]json.RawMessage, len(rows))
	for i, raw := range rows {
		cp := append([]byte(nil), raw...)
		out[i] = json.RawMessage(cp)
	}
	return out, nil
}
