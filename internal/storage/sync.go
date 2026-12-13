package storage

import (
	"context"
	"encoding/json"

	"github.com/mi66mc/murm-relay/internal/cursor"
	"github.com/mi66mc/murm-relay/internal/protocol"
	"github.com/mi66mc/murm-relay/internal/storage/dbgen"
)

const syncBatchSize int64 = 256

// SyncOptions supplies limits and cursor parameters for SyncEvents.
type SyncOptions struct {
	MaxResponseBytes int64
	MaxJSONDepth     int
	CursorTTLSeconds int64
	FilterHash       string
	StartAfterSeq    int64
}

// SyncEvents streams locally admitted events in bounded SQLite chunks ordered by
// admission_seq ASC (never created_at), advancing cursors cleanly across
// non-matching/expired rows.
func (s *Store) SyncEvents(req *protocol.SyncRequest, opts SyncOptions, codec *cursor.Codec) (*protocol.SyncResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	ctx := context.Background()
	now := s.nowFn().Unix()

	const wrapperOverhead int64 = 128
	const cursorEstimate int64 = 300
	byteBudget := opts.MaxResponseBytes - wrapperOverhead - cursorEstimate

	matched := make([]json.RawMessage, 0, req.Limit)
	var usedBytes int64
	lastSeq := opts.StartAfterSeq
	scanAfterSeq := opts.StartAfterSeq
	hasMore := false

	for {
		rows, err := s.q.ListSyncEventsAfterSeq(ctx, dbgen.ListSyncEventsAfterSeqParams{
			AdmissionSeq: scanAfterSeq,
			Limit:        syncBatchSize,
		})
		if err != nil {
			return nil, err
		}
		if len(rows) == 0 {
			break
		}

		for _, row := range rows {
			scanAfterSeq = row.AdmissionSeq

			// Skip expired events while still advancing cursor cleanly.
			if row.MaxRetainUntil.Valid && row.MaxRetainUntil.Int64 <= now {
				lastSeq = row.AdmissionSeq
				continue
			}

			ev, err := protocol.ParseAndVerifyEvent(row.RawJson, opts.MaxJSONDepth)
			if err != nil {
				lastSeq = row.AdmissionSeq
				continue
			}
			if !protocol.MatchFilters(ev, req.Filters) {
				lastSeq = row.AdmissionSeq
				continue
			}

			evLen := int64(len(row.RawJson)) + 1
			if int64(len(matched)) >= req.Limit {
				hasMore = true
				goto done
			}
			if len(matched) == 0 && evLen > byteBudget {
				return nil, ErrOversizedServableEvent
			}
			if len(matched) > 0 && usedBytes+evLen > byteBudget {
				hasMore = true
				goto done
			}

			cp := append([]byte(nil), row.RawJson...)
			matched = append(matched, json.RawMessage(cp))
			usedBytes += evLen
			lastSeq = row.AdmissionSeq
		}

		if int64(len(rows)) < syncBatchSize {
			break
		}
	}

done:
	tok, err := codec.EncodeSync(opts.FilterHash, s.storeEpoch, lastSeq, opts.CursorTTLSeconds)
	if err != nil {
		return nil, err
	}

	return &protocol.SyncResponse{
		Events:  matched,
		Cursor:  tok,
		HasMore: hasMore,
	}, nil
}
