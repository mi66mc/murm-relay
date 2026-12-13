package storage

import (
	"encoding/json"

	"github.com/mi66mc/murm-relay/internal/cursor"
	"github.com/mi66mc/murm-relay/internal/protocol"
)

// SyncOptions supplies limits and cursor parameters for SyncEvents.
type SyncOptions struct {
	MaxResponseBytes int64
	MaxJSONDepth     int
	CursorTTLSeconds int64
	FilterHash       string
	StartAfterSeq    int64
}

// SyncEvents streams locally admitted events ordered by admission_seq ASC
// (never created_at), advancing cursors cleanly across non-matching/expired rows.
func (s *Store) SyncEvents(req *protocol.SyncRequest, opts SyncOptions, codec *cursor.Codec) (*protocol.SyncResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.nowFn().Unix()

	rows, err := s.db.Query(`
		SELECT admission_seq, raw_json, max_retain_until
		FROM events
		WHERE admission_seq > ?
		ORDER BY admission_seq ASC
	`, opts.StartAfterSeq)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	const wrapperOverhead int64 = 128
	const cursorEstimate int64 = 300
	byteBudget := opts.MaxResponseBytes - wrapperOverhead - cursorEstimate

	matched := make([]json.RawMessage, 0, req.Limit)
	var usedBytes int64
	lastSeq := opts.StartAfterSeq
	hasMore := false

	for rows.Next() {
		var seq int64
		var raw []byte
		var maxRetain *int64
		if err := rows.Scan(&seq, &raw, &maxRetain); err != nil {
			return nil, err
		}

		// Skip expired events while still advancing cursor cleanly.
		if maxRetain != nil && *maxRetain <= now {
			lastSeq = seq
			continue
		}

		ev, err := protocol.ParseAndVerifyEvent(raw, opts.MaxJSONDepth)
		if err != nil {
			lastSeq = seq
			continue
		}
		if !protocol.MatchFilters(ev, req.Filters) {
			lastSeq = seq
			continue
		}

		evLen := int64(len(raw)) + 1
		if int64(len(matched)) >= req.Limit {
			hasMore = true
			break
		}
		if len(matched) == 0 && evLen > byteBudget {
			return nil, ErrOversizedServableEvent
		}
		if len(matched) > 0 && usedBytes+evLen > byteBudget {
			hasMore = true
			break
		}

		cp := append([]byte(nil), raw...)
		matched = append(matched, json.RawMessage(cp))
		usedBytes += evLen
		lastSeq = seq
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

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
