package storage

import (
	"database/sql"
	"encoding/json"

	"github.com/mi66mc/murm-relay/internal/cursor"
	"github.com/mi66mc/murm-relay/internal/protocol"
)

// QueryOptions supplies response limits and cursor parameters for QueryEvents.
type QueryOptions struct {
	MaxResponseBytes int64
	MaxJSONDepth     int
	CursorTTLSeconds int64
	FilterHash       string
	CursorPayload    *cursor.QueryPayload
}

// QueryEvents executes raw or view="current" queries with live keyset pagination
// ordered by (created_at DESC, id DESC) without server-side snapshots.
func (s *Store) QueryEvents(req *protocol.QueryRequest, opts QueryOptions, codec *cursor.Codec) (*protocol.QueryResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.nowFn().Unix()

	var rows *sql.Rows
	var err error

	if req.View == "current" {
		if opts.CursorPayload != nil {
			rows, err = s.db.Query(`
				SELECT e.id, e.created_at, e.raw_json
				FROM publication_states ps
				JOIN events e ON e.id = ps.win_id
				WHERE ps.win_servable = 1
				  AND (e.max_retain_until IS NULL OR e.max_retain_until > ?)
				  AND (ps.win_created_at < ? OR (ps.win_created_at = ? AND ps.win_id < ?))
				ORDER BY ps.win_created_at DESC, ps.win_id DESC
			`, now, opts.CursorPayload.CreatedAt, opts.CursorPayload.CreatedAt, opts.CursorPayload.EventID)
		} else {
			rows, err = s.db.Query(`
				SELECT e.id, e.created_at, e.raw_json
				FROM publication_states ps
				JOIN events e ON e.id = ps.win_id
				WHERE ps.win_servable = 1
				  AND (e.max_retain_until IS NULL OR e.max_retain_until > ?)
				ORDER BY ps.win_created_at DESC, ps.win_id DESC
			`, now)
		}
	} else {
		if opts.CursorPayload != nil {
			rows, err = s.db.Query(`
				SELECT id, created_at, raw_json
				FROM events
				WHERE (max_retain_until IS NULL OR max_retain_until > ?)
				  AND (created_at < ? OR (created_at = ? AND id < ?))
				ORDER BY created_at DESC, id DESC
			`, now, opts.CursorPayload.CreatedAt, opts.CursorPayload.CreatedAt, opts.CursorPayload.EventID)
		} else {
			rows, err = s.db.Query(`
				SELECT id, created_at, raw_json
				FROM events
				WHERE (max_retain_until IS NULL OR max_retain_until > ?)
				ORDER BY created_at DESC, id DESC
			`, now)
		}
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	// Reserve overhead for JSON wrapper + worst-case cursor token.
	const wrapperOverhead int64 = 128
	const cursorEstimate int64 = 300
	byteBudget := opts.MaxResponseBytes - wrapperOverhead - cursorEstimate

	matched := make([]json.RawMessage, 0, req.Limit)
	var usedBytes int64
	var lastCreatedAt int64
	var lastID string
	hasMore := false

	for rows.Next() {
		var id string
		var createdAt int64
		var raw []byte
		if err := rows.Scan(&id, &createdAt, &raw); err != nil {
			return nil, err
		}

		ev, err := protocol.ParseAndVerifyEvent(raw, opts.MaxJSONDepth)
		if err != nil {
			continue
		}
		if !protocol.MatchFilters(ev, req.Filters) {
			continue
		}

		evLen := int64(len(raw)) + 1 // comma separator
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
		lastCreatedAt = createdAt
		lastID = id
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	var nextCursor *string
	if hasMore && lastID != "" {
		tok, err := codec.EncodeQuery(opts.FilterHash, lastCreatedAt, lastID, opts.CursorTTLSeconds)
		if err != nil {
			return nil, err
		}
		nextCursor = &tok
	}

	return &protocol.QueryResponse{
		Events:     matched,
		NextCursor: nextCursor,
	}, nil
}
