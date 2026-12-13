package storage

import (
	"context"
	"database/sql"
	"encoding/json"

	"github.com/mi66mc/murm-relay/internal/cursor"
	"github.com/mi66mc/murm-relay/internal/protocol"
	"github.com/mi66mc/murm-relay/internal/storage/dbgen"
)

const queryBatchSize int64 = 256

// QueryOptions supplies response limits and cursor parameters for QueryEvents.
type QueryOptions struct {
	MaxResponseBytes int64
	MaxJSONDepth     int
	CursorTTLSeconds int64
	FilterHash       string
	CursorPayload    *cursor.QueryPayload
}

type queryRow struct {
	id        string
	createdAt int64
	raw       []byte
}

// QueryEvents executes raw or view="current" queries with chunked live keyset
// pagination ordered by (created_at DESC, id DESC) without server-side snapshots.
func (s *Store) QueryEvents(req *protocol.QueryRequest, opts QueryOptions, codec *cursor.Codec) (*protocol.QueryResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	ctx := context.Background()
	nowNull := sql.NullInt64{Int64: s.nowFn().Unix(), Valid: true}

	const wrapperOverhead int64 = 128
	const cursorEstimate int64 = 300
	byteBudget := opts.MaxResponseBytes - wrapperOverhead - cursorEstimate

	matched := make([]json.RawMessage, 0, req.Limit)
	var usedBytes int64
	var lastMatchedCreatedAt int64
	var lastMatchedID string
	hasMore := false

	hasBoundary := opts.CursorPayload != nil
	var boundCreatedAt int64
	var boundID string
	if hasBoundary {
		boundCreatedAt = opts.CursorPayload.CreatedAt
		boundID = opts.CursorPayload.EventID
	}

	for {
		batch, err := s.fetchQueryBatch(ctx, req.View == "current", nowNull, hasBoundary, boundCreatedAt, boundID)
		if err != nil {
			return nil, err
		}
		if len(batch) == 0 {
			break
		}

		for _, row := range batch {
			hasBoundary = true
			boundCreatedAt = row.createdAt
			boundID = row.id

			ev, err := protocol.ParseAndVerifyEvent(row.raw, opts.MaxJSONDepth)
			if err != nil {
				continue
			}
			if !protocol.MatchFilters(ev, req.Filters) {
				continue
			}

			evLen := int64(len(row.raw)) + 1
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

			cp := append([]byte(nil), row.raw...)
			matched = append(matched, json.RawMessage(cp))
			usedBytes += evLen
			lastMatchedCreatedAt = row.createdAt
			lastMatchedID = row.id
		}

		if int64(len(batch)) < queryBatchSize {
			break
		}
	}

done:
	var nextCursor *string
	if hasMore && lastMatchedID != "" {
		tok, err := codec.EncodeQuery(opts.FilterHash, lastMatchedCreatedAt, lastMatchedID, opts.CursorTTLSeconds)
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

func (s *Store) fetchQueryBatch(ctx context.Context, current bool, nowNull sql.NullInt64, hasBoundary bool, boundCreatedAt int64, boundID string) ([]queryRow, error) {
	if current {
		if hasBoundary {
			rows, err := s.q.ListCurrentEventsAfterCursor(ctx, dbgen.ListCurrentEventsAfterCursorParams{
				MaxRetainUntil: nowNull,
				WinCreatedAt:   boundCreatedAt,
				WinCreatedAt_2: boundCreatedAt,
				WinID:          boundID,
				Limit:          queryBatchSize,
			})
			if err != nil {
				return nil, err
			}
			out := make([]queryRow, len(rows))
			for i, r := range rows {
				out[i] = queryRow{id: r.ID, createdAt: r.CreatedAt, raw: r.RawJson}
			}
			return out, nil
		}
		rows, err := s.q.ListCurrentEvents(ctx, dbgen.ListCurrentEventsParams{
			MaxRetainUntil: nowNull,
			Limit:          queryBatchSize,
		})
		if err != nil {
			return nil, err
		}
		out := make([]queryRow, len(rows))
		for i, r := range rows {
			out[i] = queryRow{id: r.ID, createdAt: r.CreatedAt, raw: r.RawJson}
		}
		return out, nil
	}

	if hasBoundary {
		rows, err := s.q.ListRawEventsAfterCursor(ctx, dbgen.ListRawEventsAfterCursorParams{
			MaxRetainUntil: nowNull,
			CreatedAt:      boundCreatedAt,
			CreatedAt_2:    boundCreatedAt,
			ID:             boundID,
			Limit:          queryBatchSize,
		})
		if err != nil {
			return nil, err
		}
		out := make([]queryRow, len(rows))
		for i, r := range rows {
			out[i] = queryRow{id: r.ID, createdAt: r.CreatedAt, raw: r.RawJson}
		}
		return out, nil
	}
	rows, err := s.q.ListRawEvents(ctx, dbgen.ListRawEventsParams{
		MaxRetainUntil: nowNull,
		Limit:          queryBatchSize,
	})
	if err != nil {
		return nil, err
	}
	out := make([]queryRow, len(rows))
	for i, r := range rows {
		out[i] = queryRow{id: r.ID, createdAt: r.CreatedAt, raw: r.RawJson}
	}
	return out, nil
}
