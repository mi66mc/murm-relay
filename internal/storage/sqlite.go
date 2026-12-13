package storage

import (
	"context"
	"crypto/rand"
	"database/sql"
	_ "embed"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	_ "modernc.org/sqlite"

	"github.com/mi66mc/murm-relay/internal/storage/dbgen"
)

//go:embed sqlc/schema.sql
var schemaSQL string

var (
	ErrStorageFull                = errors.New("relay storage capacity exceeded")
	ErrPublicationStateBudgetFull = errors.New("active publication_states budget exhausted")
	ErrOversizedServableEvent     = errors.New("servable event exceeds response_bytes limit")
	ErrNotFound                   = errors.New("event not found")
)

// Store wraps SQLite WAL storage backed by sqlc-generated typed queries.
type Store struct {
	db                          *sql.DB
	q                           *dbgen.Queries
	mu                          sync.Mutex
	maxStorageBytes             int64
	maxPublicationStates        int64
	publicationTombstoneSeconds int64
	storeEpoch                  string
	cursorSecret                []byte
	nowFn                       func() time.Time
}

type Options struct {
	Path                        string
	MaxStorageBytes             int64
	MaxPublicationStates        int64
	PublicationTombstoneSeconds int64
}

func Open(opts Options) (*Store, error) {
	if opts.Path != ":memory:" {
		if dir := filepath.Dir(opts.Path); dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0o700); err != nil {
				return nil, fmt.Errorf("create db dir: %w", err)
			}
		}
	}

	dsn := opts.Path
	if opts.Path != ":memory:" {
		dsn = opts.Path + "?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=synchronous(FULL)&_pragma=foreign_keys(ON)"
	}

	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	// Single-writer connection pool prevents SQLITE_BUSY contention on WAL writes.
	db.SetMaxOpenConns(1)

	if _, err := db.Exec(schemaSQL); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("apply schema: %w", err)
	}

	q := dbgen.New(db)
	epoch, secret, err := loadOrInitMeta(context.Background(), q)
	if err != nil {
		_ = db.Close()
		return nil, err
	}

	return &Store{
		db:                          db,
		q:                           q,
		maxStorageBytes:             opts.MaxStorageBytes,
		maxPublicationStates:        opts.MaxPublicationStates,
		publicationTombstoneSeconds: opts.PublicationTombstoneSeconds,
		storeEpoch:                  epoch,
		cursorSecret:                secret,
		nowFn:                       time.Now,
	}, nil
}

func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) StoreEpoch() string {
	return s.storeEpoch
}

func (s *Store) CursorSecret() []byte {
	return append([]byte(nil), s.cursorSecret...)
}

// SetClock overrides the clock for deterministic retention/tombstone tests.
func (s *Store) SetClock(fn func() time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nowFn = fn
}

func loadOrInitMeta(ctx context.Context, q *dbgen.Queries) (string, []byte, error) {
	epoch, err := q.GetMeta(ctx, "store_epoch")
	if errors.Is(err, sql.ErrNoRows) {
		var b [16]byte
		_, _ = rand.Read(b[:])
		epoch = hex.EncodeToString(b[:])
		if err := q.InsertMeta(ctx, dbgen.InsertMetaParams{Key: "store_epoch", Value: epoch}); err != nil {
			return "", nil, err
		}
	} else if err != nil {
		return "", nil, err
	}

	secretHex, err := q.GetMeta(ctx, "cursor_secret")
	if errors.Is(err, sql.ErrNoRows) {
		var b [32]byte
		_, _ = rand.Read(b[:])
		secretHex = hex.EncodeToString(b[:])
		if err := q.InsertMeta(ctx, dbgen.InsertMetaParams{Key: "cursor_secret", Value: secretHex}); err != nil {
			return "", nil, err
		}
	} else if err != nil {
		return "", nil, err
	}

	secret, err := hex.DecodeString(secretHex)
	if err != nil {
		return "", nil, err
	}
	return epoch, secret, nil
}
