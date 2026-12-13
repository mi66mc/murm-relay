package storage

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

var (
	ErrStorageFull                = errors.New("relay storage capacity exceeded")
	ErrPublicationStateBudgetFull = errors.New("active publication_states budget exhausted")
	ErrOversizedServableEvent     = errors.New("servable event exceeds response_bytes limit")
	ErrNotFound                   = errors.New("event not found")
)

// Store wraps SQLite WAL storage for events, admission ordering, and 3-state
// publication high-water records.
type Store struct {
	db                          *sql.DB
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

	if err := migrate(db); err != nil {
		_ = db.Close()
		return nil, err
	}

	epoch, secret, err := loadOrInitMeta(db)
	if err != nil {
		_ = db.Close()
		return nil, err
	}

	return &Store{
		db:                          db,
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

func migrate(db *sql.DB) error {
	const schema = `
CREATE TABLE IF NOT EXISTS meta (
	key TEXT PRIMARY KEY,
	value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS events (
	admission_seq INTEGER PRIMARY KEY AUTOINCREMENT,
	id TEXT NOT NULL UNIQUE,
	signer TEXT NOT NULL,
	kind INTEGER NOT NULL,
	created_at INTEGER NOT NULL,
	admitted_at INTEGER NOT NULL,
	retain_until INTEGER,
	max_retain_until INTEGER,
	publication TEXT,
	revision INTEGER,
	status TEXT,
	raw_json BLOB NOT NULL,
	size_bytes INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_events_created_id
	ON events (created_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS idx_events_pub_lookup
	ON events (signer, kind, publication, revision DESC, id DESC);

CREATE INDEX IF NOT EXISTS idx_events_max_retain
	ON events (max_retain_until)
	WHERE max_retain_until IS NOT NULL;

CREATE TABLE IF NOT EXISTS publication_states (
	signer TEXT NOT NULL,
	kind INTEGER NOT NULL,
	publication TEXT NOT NULL,
	win_revision INTEGER NOT NULL,
	win_id TEXT NOT NULL,
	win_status TEXT NOT NULL,
	win_created_at INTEGER NOT NULL,
	win_servable INTEGER NOT NULL,
	lower_retained_count INTEGER NOT NULL,
	tombstone_expires_at INTEGER,
	updated_at INTEGER NOT NULL,
	PRIMARY KEY (signer, kind, publication)
);

CREATE INDEX IF NOT EXISTS idx_pub_states_current_keyset
	ON publication_states (kind, win_servable, win_created_at DESC, win_id DESC);

CREATE INDEX IF NOT EXISTS idx_pub_states_orphans
	ON publication_states (win_servable, lower_retained_count, updated_at ASC);
`
	_, err := db.Exec(schema)
	return err
}

func loadOrInitMeta(db *sql.DB) (string, []byte, error) {
	var epoch, secretHex string
	err := db.QueryRow(`SELECT value FROM meta WHERE key = 'store_epoch'`).Scan(&epoch)
	if errors.Is(err, sql.ErrNoRows) {
		var b [16]byte
		_, _ = rand.Read(b[:])
		epoch = hex.EncodeToString(b[:])
		if _, err := db.Exec(`INSERT INTO meta (key, value) VALUES ('store_epoch', ?)`, epoch); err != nil {
			return "", nil, err
		}
	} else if err != nil {
		return "", nil, err
	}

	err = db.QueryRow(`SELECT value FROM meta WHERE key = 'cursor_secret'`).Scan(&secretHex)
	if errors.Is(err, sql.ErrNoRows) {
		var b [32]byte
		_, _ = rand.Read(b[:])
		secretHex = hex.EncodeToString(b[:])
		if _, err := db.Exec(`INSERT INTO meta (key, value) VALUES ('cursor_secret', ?)`, secretHex); err != nil {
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
