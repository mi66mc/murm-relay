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
	"strconv"
	"sync"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	_ "modernc.org/sqlite"

	"github.com/mi66mc/murm-relay/internal/protocol"
	"github.com/mi66mc/murm-relay/internal/storage/dbgen"
)

//go:embed sqlc/schema.sql
var schemaSQL string

var (
	ErrStorageFull                = errors.New("relay storage capacity exceeded")
	ErrPublicationStateBudgetFull = errors.New("active publication_states budget exhausted")
	ErrOversizedServableEvent     = errors.New("servable event exceeds response_bytes limit")
	ErrNotFound                   = errors.New("event not found")
	ErrUnauthorizedDelegation     = errors.New("delegation revoked or out of scope")
	ErrLegacyDatabase             = errors.New("legacy pre-ML-DSA-65 database detected: archive or remove database before starting")
)

const currentProtocolCrypto = "ml-dsa-65"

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

	if err := migrateLegacySchema(db); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("migrate legacy schema: %w", err)
	}

	if _, err := db.Exec(schemaSQL); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("apply schema: %w", err)
	}

	q := dbgen.New(db)
	if err := ensureCryptoEpoch(context.Background(), db, q); err != nil {
		_ = db.Close()
		return nil, err
	}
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

// EnsureRelayIdentity loads or generates the relay's persistent NIST FIPS 204
// ML-DSA-65 identity key (32-byte seed in meta) and returns (priv, 64-hex signer).
func (s *Store) EnsureRelayIdentity() (*mldsa65.PrivateKey, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	ctx := context.Background()
	seedHex, err := s.q.GetMeta(ctx, "relay_identity_seed")
	if errors.Is(err, sql.ErrNoRows) {
		var seed [protocol.MLDSA65SeedSize]byte
		if _, rerr := rand.Read(seed[:]); rerr != nil {
			return nil, "", rerr
		}
		seedHex = hex.EncodeToString(seed[:])
		if ierr := s.q.InsertMeta(ctx, dbgen.InsertMetaParams{
			Key:   "relay_identity_seed",
			Value: seedHex,
		}); ierr != nil {
			return nil, "", ierr
		}
	} else if err != nil {
		return nil, "", err
	}

	seedBytes, err := hex.DecodeString(seedHex)
	if err != nil || len(seedBytes) != protocol.MLDSA65SeedSize {
		return nil, "", errors.New("corrupted relay_identity_seed in meta table")
	}
	var seed [protocol.MLDSA65SeedSize]byte
	copy(seed[:], seedBytes)
	pub, priv := protocol.NewKeyFromSeed(seed)
	return priv, protocol.SignerFromPublicKey(pub), nil
}

// NextSelfAnnouncementRevision atomically increments and returns the monotonic
// revision number used for this relay's signed kind 4 self-announcements.
func (s *Store) NextSelfAnnouncementRevision() (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	ctx := context.Background()
	var rev int64
	raw, err := s.q.GetMeta(ctx, "self_announcement_rev")
	if err == nil {
		parsed, perr := strconv.ParseInt(raw, 10, 64)
		if perr != nil || parsed < 0 {
			return 0, errors.New("corrupted self_announcement_rev in meta table")
		}
		rev = parsed
	} else if !errors.Is(err, sql.ErrNoRows) {
		return 0, err
	}

	rev++
	if err := s.q.UpsertMeta(ctx, dbgen.UpsertMetaParams{
		Key:   "self_announcement_rev",
		Value: strconv.FormatInt(rev, 10),
	}); err != nil {
		return 0, err
	}
	return rev, nil
}

func ensureCryptoEpoch(ctx context.Context, db *sql.DB, q *dbgen.Queries) error {
	val, err := q.GetMeta(ctx, "protocol_crypto")
	if err == nil {
		if val != currentProtocolCrypto {
			return fmt.Errorf("%w (found %q, want %q)", ErrLegacyDatabase, val, currentProtocolCrypto)
		}
		return nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}

	var evCount, psCount int64
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM events`).Scan(&evCount); err != nil {
		return err
	}
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM publication_states`).Scan(&psCount); err != nil {
		return err
	}
	if evCount > 0 || psCount > 0 {
		return ErrLegacyDatabase
	}
	return q.InsertMeta(ctx, dbgen.InsertMetaParams{
		Key:   "protocol_crypto",
		Value: currentProtocolCrypto,
	})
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

// migrateLegacySchema upgrades pre-MIP-10/MIP-06 SQLite databases in place before
// schema.sql creates new tables and indexes.
func migrateLegacySchema(db *sql.DB) error {
	evCols, err := tableColumns(db, "events")
	if err != nil {
		return err
	}
	if len(evCols) > 0 {
		if !evCols["logical_author"] {
			if _, err := db.Exec(`ALTER TABLE events ADD COLUMN logical_author TEXT NOT NULL DEFAULT ''`); err != nil {
				return err
			}
			if _, err := db.Exec(`UPDATE events SET logical_author = signer WHERE logical_author = ''`); err != nil {
				return err
			}
		}
		if !evCols["delegation_id"] {
			if _, err := db.Exec(`ALTER TABLE events ADD COLUMN delegation_id TEXT`); err != nil {
				return err
			}
		}
		if !evCols["expires_at"] {
			if _, err := db.Exec(`ALTER TABLE events ADD COLUMN expires_at INTEGER`); err != nil {
				return err
			}
		}
	}

	psCols, err := tableColumns(db, "publication_states")
	if err != nil {
		return err
	}
	if len(psCols) > 0 {
		if !psCols["win_signer"] {
			if _, err := db.Exec(`ALTER TABLE publication_states ADD COLUMN win_signer TEXT NOT NULL DEFAULT ''`); err != nil {
				return err
			}
			if _, err := db.Exec(`UPDATE publication_states SET win_signer = signer WHERE win_signer = ''`); err != nil {
				return err
			}
		}
		if !psCols["win_delegation_id"] {
			if _, err := db.Exec(`ALTER TABLE publication_states ADD COLUMN win_delegation_id TEXT`); err != nil {
				return err
			}
		}
	}
	return nil
}

func tableColumns(db *sql.DB, table string) (map[string]bool, error) {
	rows, err := db.Query("PRAGMA table_info(" + table + ")")
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	cols := make(map[string]bool)
	for rows.Next() {
		var cid int
		var name, colType string
		var notNull int
		var dflt sql.NullString
		var pk int
		if err := rows.Scan(&cid, &name, &colType, &notNull, &dflt, &pk); err != nil {
			return nil, err
		}
		cols[name] = true
	}
	return cols, rows.Err()
}
