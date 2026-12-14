CREATE TABLE IF NOT EXISTS meta (
	key TEXT PRIMARY KEY,
	value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS events (
	admission_seq INTEGER PRIMARY KEY AUTOINCREMENT,
	id TEXT NOT NULL UNIQUE,
	signer TEXT NOT NULL,
	logical_author TEXT NOT NULL DEFAULT '',
	delegation_id TEXT,
	kind INTEGER NOT NULL,
	created_at INTEGER NOT NULL,
	admitted_at INTEGER NOT NULL,
	retain_until INTEGER,
	max_retain_until INTEGER,
	expires_at INTEGER,
	publication TEXT,
	revision INTEGER,
	status TEXT,
	raw_json BLOB NOT NULL,
	size_bytes INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_events_created_id
	ON events (created_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS idx_events_pub_lookup
	ON events (logical_author, kind, publication, revision DESC, id DESC);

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
	win_signer TEXT NOT NULL DEFAULT '',
	win_delegation_id TEXT,
	lower_retained_count INTEGER NOT NULL,
	tombstone_expires_at INTEGER,
	updated_at INTEGER NOT NULL,
	PRIMARY KEY (signer, kind, publication)
);

CREATE INDEX IF NOT EXISTS idx_pub_states_current_keyset
	ON publication_states (kind, win_servable, win_created_at DESC, win_id DESC);

CREATE INDEX IF NOT EXISTS idx_pub_states_orphans
	ON publication_states (win_servable, lower_retained_count, updated_at ASC);

CREATE INDEX IF NOT EXISTS idx_pub_states_win_signer
	ON publication_states (signer, win_signer);

CREATE TABLE IF NOT EXISTS peer_sync_cursors (
	peer_url TEXT PRIMARY KEY,
	cursor TEXT NOT NULL,
	updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS delegations (
	delegation_id TEXT PRIMARY KEY,
	master TEXT NOT NULL,
	delegate TEXT NOT NULL,
	allowed_kinds_json TEXT NOT NULL,
	can_withdraw INTEGER NOT NULL,
	not_before INTEGER,
	not_after INTEGER,
	created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_delegations_master_delegate
	ON delegations (master, delegate);

CREATE TABLE IF NOT EXISTS revocations (
	revocation_id TEXT PRIMARY KEY,
	master TEXT NOT NULL,
	revoked_delegation TEXT,
	revoked_delegate TEXT,
	admitted_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_revocations_del_id
	ON revocations (master, revoked_delegation)
	WHERE revoked_delegation IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_revocations_del_key
	ON revocations (master, revoked_delegate)
	WHERE revoked_delegate IS NOT NULL;
