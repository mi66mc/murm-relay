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

CREATE TABLE IF NOT EXISTS peer_sync_cursors (
	peer_url TEXT PRIMARY KEY,
	cursor TEXT NOT NULL,
	updated_at INTEGER NOT NULL
);
