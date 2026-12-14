-- name: GetMeta :one
SELECT value FROM meta WHERE key = ?;

-- name: InsertMeta :exec
INSERT INTO meta (key, value) VALUES (?, ?);

-- name: UpsertMeta :exec
INSERT INTO meta (key, value) VALUES (?, ?)
ON CONFLICT(key) DO UPDATE SET value = excluded.value;

-- name: LookupServableEvent :one
SELECT admission_seq, retain_until
FROM events
WHERE id = ?
  AND (max_retain_until IS NULL OR max_retain_until > ?);

-- name: GetServableEvent :one
SELECT raw_json, retain_until
FROM events
WHERE id = ?
  AND (max_retain_until IS NULL OR max_retain_until > ?);

-- name: SumEventBytes :one
SELECT CAST(COALESCE(SUM(size_bytes), 0) AS INTEGER) AS total_bytes
FROM events;

-- name: InsertEvent :one
INSERT INTO events (
	id, signer, logical_author, delegation_id, kind, created_at, admitted_at,
	retain_until, max_retain_until, expires_at,
	publication, revision, status,
	raw_json, size_bytes
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
RETURNING admission_seq;

-- name: ListAffectedExpiringPublications :many
SELECT DISTINCT logical_author, kind, publication
FROM events
WHERE max_retain_until IS NOT NULL
  AND max_retain_until <= ?
  AND publication IS NOT NULL;

-- name: DeleteExpiredEvents :exec
DELETE FROM events
WHERE max_retain_until IS NOT NULL
  AND max_retain_until <= ?;

-- name: GetPublicationState :one
SELECT win_revision, win_id, win_status, win_created_at,
       win_servable, win_signer, win_delegation_id,
       lower_retained_count, tombstone_expires_at
FROM publication_states
WHERE signer = ? AND kind = ? AND publication = ?;

-- name: CountEventByID :one
SELECT COUNT(1) FROM events WHERE id = ?;

-- name: CountLowerRevisions :one
SELECT COUNT(1)
FROM events
WHERE logical_author = ? AND kind = ? AND publication = ? AND id != ?;

-- name: UpdatePublicationStateSweep :exec
UPDATE publication_states
SET win_servable = ?,
    lower_retained_count = ?,
    tombstone_expires_at = ?,
    updated_at = ?
WHERE signer = ? AND kind = ? AND publication = ?;

-- name: DeleteExpiredOrphanTombstones :exec
DELETE FROM publication_states
WHERE win_servable = 0
  AND lower_retained_count = 0
  AND tombstone_expires_at IS NOT NULL
  AND tombstone_expires_at <= ?;

-- name: CountPublicationStateExists :one
SELECT COUNT(1)
FROM publication_states
WHERE signer = ? AND kind = ? AND publication = ?;

-- name: CountAllPublicationStates :one
SELECT COUNT(1) FROM publication_states;

-- name: GetOldestOrphanTombstone :one
SELECT signer, kind, publication
FROM publication_states
WHERE win_servable = 0 AND lower_retained_count = 0
ORDER BY updated_at ASC
LIMIT 1;

-- name: DeletePublicationState :exec
DELETE FROM publication_states
WHERE signer = ? AND kind = ? AND publication = ?;

-- name: InsertPublicationState :exec
INSERT INTO publication_states (
	signer, kind, publication,
	win_revision, win_id, win_status, win_created_at,
	win_servable, win_signer, win_delegation_id,
	lower_retained_count, tombstone_expires_at, updated_at
) VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?, 0, NULL, ?);

-- name: UpdatePublicationStateWinner :exec
UPDATE publication_states
SET win_revision = ?,
    win_id = ?,
    win_status = ?,
    win_created_at = ?,
    win_servable = 1,
    win_signer = ?,
    win_delegation_id = ?,
    lower_retained_count = ?,
    tombstone_expires_at = NULL,
    updated_at = ?
WHERE signer = ? AND kind = ? AND publication = ?;

-- name: IncrementPublicationLowerCount :exec
UPDATE publication_states
SET lower_retained_count = lower_retained_count + 1,
    tombstone_expires_at = NULL,
    updated_at = ?
WHERE signer = ? AND kind = ? AND publication = ?;

-- name: MarkPublicationWinnerServable :exec
UPDATE publication_states
SET win_servable = 1,
    tombstone_expires_at = NULL,
    updated_at = ?
WHERE signer = ? AND kind = ? AND publication = ?;

-- name: GetPublicationStateCounts :one
SELECT
	CAST(COUNT(1) AS INTEGER) AS total_count,
	CAST(COALESCE(SUM(CASE WHEN win_servable = 1 THEN 1 ELSE 0 END), 0) AS INTEGER) AS active_count,
	CAST(COALESCE(SUM(CASE WHEN win_servable = 0 AND lower_retained_count > 0 THEN 1 ELSE 0 END), 0) AS INTEGER) AS protected_count,
	CAST(COALESCE(SUM(CASE WHEN win_servable = 0 AND lower_retained_count = 0 THEN 1 ELSE 0 END), 0) AS INTEGER) AS orphan_count
FROM publication_states;

-- name: ListRawEvents :many
SELECT id, created_at, raw_json
FROM events
WHERE max_retain_until IS NULL OR max_retain_until > ?
ORDER BY created_at DESC, id DESC
LIMIT ?;

-- name: ListRawEventsAfterCursor :many
SELECT id, created_at, raw_json
FROM events
WHERE (max_retain_until IS NULL OR max_retain_until > ?)
  AND (created_at < ? OR (created_at = ? AND id < ?))
ORDER BY created_at DESC, id DESC
LIMIT ?;

-- name: ListCurrentEvents :many
SELECT e.id, e.created_at, e.raw_json
FROM publication_states ps
JOIN events e ON e.id = ps.win_id
WHERE ps.win_servable = 1
  AND (e.max_retain_until IS NULL OR e.max_retain_until > ?)
ORDER BY ps.win_created_at DESC, ps.win_id DESC
LIMIT ?;

-- name: ListCurrentEventsAfterCursor :many
SELECT e.id, e.created_at, e.raw_json
FROM publication_states ps
JOIN events e ON e.id = ps.win_id
WHERE ps.win_servable = 1
  AND (e.max_retain_until IS NULL OR e.max_retain_until > ?)
  AND (ps.win_created_at < ? OR (ps.win_created_at = ? AND ps.win_id < ?))
ORDER BY ps.win_created_at DESC, ps.win_id DESC
LIMIT ?;

-- name: ListSyncEventsAfterSeq :many
SELECT admission_seq, raw_json, max_retain_until
FROM events
WHERE admission_seq > ?
ORDER BY admission_seq ASC
LIMIT ?;

-- name: GetPeerSyncCursor :one
SELECT cursor
FROM peer_sync_cursors
WHERE peer_url = ?;

-- name: UpsertPeerSyncCursor :exec
INSERT INTO peer_sync_cursors (peer_url, cursor, updated_at)
VALUES (?, ?, ?)
ON CONFLICT(peer_url) DO UPDATE SET
	cursor = excluded.cursor,
	updated_at = excluded.updated_at;

-- name: DeletePeerSyncCursor :exec
DELETE FROM peer_sync_cursors
WHERE peer_url = ?;

-- name: ListActiveRelayAnnouncements :many
SELECT e.raw_json
FROM publication_states ps
JOIN events e ON e.id = ps.win_id
WHERE ps.kind = 4
  AND ps.win_servable = 1
  AND ps.win_status = 'published'
  AND (e.max_retain_until IS NULL OR e.max_retain_until > ?)
  AND (e.expires_at IS NOT NULL AND e.expires_at > ?)
ORDER BY ps.win_created_at DESC, ps.win_id DESC
LIMIT ?;

-- name: InsertDelegation :exec
INSERT OR IGNORE INTO delegations (
	delegation_id, master, delegate, allowed_kinds_json,
	can_withdraw, not_before, not_after, created_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?);

-- name: GetDelegation :one
SELECT delegation_id, master, delegate, allowed_kinds_json,
       can_withdraw, not_before, not_after, created_at
FROM delegations
WHERE delegation_id = ?;

-- name: InsertRevocation :exec
INSERT OR IGNORE INTO revocations (
	revocation_id, master, revoked_delegation, revoked_delegate, admitted_at
) VALUES (?, ?, ?, ?, ?);

-- name: CountRevocationMatch :one
SELECT COUNT(1)
FROM revocations
WHERE master = ?
  AND (
    (revoked_delegation IS NOT NULL AND revoked_delegation = ?)
    OR (revoked_delegate IS NOT NULL AND revoked_delegate = ?)
  );

-- name: CountRevocationByDelegationID :one
SELECT COUNT(1)
FROM revocations
WHERE revoked_delegation IS NOT NULL
  AND revoked_delegation = ?;

-- name: ListPubStatesByRevokedGrant :many
SELECT signer, kind, publication
FROM publication_states
WHERE signer = ?
  AND (
    (? != '' AND win_delegation_id = ?)
    OR (? != '' AND win_signer = ?)
  );

-- name: GetBestNonRevokedRevisionForSlot :one
SELECT e.id, e.signer, e.delegation_id, e.revision, e.status, e.created_at
FROM events e
WHERE e.logical_author = ?
  AND e.kind = ?
  AND e.publication = ?
  AND (e.max_retain_until IS NULL OR e.max_retain_until > ?)
  AND (
    e.signer = e.logical_author
    OR NOT EXISTS (
      SELECT 1 FROM revocations r
      WHERE r.master = e.logical_author
        AND (
          (r.revoked_delegation IS NOT NULL AND e.delegation_id IS NOT NULL AND r.revoked_delegation = e.delegation_id)
          OR (r.revoked_delegate IS NOT NULL AND r.revoked_delegate = e.signer)
        )
    )
  )
ORDER BY e.revision DESC, e.id DESC
LIMIT 1;

-- name: CountNonRevokedLowerRevisions :one
SELECT COUNT(1)
FROM events e
WHERE e.logical_author = ?
  AND e.kind = ?
  AND e.publication = ?
  AND e.id != ?
  AND (e.max_retain_until IS NULL OR e.max_retain_until > ?)
  AND (
    e.signer = e.logical_author
    OR NOT EXISTS (
      SELECT 1 FROM revocations r
      WHERE r.master = e.logical_author
        AND (
          (r.revoked_delegation IS NOT NULL AND e.delegation_id IS NOT NULL AND r.revoked_delegation = e.delegation_id)
          OR (r.revoked_delegate IS NOT NULL AND r.revoked_delegate = e.signer)
        )
    )
  );
