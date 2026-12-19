# murm-relay

A pure-Go, zero-CGO relay and stealth entry bridge implementing the [Murm protocol specifications](https://github.com/mi66mc/mips) (`MIP-01` through `MIP-11`).

Murm is a decentralized, local-first protocol for immutable signed events with no protocol login, accounts, or central identity authority. This repository provides the server-side stack designed for censorship resilience, anti-seizure operator hygiene, and cross-language interoperability.

## Binaries

- **`murm-relay`** (`cmd/murm-relay`): Persistent SQLite WAL relay implementing kinds `0` (profiles), `1` (publications), `2` (threaded comments), `4` (signed relay announcements via `GET /relays`), `5` (user relay lists), and `6`/`7` (`MIP-10` delegated signing & revocation), POST-only HTTP API (with configurable CORS and `If-None-Match` `304`), live keyset `view: current`, 3-state anti-rollback tombstones, stateless rotating-secret HMAC PoW with optional RAM-only adaptive burst scaling, streaming gzip cutoff, `.onion`-only outbound Tor routing, periodic peer sync recovery with persisted cursors, and CLI `.murm` offline bundle import/export.
- **`murm-bridge`** (`cmd/murm-bridge`): Stateless, RAM-only `stealth-https` entry bridge for disposable clearnet domains. Serves a built-in or custom static directory (`-decoy-dir` / `MURM_DECOY_DIR`) decoy site on every unprefixed route or method (zero `urn:murm:problem:*` leakage) and forwards valid `/<secret>/*` requests over Tor SOCKS5 to an `.onion`-only core relay.

## Repository Layout

```text
cmd/
  murm-relay/          Relay server binary
  murm-bridge/         Stateless RAM-only stealth bridge binary
internal/
  protocol/            Zero-I/O strict JSON, JCS (UTF-16), FIPS 204 ML-DSA-65, PoW, MIP-04/06/10/11, .murm NDJSON
  config/              JSON config loader and startup safety invariants
  pow/                 Stateless rotating-secret HMAC PoW challenge issuer/verifier
  ratelimit/           In-memory UTC fixed-window rate limiter
  cursor/              HMAC-authenticated opaque query/sync cursors
  storage/             SQLite WAL + sqlc-generated typed queries + 3-state tombstones + peer cursors
  netutil/             Shared Tor SOCKS5 transport and no-redirect peer HTTP client
  propagation/         Bounded peer propagation (Tor SOCKS5, zero 3xx redirects, jitter, Murm-Pow)
  syncer/              Periodic MIP-06 peer sync recovery via POST /events/sync with cursor persistence
  server/              MIP-03 POST-only HTTP handlers, CORS, 304 ETag, streaming decompression guard
  bridge/              Active-probing-resistant stealth reverse proxy with optional static decoy dir
examples/              Sample clearnet and .onion-only relay configurations
sqlc.yaml              sqlc codegen configuration (SQLite -> internal/storage/dbgen)
```

## Build, Codegen, and Tests

Requires Go 1.27+ (and `sqlc` only when modifying SQL files under `internal/storage/sqlc/`):

```sh
sqlc generate          # regenerate internal/storage/dbgen after SQL edits
go vet ./...
go test ./...
go build ./cmd/murm-relay
go build ./cmd/murm-bridge
```

Cross-compile static Linux binaries with zero CGO from any OS:

```sh
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build ./cmd/murm-relay
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build ./cmd/murm-bridge
```

## Quickstart (Two Local Relays)

Run Relay A (`127.0.0.1:8080`) and Relay B (`127.0.0.1:8081`) in separate terminals:

```sh
go run ./cmd/murm-relay -config examples/relay-a.json
go run ./cmd/murm-relay -config examples/relay-b.json
```

Inspect capabilities and policies:

```sh
curl -s http://127.0.0.1:8080/info | jq .
```

Query current publications (`POST /events/query`):

```sh
curl -s -X POST http://127.0.0.1:8080/events/query \
  -H "Content-Type: application/json" \
  -d '{"filters":[{"kinds":[1],"header":[{"path":"/status","op":"eq","value":"published"}]}],"limit":20,"view":"current"}'
```

Follow local admissions (`POST /events/sync`):

```sh
curl -s -X POST http://127.0.0.1:8080/events/sync \
  -H "Content-Type: application/json" \
  -d '{"filters":[{"kinds":[1]}],"cursor":null,"limit":100}'
```

Export and import offline `.murm` NDJSON bundles (`MIP-06`, supports file paths or `-` for stdin/stdout):

```sh
./murm-relay -config examples/relay-a.json -export-bundle backup.murm
./murm-relay -config examples/relay-b.json -import-bundle backup.murm
```

Enable browser access by adding `"cors_allowed_origins": ["https://reader.example"]` (or `["*"]`) to your relay JSON config.

## Censorship-Resilient Deployment (`.onion` Core + Stealth Bridge)

To hide the core relay's real IP and keep clearnet domains disposable:

1. **Core Relay Host (`.onion`-only):**
   - Configure a Tor Onion Service v3 pointing to `127.0.0.1:8080` with Tor Proposal 327 rendezvous PoW enabled (`HiddenServicePoWDefensesEnabled 1`).
   - Run `murm-relay` in `onion_only` mode (`examples/relay-onion.json`):
     - Automatically disables per-IP rate-limit buckets on `127.0.0.1` so one attacker cannot lock out all users.
     - Enforces `tor_socks5_addr` for 100% of outbound peer traffic (never opens direct clearnet TCP/DNS connections and never follows HTTP `3xx` redirects).
     - Adds configurable random propagation delay jitter (`propagation_jitter_ms`) and persists zero IP or query logs to disk.

   ```sh
   ./murm-relay -config examples/relay-onion.json
   ```

2. **Separate Disposable Clearnet Host (`murm-bridge`):**
   - Place TLS/HTTPS (e.g. Caddy, Nginx, or a CDN) in front of `murm-bridge`.
   - Provide a `>= 128-bit` random secret (`>= 22` characters of `[A-Za-z0-9._~-]`) via environment variable (never CLI flags):

   ```sh
   export MURM_BRIDGE_SECRET="<at-least-22-random-url-safe-chars>"
   export MURM_UPSTREAM_URL="http://<56-char-onion-id>.onion:8080"
   export MURM_TOR_SOCKS5="127.0.0.1:9050"
   export MURM_DECOY_DIR="/var/www/decoy-blog" # optional static site directory
   ./murm-bridge -listen 127.0.0.1:8443
   ```

   - Any unprefixed probe (`/`, `/info`, `/events`, `/events/query`, `/events/sync`, any HTTP method) receives the decoy HTML response with zero `application/problem+json` or `urn:murm:problem:*` leakage.
   - Valid `/<MURM_BRIDGE_SECRET>/*` traffic strips client IP forwarding headers (`X-Forwarded-For`, `X-Real-IP`, `Forwarded`), preserves the stealth prefix in `Location`, forces `Cache-Control: no-store`, and forwards over Tor to the `.onion` core.

## Protocol & Security Highlights

- **Strict JSON (`MIP-01`):** Rejects duplicate object keys at any depth, lone UTF-16 surrogates, floating-point numbers, and lossy rounding (`0.99999999999999999`). Numbers are restricted to exact safe integers (`-(2^53 - 1)` to `2^53 - 1`).
- **JCS + Post-Quantum ML-DSA-65 (`MIP-01` / `MIP-02`):** Nine-field self-contained envelope (`signer` = 64-hex SHA-256 fingerprint of the 1,952-byte `public_key` in canonical unpadded base64url, plus 3,309-byte `signature`), RFC 8785 UTF-16 code-unit key sorting, SHA-256 `id`, 46-byte domain-separated signing (`"murm-event-v1\0" || raw_id`) with pure **NIST FIPS 204 ML-DSA-65** (`ctx = ""`), plus `header.pow` and `murm-pow-v1\0` submission PoW verified against exact MIP-02 test vectors.
- **POST-Only HTTP (`MIP-03`):** `POST /events`, `GET /events/{id}` (immutable `ETag`, `Cache-Control`, `If-None-Match` `304 Not Modified`, and optional opt-in one-hop `?lookup=true`), `POST /events/query` (live keyset pagination with `limit` unbound from cursor), `POST /events/sync`, `GET /info`, `GET /relays` (with optional auto-signed `kind: 4` `self_announcement`), configurable CORS allowlists, streaming `gzip` cutoff against decompression bombs, and startup `response_bytes` invariants against sync poison pills.
- **Permissionless Anti-Spam (`MIP-02` / `MIP-03`):** Optional PoW supports both portable `header.pow` and stateless rotating-secret HMAC `422 pow_required` challenges (`Murm-Pow: <challenge>:<nonce>`), plus an optional RAM-only **adaptive PoW controller** (`adaptive_pow`) that automatically escalates difficulty under publish floods and cools back down during quiet windows without logging client IPs.
- **Validated Kinds (`MIP-04`, `MIP-06`, `MIP-10`, `MIP-11`):**
  - `kind: 0` (`profile`), `kind: 1` (`publication`), `kind: 2` (`comment` with `/reply_to` and `/root`), `kind: 4` (`relay_announcement` served on `GET /relays` excluding expired/withdrawn/stealth-bridge entries), and `kind: 5` (`relay_list`) all share live `view: current` and 3-state anti-rollback tombstones (Active / Protected / Orphan).
  - `kind: 6` (`delegation`) and `kind: 7` (`revocation`) implement `MIP-10` anti-confiscation key delegation with immediate revocation-safe recomputation (recovering even if a confiscated device forged `revision: MAX_SAFE_INTEGER`) and out-of-order revocation persistence.
- **Peer Sync Recovery & Offline `.murm` Bundles (`MIP-06`):** Background sync worker pulls missed events from peers over `POST /events/sync` (verifying entire batches before storing or advancing SQLite-persisted cursors, recovering automatically from `410 cursor_expired` / peer rebuilds, and refusing `3xx` redirects), alongside CLI `-export-bundle` / `-import-bundle` streaming NDJSON tools (`internal/protocol/bundle.go`).

## Scope and Status

This is an experimental draft implementation covering `MIP-01` through `MIP-06` and `MIP-09` through `MIP-11` (kinds `0`, `1`, `2`, `4`, `5`, `6`, `7`). It has not undergone an external security audit. Higher-level draft areas—OHTTP encapsulation (`RFC 9458`), SHA-256 content-addressed media blobs, set reconciliation, and `MIP-07` encrypted private messaging—are outside this milestone.

## License

Licensed under the Apache License, Version 2.0 (`Apache-2.0`). See [LICENSE](LICENSE) and [NOTICE](NOTICE).
