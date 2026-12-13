# murm-relay (Go)

A pure-Go, zero-CGO implementation of the hardened [Murm protocol specifications](https://github.com/mi66mc/mips) (`MIP-01` through `MIP-09`, commit `c11b5c1`), designed for censorship resilience, anti-seizure operator hygiene, and cross-language interoperability.

Includes two static binaries:

- **`murm-relay`**: persistent SQLite WAL relay implementing the `publications-test-v1` profile, POST-only HTTP API, live keyset `view: current`, 3-state `publication_states` anti-rollback with orphan tombstone reclamation, stateless HMAC PoW (`header.pow` + `Murm-Pow`), streaming gzip cutoff, and `.onion`-only outbound Tor routing.
- **`murm-bridge`**: stateless, RAM-only `stealth-https` entry bridge for disposable clearnet domains forwarding over Tor to a `.onion`-only core relay, serving an innocuous decoy site on every unprefixed route/method to defeat active probing.

## Build and test

```sh
sqlc generate   # after editing internal/storage/sqlc/{schema,queries}.sql
go test ./...
go vet ./...
go build ./cmd/murm-relay
go build ./cmd/murm-bridge
```

Cross-compile static Linux ARM64/AMD64 binaries directly from Windows/macOS (zero CGO):

```sh
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build ./cmd/murm-relay
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build ./cmd/murm-bridge
```

## Run two local relays

```sh
go run ./cmd/murm-relay -config examples/relay-a.json
go run ./cmd/murm-relay -config examples/relay-b.json
```

Relay A listens on `127.0.0.1:8080` and Relay B on `127.0.0.1:8081`, automatically propagating newly accepted events within bounded budgets (zero `3xx` redirects, optional `Murm-Pow` solving).

## Run an `.onion`-only core relay + disposable stealth bridge

1. Configure Tor on the core host with an Onion Service v3 pointing to `127.0.0.1:8080` and Tor Proposal 327 rendezvous PoW enabled (`HiddenServicePoWDefensesEnabled 1`).
2. Start the `.onion`-only core relay (automatically disables `scope: "ip"` buckets on `127.0.0.1`, enforces 100% Tor SOCKS5 outbound peer routing, adds propagation jitter, and persists zero IP/query logs):

```sh
./murm-relay -config examples/relay-onion.json
```

3. On a **separate** disposable clearnet host/CDN, start `murm-bridge` with a `>= 128-bit` random secret (via environment variable, never CLI args):

```sh
export MURM_BRIDGE_SECRET="<at-least-22-random-url-safe-chars>"
export MURM_UPSTREAM_URL="http://<56-char-onion-id>.onion:8080"
export MURM_TOR_SOCKS5="127.0.0.1:9050"
./murm-bridge -listen 127.0.0.1:8443
```

Any active probe to `/`, `/info`, `/events`, `/events/query`, or `/events/sync` without `/<MURM_BRIDGE_SECRET>/` receives the decoy site with zero `urn:murm:problem:*` leakage.

## Implemented protocol highlights

- **Strict JSON (`MIP-01`):** rejects duplicate object keys at any depth, lone UTF-16 surrogates, floats, and lossy rounding (`0.99999999999999999`); exact safe integers only (`-(2^53 - 1)` to `2^53 - 1`).
- **JCS + Ed25519 (`MIP-02`):** RFC 8785 UTF-16 code-unit key sorting, SHA-256 `id`, 46-byte domain-separated signing (`"murm-event-v1\0" || raw_id`), standard RFC 8032 `S < L` verification, plus `header.pow` and 70-byte `murm-pow-v1\0` submission PoW verified against exact MIP-02 test vectors.
- **POST-only HTTP (`MIP-03`):** `POST /events`, `GET /events/{id}` (immutable `ETag`/`Cache-Control`), `POST /events/query` (live keyset `raw` + `view: current`, `limit` unbound from cursor), `POST /events/sync` (admission order), `GET /info`, streaming gzip zip-bomb cutoff, and stateless HMAC `422 pow_required`.
- **3-State Anti-Rollback (`MIP-03`/`MIP-04`):** Active publications and Protected tombstones (lower revisions still servable) never resurrect older editions; Orphan tombstones (no revisions servable) are garbage-collected or reclaimed oldest-first under budget pressure so the relay cannot be permanently bricked.
- **Offline `.murm` codec (`MIP-06`):** streaming NDJSON reader/writer (`internal/protocol/bundle.go`) with line-size bounds, CRLF tolerance, ID deduplication, and per-line fault isolation.

## License

Licensed under the Apache License, Version 2.0 (`Apache-2.0`). See [LICENSE](LICENSE) and [NOTICE](NOTICE).
