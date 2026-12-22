# go-starter-production

English | [ภาษาไทย](README.th.md)

A Go backend starter that runs the moment you clone it, and deploys as **one monolith or as two services from the same binary**. Bounded at every resource it touches, race-tested where it matters, and observable from the first request.

[![CI](https://github.com/nuttakulsv/go-starter-production/actions/workflows/ci.yml/badge.svg)](https://github.com/nuttakulsv/go-starter-production/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![Go](https://img.shields.io/badge/Go-1.26%2B-00ADD8?logo=go&logoColor=white)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-17-4169E1?logo=postgresql&logoColor=white)

```console
$ git clone https://github.com/nuttakulsv/go-starter-production.git
$ cd go-starter-production
$ go run ./cmd/dev
{"level":"INFO","msg":"Listening","target":"all","public":"[::]:8080","management":"127.0.0.1:8081"}
```

No Docker, no `createdb`, no `.env` to copy, no key to generate. `cmd/dev` starts a real PostgreSQL 17 server from pinned binaries ([zonky embedded-postgres](https://github.com/zonkyio/embedded-postgres), fetched once from Maven Central), keeps its data in `./.data/postgres`, creates a signing key in `./.data/dev-key.pem` and runs the app. The production binary, `cmd/starter`, does not contain any of that: `go list -deps ./cmd/starter` has no embedded database in it. The only thing you need installed is Go 1.26 or newer.

To start your own service from it, click **Use this template** on GitHub, or clone it and delete `.git`.

It is the Go sibling of [rust-starter-production](https://github.com/nuttakulsv/rust-starter-production), [springboot-starter-production](https://github.com/nuttakulsv/springboot-starter-production) and [nestjs-starter-production](https://github.com/nuttakulsv/nestjs-starter-production): the same endpoints, request and response bodies and `errorCode`s, so a frontend written against one works against the others. (Log lines in this README are shortened.)

## What you get

| | |
|---|---|
| **Auth** | Register, login, refresh, logout, change password. Ed25519 (EdDSA) access tokens with a published JWKS; opaque refresh tokens stored as SHA-256 digests, rotated on every use, with reuse detection that revokes the whole sign-in. A password change signs out every device at once. |
| **Two deployment shapes** | `-target=all` runs everything in one process. `-target=api` + `-target=identity` split it: identity owns passwords, refresh tokens and the signing key on a private network; api verifies tokens locally from a cached JWKS and serves the rest. Same binary, same tests, same API. |
| **Bounded resources** | A cap on concurrent requests, a separate queue for Argon2id (each hash takes 19 MiB), a sized PostgreSQL pool, per-IP rate limits, body limits and server timeouts. Past a limit the service answers `503` + `Retry-After` quickly instead of slowing down for everybody. |
| **Errors** | Every failure, including 404/405 from the router and panics, is an [RFC 9457](https://www.rfc-editor.org/rfc/rfc9457) problem with a stable `errorCode` and the request id. |
| **Observability** | JSON logs with request and trace ids, OpenTelemetry traces across the api → identity call, Prometheus metrics and pprof on a separate management port. |
| **Tests** | About 90 tests, run with `-race` against real PostgreSQL over real HTTP in both deployment shapes, plus six fuzz targets and micro-benchmarks. |
| **Delivery** | Distroless non-root image, CI with tests on the Go floor and latest, golangci-lint, govulncheck, Dependabot. |

No framework, no ORM, no code generation, no dependency injection container. The direct dependencies are pgx, go-jose, x/crypto, x/text, x/sync, the Prometheus client and OpenTelemetry.

## The auth flow, from a terminal

```console
$ curl -s -X POST localhost:8080/v1/auth/register -H 'Content-Type: application/json' \
    -d '{"email":"somchai@example.com","password":"correct-horse-battery","name":"สมชาย ใจดี"}'
{"tokenType":"Bearer","accessToken":"eyJhbGciOiJFZERTQSIsImtp…","expiresIn":900,"refreshToken":"8we4M8M8u27p60hDcVPuhPtr…"}

$ curl -s localhost:8080/v1/users/me -H "Authorization: Bearer $ACCESS"
{"id":"cdf9982d-bb1d-497b-8370-99fbd20c91b8","email":"somchai@example.com","name":"สมชาย ใจดี","role":"user","createdAt":"2026-12-21T19:59:48.999529Z"}

$ curl -s -X POST localhost:8080/v1/auth/refresh -H 'Content-Type: application/json' -d "{\"refreshToken\":\"$REFRESH\"}"
{"tokenType":"Bearer","accessToken":"…","expiresIn":900,"refreshToken":"…"}

# The same refresh token again, as a thief replaying a stolen copy would:
$ curl -s -X POST localhost:8080/v1/auth/refresh -H 'Content-Type: application/json' -d "{\"refreshToken\":\"$REFRESH\"}"
{"type":"about:blank","title":"Unauthorized","status":401,"detail":"Refresh token was already used. All sessions from this sign-in have been revoked.","instance":"/v1/auth/refresh","errorCode":"AUTH_REFRESH_REUSED","requestId":"ac5c5e2661fee233edbcb716386cd426"}

$ curl -s localhost:8081/actuator/prometheus | grep ^auth_
auth_login_failures_total 0
auth_refresh_reuse_total 1
```

The replay also revoked the token the first refresh returned, so whoever holds it is signed out too. Alert on `auth_refresh_reuse_total`: it means a refresh token was stolen or a client has a bug.

| Method | Path | Auth | |
|---|---|---|---|
| `POST` | `/v1/auth/register` | — | `201` token pair |
| `POST` | `/v1/auth/login` | — | `200` token pair |
| `POST` | `/v1/auth/refresh` | — | `200` new pair; the old refresh token is spent |
| `POST` | `/v1/auth/logout` | — | `204`; ends that sign-in |
| `GET` | `/v1/users/me` | Bearer | the signed-in user |
| `PATCH` | `/v1/users/me` | Bearer | change `name` |
| `POST` | `/v1/users/me/password` | Bearer | new pair; every other session ends |
| `GET` | `/v1/users?page=&limit=` | Bearer, admin | paginated list |
| `GET` | `/health/live`, `/health/ready` | — | probes |
| `GET` | `/docs`, `/docs/json` | — | Swagger UI and OpenAPI (off in `prod` unless `SWAGGER_ENABLED=true`) |
| `GET` | `/.well-known/jwks.json` | — | public signing keys |

## One binary, monolith or microservices

```text
                         -target=all (default)
  client ──► :8080  [ rate limit · admission · bearer · users · identity ] ──► PostgreSQL

                         -target=api + -target=identity
  client ──► :8080  api [ rate limit · admission · bearer (cached JWKS) · users ]
                         │  private HTTP: INTERNAL_TOKEN, trace context, request id, no retries on writes
                         ▼
             :8090  identity [ register · login · refresh · logout · password · JWKS ]  (private network)
                         both ──► PostgreSQL (api with a role that cannot read password hashes)
```

Try the split on your laptop with `go run ./cmd/dev -split` (api on 8080, identity on 8090, same embedded database).

What the split buys you, and what it keeps:

- **Scale the expensive part on its own.** Login and register spend most of their time in Argon2id; profile reads spend almost none. Run two identity replicas and ten api replicas, or the other way round.
- **A smaller blast radius.** Only identity has the private key and can read password hashes. `deploy/roles.sql` gives api a PostgreSQL role with `SELECT` on six columns of `users` and `UPDATE` on two; the end-to-end tests run the api with exactly that role.
- **Reads survive a short identity outage.** api verifies access tokens itself with keys fetched from identity's JWKS (cached 5 minutes, usable up to 15, one fetch for any number of concurrent misses). `/v1/users/me` keeps working while identity restarts; sign-ins answer `503` until it is back.
- **The same consistency.** Registration and the first session are still one transaction; refresh, replay handling, logout and password change still serialise on the same per-user PostgreSQL lock. Splitting did not move a transaction boundary into an HTTP call.
- **Identity trusts nobody by network position alone.** Every private call carries `INTERNAL_TOKEN`, compared in constant time before the body is read. The password route also verifies the user's own access token and takes the user id from it. Put mTLS in front of identity in production as well.

## Built to stay fast under load

Each limit protects one resource, answers early, and shows up in the metrics.

| Limit | Default | Past the limit |
|---|---|---|
| Concurrent business requests per process (`MAX_IN_FLIGHT`) | 64 | `503 SERVICE_UNAVAILABLE`, `Retry-After: 1`. Health, metrics and readiness keep answering. |
| Concurrent Argon2id hashes (`HASH_CONCURRENCY`) | min(2, CPUs), plus a queue of twice that | waits up to 100 ms, then `503`. A hash already running keeps its slot until it finishes, even if the client left. |
| PostgreSQL connections per process (`DATABASE_POOL_MAX`) | 10 | waits within the request deadline. Passwords are hashed **before** a transaction starts, so no connection sits idle during the 19 MiB hash. |
| Requests per IP per minute (`RATE_LIMIT_MAX`, `AUTH_RATE_LIMIT_MAX`) | 100, 10 for auth | `429` with seconds to the next minute. 64 lock shards; IPv6 counted per /64. Past 262,144 clients in a minute, newcomers are counted per /24 or /48, so one network's flood of fresh addresses shares a single budget while other networks keep theirs. |
| Request body (`BODY_LIMIT`) | 100 KB | `413` before the body is read when `Content-Length` says so, while reading otherwise. |
| Slow clients | header 5 s, body 15 s, write 20 s, idle 60 s, 32 KiB headers | the connection is closed. |

On `SIGTERM` the process fails its readiness probe, waits `SHUTDOWN_PROPAGATION_DELAY` for the load balancer to notice, lets in-flight requests finish (up to 30 s), then closes the pool and flushes traces. A test holds a request open across `SIGTERM` and checks that its write committed.

## Tested the way it gets attacked

The tests that matter most start real servers on real ports against a real PostgreSQL, fire requests at the same moment, and then check the database. They run with `-race` against the monolith **and** against api + identity as separate servers.

| Race | Rounds | Without the per-user lock | With it |
|---|---|---|---|
| A stolen refresh token replayed while its owner refreshes | 15 | a live token escaped revocation in 12 | 0 |
| Password change while a client refreshes back to back | 15 | a pre-change session survived in 11 | 0 |
| Logout while the same token refreshes | 15 | a live token escaped in 3 | 0 |
| 12 refreshes of one token at once | 1 | exactly one wins | exactly one wins |
| 12 registrations of one email at once | 1 | one `201`, eleven `409` | one `201`, eleven `409` |

The "without" column comes from deleting the lock and running the suite: a race test that passes either way proves nothing. (The last two rows hold without the lock on purpose: a conditional `UPDATE` and a unique index cover them.) The same process found a real bug while this starter was being written: two identity replicas seeding the admin account at the same moment made one of them fail to start. `TestConcurrentAdminSeed` reproduces it.

Also covered: edited, unsigned, expired and wrong-key tokens; a refresh token used as an access token; access tokens issued before a password change; mass assignment of `role` and `id`; deeply nested JSON; identical answers for an unknown email and a wrong password; 100 simultaneous requests from one IP against a limit of 40 (exactly 40 pass); body sizes N-1, N and N+1 with and without `Content-Length`; trace ids across the private call; pprof only on the management port; leak-free shutdown checked with goleak.

## Benchmarks

`make bench` builds the release binary, starts it with an embedded PostgreSQL and drives it with `bench/` (64 virtual users, a warm-up, then three 20-second rounds per scenario; every virtual user has its own account). The numbers below come from the manual **Benchmark** workflow on GitHub's free runners (2 vCPUs shared by the server, PostgreSQL and the load generator), three runs. Runners differ (the fastest run did 2.6× the slowest on the cheapest route), so compare numbers only within one run, and expect several times more on a real server.

| Scenario | ok req/s (median of 3 rounds, slowest–fastest run) | p99 latency | What it costs |
|---|---|---|---|
| `GET /health/live` | 16,900 – 43,700 | 5 – 12 ms | the full middleware stack, no database |
| `GET /v1/users/me` | 3,200 – 6,800 | 18 – 33 ms | token verification, `token_version` check and the user row: two primary-key reads |
| `POST /v1/auth/refresh` | 900 – 1,300 | 76 – 120 ms | a transaction with the per-user lock, seven statements, a new Ed25519 signature |
| `POST /v1/auth/login` | 36 – 44 | 300 – 370 ms | Argon2id, two at a time on 2 CPUs; the other 63 virtual users get a fast `503` |

**Overload.** The same runs then offer `/v1/users/me` twice the rate it just sustained, as an open model (arrivals do not wait for answers). The service kept serving 62–75% of its capacity with p99 under 100 ms and turned the rest away with `503` in single-digit milliseconds at the median; server memory stayed at 82–93 MiB. Rejection happens before logging, tracing and metrics on purpose: on a laptop that ordering served about 16,000 ok/s at 2× load against 9,500–13,500 with admission inside them.

Run it yourself with `make bench`, or `sh bench/run.sh -duration 10s -c 32 -overload 2`; `DATABASE_URL` points it at your own PostgreSQL. `make pgo` captures a CPU profile under this load for [profile-guided optimisation](https://go.dev/doc/pgo) and `make pgo-compare` measures the difference; no profile is committed, because the right one is your own traffic's.

## Observability

- **Logs**: one JSON line per request with `requestId`, `traceId`, `spanId`, target, route pattern (never raw ids), status and duration. No bodies, tokens, cookies or query strings.
- **Traces**: OpenTelemetry with W3C trace context, exported over OTLP/HTTP when `OTEL_EXPORTER_OTLP_ENDPOINT` is set. A request through api and identity is one trace. The `X-Request-Id` response header is the trace id, so a user's bug report leads straight to it.
- **Metrics** on `MANAGEMENT_PORT` (8081) at `/actuator/prometheus`: `http_server_requests_seconds` by method, route and status; `auth_login_failures_total`; `auth_refresh_reuse_total`; pool, admission, hash-queue and rate-limit gauges; Go runtime.
- **pprof** at `/debug/pprof/` on the management port, on by default only in dev (`PPROF_ENABLED`). Never publish the management port to the internet.

## Project layout

```text
cmd/starter/        production entry point (all | api | identity)
cmd/dev/            embedded PostgreSQL + dev key, then the app (-split for two services)
internal/app/       config, wiring per target, listeners, readiness, graceful drain
internal/httpx/     problems, request id, JSON + validation, CORS, body limit, rate limit, admission
internal/identity/  register, login, refresh, logout, password, admin seed, Argon2id gate, private HTTP + client
internal/users/     /me, rename, admin list
internal/token/     Ed25519 issuer, verifier, JWKS handler and remote cache
internal/postgres/  pgxpool, embedded checksummed migrations
internal/observe/   slog, OpenTelemetry, Prometheus, management mux
internal/localpg/   embedded PostgreSQL for dev and tests only
test/e2e/           black-box HTTP suite, both deployment shapes
bench/              load driver and bench/run.sh
deploy/             roles.sql for the restricted api role, prometheus.yml, deployment notes
scripts/smoke.sh    end-to-end check of a running deployment
```

Each feature package owns its routes and its SQL. To add a feature, copy `internal/users`: a `store.go` with the queries, a `service.go` if there is logic, routes registered in `internal/app`.

## Configuration

Everything is an environment variable; an optional `.env` in the working directory is read first and the real environment wins. All problems are reported together at startup, and secret values are never printed.

| Variable | Default | |
|---|---|---|
| `APP_ENV` | `dev` | `prod` turns off Swagger and pprof and samples 10% of traces |
| `TARGET` (or `-target`) | `all` | `all`, `api` or `identity` |
| `PORT`, `MANAGEMENT_PORT` | `8080`, `8081` | |
| `BIND_ADDRESS`, `MANAGEMENT_BIND_ADDRESS` | all interfaces; management `127.0.0.1` in dev | |
| `DATABASE_URL` | — | `postgres://…` (a `jdbc:postgresql://…` URL also works); with `DATABASE_USERNAME`, `DATABASE_PASSWORD` |
| `DATABASE_POOL_MAX` | `10` | per process |
| `JWT_PRIVATE_KEY_FILE` | — | PKCS#8 PEM Ed25519 key; `all` and `identity` only. `openssl genpkey -algorithm ed25519 -out jwt.pem` |
| `JWT_PUBLIC_KEYS_FILE` | — | extra public keys (JWK set) to keep accepting during key rotation |
| `IDENTITY_URL` | — | `api` only, e.g. `http://identity:8090` |
| `INTERNAL_TOKEN` | — | `api` and `identity`; at least 32 characters, the same on both |
| `ACCESS_TOKEN_TTL`, `REFRESH_TOKEN_TTL` | `15m`, `30d` | |
| `RATE_LIMIT_MAX`, `AUTH_RATE_LIMIT_MAX` | `100`, `10` | per IP per minute |
| `TRUST_PROXY`, `TRUSTED_PROXIES` | `none`, private ranges | `native` reads `X-Forwarded-For` only through the listed proxies |
| `BODY_LIMIT` | `100KB` | |
| `MAX_IN_FLIGHT`, `HASH_CONCURRENCY` | `64`, min(2, CPUs) | |
| `CORS_ORIGINS` | — | comma-separated, `https://*.example.com` allowed |
| `ADMIN_EMAIL`, `ADMIN_PASSWORD` | — | creates an admin at startup; promotes an existing user only if the password matches |
| `SWAGGER_ENABLED`, `PPROF_ENABLED` | on in dev, off in prod | |
| `LOG_LEVEL`, `LOGGING_LEVEL_HTTP` | `INFO` | `LOGGING_LEVEL_HTTP=WARN` silences access logs |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | — | e.g. `http://jaeger:4318` |
| `MANAGEMENT_TRACING_SAMPLING_PROBABILITY` | `1.0`, `0.1` in prod | |
| `SHUTDOWN_PROPAGATION_DELAY` | `1s` | |

## Commands

| | |
|---|---|
| `make dev` · `go run ./cmd/dev` | the monolith with an embedded database |
| `make dev-split` · `go run ./cmd/dev -split` | identity on 8090 and api on 8080 |
| `make test` · `go test -race ./...` | everything, about 90 seconds |
| `go test -race ./test/e2e -run 'Race\|Parallel'` | only the concurrency tests |
| `make fuzz` | each of the six fuzz targets for 10 s (`FUZZTIME=5m make fuzz` for longer) |
| `go test -run '^$' -bench . -benchmem ./internal/...` | micro-benchmarks: problem encoding, JSON decoding, token verification, rate limiter |
| `make ci` | what CI runs: race tests, vet, golangci-lint, govulncheck |
| `make bench` | the load test below, against the release binary |
| `go build -o starter ./cmd/starter` | the production binary (about 20 MB, static) |

## Run it with Docker

```console
$ make key                                    # .data/jwt.pem, the signing key
$ docker compose --profile monolith up --build
$ make up-split                               # or: api on :8080, identity with no published port
```

The image is distroless (no shell, no package manager), runs as uid 65532 and holds little more than the static binary. In the `split` profile identity is only on an internal network; a one-shot `db-roles` container applies `deploy/roles.sql` after identity has migrated, and api connects as the restricted `starter_api` role. Add `--profile observability` for Prometheus on `127.0.0.1:9090` and Jaeger on `127.0.0.1:16686`, with `OTEL_EXPORTER_OTLP_ENDPOINT=http://jaeger:4318`. CI brings up both shapes this way and runs `scripts/smoke.sh` against each: register, `/me`, refresh, a replay that must answer `AUTH_REFRESH_REUSED` and revoke its successor, then Prometheus must report `auth_refresh_reuse_total` and Jaeger must list the services.

`.env.example` lists every setting with its default.

## Limitations and FAQ

**Why no ORM?** The parts of this code that matter are SQL: `pg_advisory_xact_lock`, `INSERT … ON CONFLICT DO NOTHING`, `UPDATE … WHERE revoked_at IS NULL`. An ORM would hide them or fight them. Each feature keeps its queries in one `store.go` that you can read top to bottom. If your schema grows to dozens of tables, [sqlc](https://sqlc.dev) generates typed Go from the same SQL without changing anything else.

**Why Ed25519 instead of a shared HS256 secret?** With a shared secret, every service that verifies tokens can also forge them. With Ed25519 only identity holds the private key; api and any service you add later only need the public JWKS. Signing and verifying are also fast and the tokens are small.

**Can it take over from the Spring or NestJS starter?** Password hashes and refresh-token digests use the same formats (Argon2id with the same parameters, SHA-256 of the token text), so copying the `users` and `refresh_tokens` rows over keeps everyone's password and sessions. The migrator itself starts from an empty schema; it does not adopt a database that Flyway created. Access tokens do not carry over: those were HS256, and clients get a new pair at their next refresh.

**Logout does not invalidate the access token.** Logout ends the sign-in; the access token in hand works until it expires (15 minutes by default). A password change is stronger: tokens carry the user's `token_version` and every request checks it with one primary-key lookup.

**Rate limits are per process.** Counters live in memory, so three replicas allow three times the budget. That is usually fine behind a load balancer that also limits; otherwise replace the limiter with one backed by Redis.

**Unknown routes answer 401, not 404, without a token.** The server does not reveal which routes exist. With a valid token an unknown route is a 404.

**Why Argon2id and not bcrypt?** bcrypt reads only the first 72 bytes of a password, which is 24 Thai characters. Passwords are NFKC-normalised first, so สระอำ typed as one character or two still matches.

**Can the embedded database end up in production?** No: it is only imported by `cmd/dev` and the tests.

## Where the ideas come from

Before writing this we read Go services people actually learn from and kept what they agree on:

- [ardanlabs/service](https://github.com/ardanlabs/service): a consumer-side interface for the auth client with an injected HTTP transport.
- [evrone/go-clean-template](https://github.com/evrone/go-clean-template): one readable composition root and a deliberately sized pgx pool.
- [ThreeDotsLabs/wild-workouts-go-ddd-example](https://github.com/ThreeDotsLabs/wild-workouts-go-ddd-example): swap a local service for a remote adapter behind the interface the caller needs, chosen at construction.
- [go-kratos/kratos-layout](https://github.com/go-kratos/kratos-layout): business errors owned by the domain, DTOs at the HTTP edge.
- [Melkeydev/go-blueprint](https://github.com/Melkeydev/go-blueprint): plain `net/http` servers with signal-driven, bounded shutdown.
- [zeromicro/go-zero](https://github.com/zeromicro/go-zero): reject work at admission before it gets expensive, and count what was rejected.
- [springboot-starter-production](https://github.com/nuttakulsv/springboot-starter-production): the API, the token model, the race tests and the zero-setup database.

## Acknowledgements

- Refresh token rotation with reuse detection follows the OAuth 2.0 Security Best Current Practice ([RFC 9700](https://www.rfc-editor.org/rfc/rfc9700)).
- Error responses follow [RFC 9457](https://www.rfc-editor.org/rfc/rfc9457).
- Password hashing parameters come from the [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html).
- [fergusstrange/embedded-postgres](https://github.com/fergusstrange/embedded-postgres) and [zonky embedded-postgres](https://github.com/zonkyio/embedded-postgres) make the zero-setup database possible.

## License

[MIT](LICENSE)
