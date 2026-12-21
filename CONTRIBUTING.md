# Contributing

Thanks for taking the time. Issues and pull requests are welcome in English or Thai.

## Setup

```bash
go run ./cmd/dev
```

No database or Docker needed: `cmd/dev` starts an embedded PostgreSQL. Go 1.26 or newer is the only requirement.

## Before opening a pull request

```bash
gofmt -w . && make ci   # race tests, vet, golangci-lint, govulncheck
```

- Keep changes focused. One feature or fix per pull request.
- Schema changes go in a new migration under `internal/postgres/migrations/` with the next number. Never edit a migration that has been released: the migrator checks checksums.
- New endpoints need a test in `test/e2e/`; it runs against the monolith and against api + identity automatically through `forPublicTargets`.
- Anything that touches auth gets a test in `security_test.go` (what would an attacker try?) and, if two requests can race, in `concurrency_test.go`. A race test should fail when you remove the lock or constraint it guards; try that before you push.
- Parsing of untrusted input gets a fuzz target next to it and an entry in the Makefile's `FUZZ` list.
- Changes that might cost performance: run `make bench` before and after and put both tables in the pull request.
- This is a starter, so the bar for new dependencies is high. If the standard library or a dependency that is already here can do it, prefer that.

## Reporting a security issue

Please do not open a public issue. See [SECURITY.md](SECURITY.md).
