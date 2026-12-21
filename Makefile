FUZZ = internal/httpx:FuzzRequestID internal/httpx:FuzzEmail internal/users:FuzzPagination \
       internal/app:FuzzParseDurationAndSize internal/token:FuzzBearerHeader internal/identity:FuzzVerifyPHC
FUZZTIME ?= 10s

.PHONY: dev dev-split test lint vuln fuzz ci key docker up up-split down bench pgo pgo-compare

dev:          ## the monolith with an embedded PostgreSQL
	go run ./cmd/dev
dev-split:    ## identity on :8090 and api on :8080
	go run ./cmd/dev -split
test:
	go test -race ./...
lint:
	golangci-lint run
vuln:
	go run golang.org/x/vuln/cmd/govulncheck@latest ./...
fuzz:         ## each fuzz target for FUZZTIME
	@for t in $(FUZZ); do go test -run '^$$' -fuzz "^$${t##*:}$$" -fuzztime $(FUZZTIME) ./$${t%%:*} || exit 1; done
ci: test lint vuln
	go vet ./...

key: .data/jwt.pem
# The file is 0644 so the container's uid 65532 can read the bind mount; .data is
# 0700, so other users on this machine cannot reach it. Local use only: in
# production the key comes from your secret store.
.data/jwt.pem:
	mkdir -p .data
	chmod 700 .data
	openssl genpkey -algorithm ed25519 -out $@
	chmod 644 $@

docker:
	docker build -t go-starter-production .
up: key       ## the monolith on :8080 with PostgreSQL
	docker compose --profile monolith up --build --detach
up-split: key ## api on :8080, identity on a private network
	INTERNAL_TOKEN=$${INTERNAL_TOKEN:-$$(openssl rand -hex 32)} docker compose --profile split up --build --detach
down:
	docker compose --profile monolith --profile split --profile observability down

bench:
	sh bench/run.sh
pgo:          ## write cmd/starter/default.pgo from a CPU profile taken under the bench load
	PGO=off PGO_CAPTURE=cmd/starter/default.pgo sh bench/run.sh
pgo-compare:  ## the same bench without and with the profile
	PGO=off sh bench/run.sh && PGO=cmd/starter/default.pgo sh bench/run.sh
