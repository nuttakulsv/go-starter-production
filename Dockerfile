# syntax=docker/dockerfile:1
FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY . .
# Static binary; cmd/starter/default.pgo is picked up automatically when present.
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/starter ./cmd/starter

# No shell, no package manager, runs as uid 65532.
FROM gcr.io/distroless/static:nonroot
COPY --from=build /out/starter /starter
ENV APP_ENV=prod
EXPOSE 8080 8081
HEALTHCHECK --timeout=3s CMD ["/starter", "-healthcheck"]
ENTRYPOINT ["/starter"]
