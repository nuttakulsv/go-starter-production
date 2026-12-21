package users

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/nuttakulsv/go-starter-production/internal/httpx"
	"github.com/nuttakulsv/go-starter-production/internal/token"
)

type routes struct {
	pool *pgxpool.Pool
}

// RegisterRoutes binds the user routes behind token.Bearer.
func RegisterRoutes(register func(string, http.Handler), pool *pgxpool.Pool) {
	u := routes{pool: pool}
	register("GET /v1/users/me", http.HandlerFunc(u.me))
	register("PATCH /v1/users/me", http.HandlerFunc(u.updateMe))
	register("GET /v1/users", token.RequireRole("admin", http.HandlerFunc(u.list)))
}

type updateProfileRequest struct {
	Name *string `json:"name"`
}

func (u routes) me(w http.ResponseWriter, r *http.Request) {
	claims, _ := token.Current(r.Context())
	user, err := find(r.Context(), u.pool, claims.Subject)
	writeResult(w, r, user, err)
}

func (u routes) updateMe(w http.ResponseWriter, r *http.Request) {
	var body updateProfileRequest
	if !httpx.DecodeRequest(w, r, &body) {
		return
	}
	var v httpx.Validation
	v.Name(body.Name)
	if v.WriteIfInvalid(w, r) {
		return
	}
	claims, _ := token.Current(r.Context())
	user, err := rename(r.Context(), u.pool, claims.Subject, *body.Name)
	writeResult(w, r, user, err)
}

func pagination(query url.Values) (page, limit int, issues httpx.Validation) {
	page = queryRange(query, &issues, "page", 1, 1, 1_000_000)
	limit = queryRange(query, &issues, "limit", 20, 1, 100)
	return
}

func queryRange(query url.Values, v *httpx.Validation, name string, fallback, min, max int) int {
	if !query.Has(name) {
		return fallback
	}
	n, err := strconv.ParseInt(query.Get(name), 10, 32)
	if err != nil {
		v.Add(name, "has an invalid value")
		return fallback
	}
	v.Range(name, int(n), min, max)
	return int(n)
}

func (u routes) list(w http.ResponseWriter, r *http.Request) {
	page, limit, issues := pagination(r.URL.Query())
	if issues.WriteIfInvalid(w, r) {
		return
	}
	result, err := list(r.Context(), u.pool, page, limit)
	writeResult(w, r, result, err)
}

func writeResult(w http.ResponseWriter, r *http.Request, result any, err error) {
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		// A deletion between bearer validation and the operation can still
		// leave no row to read or update.
		httpx.WriteProblem(w, r, http.StatusNotFound, "NOT_FOUND", "User no longer exists")
	case err != nil:
		slog.Error("User operation failed", "requestId", httpx.RequestID(r.Context()))
		httpx.WriteProblem(w, r, http.StatusInternalServerError, "", "Something went wrong on our side.")
	default:
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(result)
	}
}
