package token

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/nuttakulsv/go-starter-production/internal/httpx"
)

type claimsKey struct{}

// Current returns the identity authenticated by Bearer.
func Current(ctx context.Context) (Claims, bool) {
	claims, ok := ctx.Value(claimsKey{}).(Claims)
	return claims, ok
}

var bearerPattern = regexp.MustCompile("(?i)^Bearer ([a-zA-Z0-9._~+/-]+=*)$")

func publicPath(path string) bool {
	for _, prefix := range []string{"/v1/auth", "/health", "/docs", "/swagger-ui"} {
		if path == prefix || strings.HasPrefix(path, prefix+"/") {
			return true
		}
	}
	return path == "/error" || path == "/.well-known/jwks.json"
}

func rejectBearer(w http.ResponseWriter, r *http.Request, code, detail string) {
	w.Header().Set("WWW-Authenticate", "Bearer")
	httpx.WriteProblem(w, r, http.StatusUnauthorized, code, detail)
}

// AccessVerifier verifies access tokens using local or remote public keys.
type AccessVerifier interface {
	VerifyContext(context.Context, string, time.Time) (Claims, error)
}

// VerifyAuthorization verifies the bearer credential in a single header.
// The caller must also check the returned claims against the current user version.
func VerifyAuthorization(w http.ResponseWriter, r *http.Request, verifier AccessVerifier, headerName string) (Claims, bool) {
	header := r.Header.Get(headerName)
	if !strings.HasPrefix(strings.ToLower(header), "bearer") {
		rejectBearer(w, r, "AUTH_TOKEN_MISSING", "Missing bearer token")
		return Claims{}, false
	}
	matches := bearerPattern.FindStringSubmatch(header)
	if matches == nil || len(r.Header.Values(headerName)) != 1 {
		rejectBearer(w, r, "AUTH_TOKEN_INVALID", "Invalid access token")
		return Claims{}, false
	}
	claims, err := verifier.VerifyContext(r.Context(), matches[1], time.Now())
	if errors.Is(err, ErrUnavailable) {
		writeUnavailable(w, r)
		return Claims{}, false
	}
	if errors.Is(err, ErrExpired) {
		rejectBearer(w, r, "AUTH_TOKEN_EXPIRED", "Access token expired")
		return Claims{}, false
	}
	if err != nil {
		rejectBearer(w, r, "AUTH_TOKEN_INVALID", "Invalid access token")
		return Claims{}, false
	}
	return claims, true
}

// Bearer authenticates private routes before routing and checks the current
// token version using the user's primary key.
func Bearer(verifier AccessVerifier, pool *pgxpool.Pool, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if publicPath(r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}
		claims, ok := VerifyAuthorization(w, r, verifier, "Authorization")
		if !ok {
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		var version int32
		err := pool.QueryRow(ctx, "SELECT token_version FROM users WHERE id = $1", claims.Subject).Scan(&version)
		if errors.Is(err, pgx.ErrNoRows) || (err == nil && version != claims.Version) {
			rejectBearer(w, r, "AUTH_TOKEN_INVALID", "Invalid access token")
			return
		}
		if err != nil {
			httpx.WriteProblem(w, r, http.StatusInternalServerError, "", "Something went wrong on our side.")
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), claimsKey{}, claims)))
	})
}

// RequireRole restricts an authenticated operation to the specified role.
func RequireRole(role string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims, ok := Current(r.Context())
		if !ok || claims.Role != role {
			httpx.WriteProblem(w, r, http.StatusForbidden, "AUTH_FORBIDDEN", "Insufficient role")
			return
		}
		next.ServeHTTP(w, r)
	})
}
