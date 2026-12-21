package httpx

import (
	"net/http"
	"strings"
)

// Admission bounds concurrent business requests without queuing. Operational
// endpoints remain available when all permits are held.
func Admission(max int, next http.Handler) http.Handler {
	permits := make(chan struct{}, max)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		if strings.HasPrefix(path, "/health/") || path == "/.well-known/jwks.json" ||
			path == "/docs" || strings.HasPrefix(path, "/docs/") || strings.HasPrefix(path, "/swagger-ui/") {
			next.ServeHTTP(w, r)
			return
		}
		select {
		case permits <- struct{}{}:
			defer func() { <-permits }()
			next.ServeHTTP(w, r)
		default:
			w.Header().Set("Retry-After", "1")
			WriteProblem(w, r, http.StatusServiceUnavailable, "", "Too many requests, try again later")
		}
	})
}
