package httpx

import (
	"net/http"
	"strings"
	"sync/atomic"
)

// Admission bounds concurrent business requests without queuing. Operational
// endpoints remain available when all permits are held.
func Admission(max int, next http.Handler) http.Handler {
	return NewAdmissionGate(max).Middleware(next)
}

// AdmissionGate bounds concurrent requests and records capacity rejections.
type AdmissionGate struct {
	permits  chan struct{}
	rejected atomic.Uint64
}

// NewAdmissionGate constructs a gate for one serving process.
func NewAdmissionGate(max int) *AdmissionGate {
	return &AdmissionGate{permits: make(chan struct{}, max)}
}

// InFlight returns the current number of held permits.
func (g *AdmissionGate) InFlight() int { return len(g.permits) }

// Rejections returns the cumulative number of capacity rejections.
func (g *AdmissionGate) Rejections() uint64 { return g.rejected.Load() }

// Middleware admits requests without queuing and leaves operational routes available.
func (g *AdmissionGate) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		if strings.HasPrefix(path, "/health/") || path == "/.well-known/jwks.json" ||
			path == "/docs" || strings.HasPrefix(path, "/docs/") || strings.HasPrefix(path, "/swagger-ui/") {
			next.ServeHTTP(w, r)
			return
		}
		select {
		case g.permits <- struct{}{}:
			defer func() { <-g.permits }()
			next.ServeHTTP(w, r)
		default:
			g.rejected.Add(1)
			w.Header().Set("Retry-After", "1")
			WriteProblem(w, r, http.StatusServiceUnavailable, "", "Too many requests, try again later")
		}
	})
}
