package app

import (
	"context"
	"io"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

type health struct {
	pool          *pgxpool.Pool
	draining      atomic.Bool
	identityReady func(context.Context) bool
}

func (h *health) live(w http.ResponseWriter, _ *http.Request) {
	writeHealth(w, true)
}

func (h *health) ready(w http.ResponseWriter, r *http.Request) {
	if h.draining.Load() {
		writeHealth(w, false)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), time.Second)
	defer cancel()
	up := h.pool.Ping(ctx) == nil
	if up && h.identityReady != nil {
		up = h.identityReady(ctx)
	}
	writeHealth(w, up && !h.draining.Load())
}

func writeHealth(w http.ResponseWriter, up bool) {
	w.Header().Set("Content-Type", "application/json")
	if up {
		_, _ = io.WriteString(w, `{"status":"UP"}`)
		return
	}
	w.WriteHeader(http.StatusServiceUnavailable)
	_, _ = io.WriteString(w, `{"status":"DOWN"}`)
}

func managementMux(h *health) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /actuator/health", h.ready)
	mux.HandleFunc("GET /actuator/health/liveness", h.live)
	mux.HandleFunc("GET /actuator/health/readiness", h.ready)
	return mux
}
