package observe

import (
	"net/http"
	"net/http/pprof"
)

// AdminMux explicitly registers management endpoints on an isolated mux.
// pprof is registered only when enabled: never on http.DefaultServeMux.
func AdminMux(live, ready http.HandlerFunc, metrics *Metrics, pprofEnabled bool) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /actuator/health", ready)
	mux.HandleFunc("GET /actuator/health/liveness", live)
	mux.HandleFunc("GET /actuator/health/readiness", ready)
	mux.Handle("GET /actuator/prometheus", metrics.Handler())
	if !pprofEnabled {
		return mux
	}
	mux.HandleFunc("GET /debug/pprof/", pprof.Index)
	mux.HandleFunc("GET /debug/pprof/cmdline", pprof.Cmdline)
	mux.HandleFunc("GET /debug/pprof/profile", pprof.Profile)
	mux.HandleFunc("GET /debug/pprof/symbol", pprof.Symbol)
	mux.HandleFunc("POST /debug/pprof/symbol", pprof.Symbol)
	mux.HandleFunc("GET /debug/pprof/trace", pprof.Trace)
	return mux
}
