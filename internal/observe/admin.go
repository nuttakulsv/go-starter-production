package observe

import (
	"net/http"
	"net/http/pprof"
)

// AdminMux explicitly registers management endpoints on an isolated mux.
func AdminMux(live, ready http.HandlerFunc, metrics *Metrics) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /actuator/health", ready)
	mux.HandleFunc("GET /actuator/health/liveness", live)
	mux.HandleFunc("GET /actuator/health/readiness", ready)
	mux.Handle("GET /actuator/prometheus", metrics.Handler())
	mux.HandleFunc("GET /debug/pprof/", pprof.Index)
	mux.HandleFunc("GET /debug/pprof/cmdline", pprof.Cmdline)
	mux.HandleFunc("GET /debug/pprof/profile", pprof.Profile)
	mux.HandleFunc("GET /debug/pprof/symbol", pprof.Symbol)
	mux.HandleFunc("POST /debug/pprof/symbol", pprof.Symbol)
	mux.HandleFunc("GET /debug/pprof/trace", pprof.Trace)
	return mux
}
