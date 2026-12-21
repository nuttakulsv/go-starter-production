package observe

import (
	"net/http"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/nuttakulsv/go-starter-production/internal/httpx"
	"github.com/nuttakulsv/go-starter-production/internal/identity"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// Metrics owns a private registry and the identity and HTTP instruments for one target.
type Metrics struct {
	registry      *prometheus.Registry
	requests      *prometheus.HistogramVec
	loginFailures prometheus.Counter
	refreshReuse  prometheus.Counter
}

// NewMetrics registers the common collectors and zero-valued authentication counters.
func NewMetrics() *Metrics {
	m := &Metrics{
		registry: prometheus.NewRegistry(),
		requests: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name: "http_server_requests_seconds", Help: "Duration of completed HTTP requests.",
		}, []string{"method", "route", "status"}),
		loginFailures: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "auth_login_failures_total", Help: "Logins rejected for invalid credentials.",
		}),
		refreshReuse: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "auth_refresh_reuse_total", Help: "Refresh replays with committed family revocation.",
		}),
	}
	m.registry.MustRegister(collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
		m.requests, m.loginFailures, m.refreshReuse)
	return m
}

// IdentityHooks supplies the counters to the local identity service only.
func (m *Metrics) IdentityHooks() identity.Metrics {
	return identity.Metrics{LoginFailure: m.loginFailures.Inc, RefreshReuse: m.refreshReuse.Inc}
}

// Handler exposes only this target's registry.
func (m *Metrics) Handler() http.Handler {
	return promhttp.HandlerFor(m.registry, promhttp.HandlerOpts{})
}

// RegisterPool exposes the pgx connection counts and cumulative acquisition waits.
func (m *Metrics) RegisterPool(pool *pgxpool.Pool) {
	m.gauge("pgx_pool_connections_acquired", "Acquired pool connections.", func() float64 { return float64(pool.Stat().AcquiredConns()) })
	m.gauge("pgx_pool_connections_idle", "Idle pool connections.", func() float64 { return float64(pool.Stat().IdleConns()) })
	m.gauge("pgx_pool_connections_total", "Total pool connections.", func() float64 { return float64(pool.Stat().TotalConns()) })
	m.gauge("pgx_pool_connections_max", "Maximum pool connections.", func() float64 { return float64(pool.Stat().MaxConns()) })
	m.gauge("pgx_pool_acquire_wait_count", "Successful acquires that waited for a connection.", func() float64 { return float64(pool.Stat().EmptyAcquireCount()) })
	m.gauge("pgx_pool_acquire_wait_seconds", "Cumulative time waiting for a connection.", func() float64 { return pool.Stat().EmptyAcquireWaitTime().Seconds() })
}

// RegisterAdmission exposes the business-request capacity gate.
func (m *Metrics) RegisterAdmission(gate *httpx.AdmissionGate) {
	m.gauge("http_admission_in_flight", "Requests holding an admission permit.", func() float64 { return float64(gate.InFlight()) })
	m.counter("http_admission_rejections_total", "Requests rejected by the admission gate.", gate.Rejections)
}

// RegisterRateLimiter exposes public rate-limit rejections.
func (m *Metrics) RegisterRateLimiter(limiter *httpx.RateLimiter) {
	m.counter("http_rate_limit_rejections_total", "Requests rejected by the rate limiter.", limiter.Rejections)
}

// RegisterHashGate exposes the identity service's password-work capacity.
func (m *Metrics) RegisterHashGate(service *identity.Service) {
	m.gauge("argon2_gate_active", "Active Argon2 operations.", func() float64 {
		active, _ := service.HashLoad()
		return float64(active)
	})
	m.gauge("argon2_gate_waiting", "Queued Argon2 operations.", func() float64 {
		_, waiting := service.HashLoad()
		return float64(waiting)
	})
	m.counter("argon2_gate_rejections_total", "Password operations rejected for lack of capacity.", service.HashRejections)
}

func (m *Metrics) gauge(name, help string, value func() float64) {
	m.registry.MustRegister(prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: name, Help: help}, value))
}

func (m *Metrics) counter(name, help string, value func() uint64) {
	m.registry.MustRegister(prometheus.NewCounterFunc(prometheus.CounterOpts{Name: name, Help: help}, func() float64 { return float64(value()) }))
}
