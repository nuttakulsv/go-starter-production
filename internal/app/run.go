package app

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"time"

	"github.com/nuttakulsv/go-starter-production/internal/httpx"
	"github.com/nuttakulsv/go-starter-production/internal/identity"
	"github.com/nuttakulsv/go-starter-production/internal/observe"
	"github.com/nuttakulsv/go-starter-production/internal/postgres"
	"github.com/nuttakulsv/go-starter-production/internal/token"
	"github.com/nuttakulsv/go-starter-production/internal/users"
	"go.opentelemetry.io/otel/trace"
)

// Run opens the database and starts the public and management listeners.
// Cancellation initiates a graceful drain before the pool closes.
func Run(ctx context.Context, cfg Config) error {
	return run(ctx, cfg, nil, nil)
}

// RunOnListeners runs the application on already-bound public and management
// listeners, transferring ownership of both to the application.
func RunOnListeners(ctx context.Context, cfg Config, public, management net.Listener) error {
	defer public.Close()
	defer management.Close()
	return run(ctx, cfg, public, management)
}

func run(ctx context.Context, cfg Config, public, management net.Listener) (err error) {
	if cfg.Target == TargetAPI && cfg.IdentityURL == nil {
		return errors.New("IDENTITY_URL is required for the api target")
	}
	if err := validateInternalToken(cfg.Target, cfg.InternalToken); err != nil {
		return err
	}
	startupCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	logger := observe.NewLogger(os.Stderr, cfg.LogLevel)
	access := logger
	if cfg.HTTPLogLevel != nil {
		access = observe.NewLogger(os.Stderr, *cfg.HTTPLogLevel)
	}
	startupCtx = httpx.WithLogger(startupCtx, logger.With("target", cfg.Target))
	var tracer trace.Tracer
	if !cfg.TracingDisabled {
		tracing, err := observe.NewTracing(startupCtx, string(cfg.Target), cfg.TraceSamplingProbability)
		if err != nil {
			return err
		}
		defer func() { err = errors.Join(err, tracing.Shutdown()) }()
		tracer = tracing.Tracer()
	}
	metrics := observe.NewMetrics()
	pool, err := postgres.Open(startupCtx, cfg.Database)
	if err != nil {
		return err
	}
	defer pool.Close()
	metrics.RegisterPool(pool)
	// The API target uses restricted credentials. Identity owns schema changes.
	if cfg.Target != TargetAPI {
		if err := postgres.Migrate(startupCtx, pool); err != nil {
			return fmt.Errorf("database migration failed: %w", err)
		}
	}
	h := &health{pool: pool}
	mux := http.NewServeMux()
	var sessions identity.Sessions
	var verifier keySource
	if cfg.Target == TargetAPI {
		client := identity.NewHTTPClient()
		defer client.CloseIdleConnections()
		remote := identity.NewClient(cfg.IdentityURL, client, cfg.InternalToken)
		sessions = remote
		cache := token.NewRemoteCache(cfg.IdentityURL, client)
		defer cache.Wait()
		verifier = cache
		h.identityReady = remote.Ready
	} else {
		service, keys, err := localIdentity(startupCtx, cfg, pool, metrics.IdentityHooks())
		if err != nil {
			return err
		}
		sessions, verifier = service, keys
		metrics.RegisterHashGate(service)
	}
	if cfg.Target == TargetIdentity {
		registerHealth(mux.Handle, h)
		identity.RegisterPrivateRoutes(mux.Handle, sessions, verifier)
		mux.Handle("GET /.well-known/jwks.json", verifier)
	} else {
		registerPublicRoutes(mux.Handle, cfg, h, sessions, verifier)
	}
	handler := httpx.ProblemMux(mux)
	if cfg.Target != TargetIdentity {
		handler = token.Bearer(verifier, pool, handler)
	}
	admission := httpx.NewAdmissionGate(cfg.MaxInFlight)
	metrics.RegisterAdmission(admission)
	if cfg.Target != TargetIdentity {
		var trusted []netip.Prefix
		if cfg.TrustProxy == "native" {
			trusted = cfg.TrustedProxies
		}
		limiter := httpx.NewRateLimiter(cfg.RateLimitMax, cfg.AuthRateLimitMax, trusted)
		metrics.RegisterRateLimiter(limiter)
		sweepCtx, stopSweep := context.WithCancel(ctx)
		swept := make(chan struct{})
		go func() {
			defer close(swept)
			limiter.Sweep(sweepCtx)
		}()
		defer func() {
			stopSweep()
			<-swept
		}()
		handler = limiter.Middleware(handler)
	}
	handler = httpx.BodyLimit(cfg.BodyLimit, handler)
	if cfg.Target == TargetIdentity {
		handler = identity.AuthenticateWorkload(cfg.InternalToken, handler)
	} else {
		handler = httpx.CORS(cfg.CORSOrigins, handler)
	}
	if public == nil {
		public, err = new(net.ListenConfig).Listen(ctx, "tcp", net.JoinHostPort(cfg.BindAddress, strconv.Itoa(cfg.Port)))
		if err != nil {
			return fmt.Errorf("public listener: %w", err)
		}
		defer public.Close()
	}
	if management == nil {
		management, err = new(net.ListenConfig).Listen(ctx, "tcp", net.JoinHostPort(cfg.ManagementBindAddress, strconv.Itoa(cfg.ManagementPort)))
		if err != nil {
			return fmt.Errorf("management listener: %w", err)
		}
		defer management.Close()
	}
	cancel()
	logger.Info("Listening", "target", cfg.Target, "public", public.Addr().String(), "management", management.Addr().String())
	admin := observe.AdminMux(h.live, h.ready, metrics, cfg.PprofEnabled)
	// Admission is the outermost business layer: past MAX_IN_FLIGHT a request is
	// rejected before it costs a span, a log line or a histogram sample, which
	// kept about 40% more goodput at twice the sustainable load (bench/ -overload 2).
	// Rejections are counted by the admission metric instead.
	publicChain := httpx.SecurityHeaders(admission.Middleware(observe.Instrument(mux, handler, tracer, metrics, logger, access, string(cfg.Target))))
	return serve(ctx, h, cfg.ShutdownPropagationDelay,
		listenerServer{public, newServer(publicChain)},
		listenerServer{management, newServer(observe.Instrument(admin, httpx.SecurityHeaders(httpx.ProblemMux(admin)), tracer, metrics, logger, access, string(cfg.Target)))})
}

func registerHealth(register func(string, http.Handler), h *health) {
	register("GET /health/live", http.HandlerFunc(h.live))
	register("GET /health/ready", http.HandlerFunc(h.ready))
}

func registerPublicRoutes(register func(string, http.Handler), cfg Config, h *health, sessions identity.Sessions, verifier keySource) {
	registerHealth(register, h)
	if cfg.SwaggerEnabled {
		registerDocs(register)
	}
	if cfg.Target == TargetAll || cfg.Target == TargetAPI {
		identity.RegisterRoutes(register, sessions)
		users.RegisterRoutes(register, h.pool)
		register("GET /.well-known/jwks.json", verifier)
	}
}

func newServer(handler http.Handler) *http.Server {
	return &http.Server{
		Handler: handler, ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 15 * time.Second, WriteTimeout: 20 * time.Second,
		IdleTimeout: 60 * time.Second, MaxHeaderBytes: 32 << 10,
	}
}
