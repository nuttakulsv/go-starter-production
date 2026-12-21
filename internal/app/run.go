package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"time"

	"github.com/nuttakulsv/go-starter-production/internal/httpx"
	"github.com/nuttakulsv/go-starter-production/internal/identity"
	"github.com/nuttakulsv/go-starter-production/internal/postgres"
	"github.com/nuttakulsv/go-starter-production/internal/token"
	"github.com/nuttakulsv/go-starter-production/internal/users"
	"golang.org/x/sync/errgroup"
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

func run(ctx context.Context, cfg Config, public, management net.Listener) error {
	if cfg.Target == TargetAPI && cfg.IdentityURL == nil {
		return errors.New("IDENTITY_URL is required for the api target")
	}
	startupCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	pool, err := postgres.Open(startupCtx, cfg.Database)
	if err != nil {
		return err
	}
	defer pool.Close()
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
		remote := identity.NewClient(cfg.IdentityURL, client)
		sessions = remote
		cache := token.NewRemoteCache(cfg.IdentityURL, client)
		defer cache.Wait()
		verifier = cache
		h.identityReady = remote.Ready
	} else {
		service, keys, err := localIdentity(startupCtx, cfg, pool)
		if err != nil {
			return err
		}
		sessions, verifier = service, keys
	}
	if cfg.Target == TargetIdentity {
		registerHealth(mux.Handle, h)
		identity.RegisterPrivateRoutes(mux.Handle, sessions)
		mux.Handle("GET /.well-known/jwks.json", verifier)
	} else {
		registerPublicRoutes(mux.Handle, cfg, h, sessions, verifier)
	}
	handler := httpx.ProblemMux(mux)
	if cfg.Target != TargetIdentity {
		handler = token.Bearer(verifier, pool, handler)
	}
	handler = httpx.Admission(cfg.MaxInFlight, httpx.SecurityHeaders(handler))
	if cfg.Target != TargetIdentity {
		var trusted []netip.Prefix
		if cfg.TrustProxy == "native" {
			trusted = cfg.TrustedProxies
		}
		limiter := httpx.NewRateLimiter(cfg.RateLimitMax, cfg.AuthRateLimitMax, trusted)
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
	if cfg.Target != TargetIdentity {
		handler = httpx.CORS(cfg.CORSOrigins, handler)
	}
	if public == nil {
		host := ""
		if cfg.Target == TargetIdentity && cfg.AppEnv == "dev" {
			host = "127.0.0.1"
		}
		public, err = new(net.ListenConfig).Listen(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(cfg.Port)))
		if err != nil {
			return fmt.Errorf("public listener: %w", err)
		}
		defer public.Close()
	}
	if management == nil {
		managementHost := ""
		if cfg.AppEnv == "dev" {
			managementHost = "127.0.0.1"
		}
		management, err = new(net.ListenConfig).Listen(ctx, "tcp", net.JoinHostPort(managementHost, strconv.Itoa(cfg.ManagementPort)))
		if err != nil {
			return fmt.Errorf("management listener: %w", err)
		}
		defer management.Close()
	}
	cancel()
	slog.Info("Listening", "target", cfg.Target, "public", public.Addr().String(), "management", management.Addr().String())
	return serve(ctx, h, cfg.ShutdownPropagationDelay,
		listenerServer{public, newServer(handler)},
		listenerServer{management, newServer(httpx.SecurityHeaders(httpx.ProblemMux(managementMux(h))))})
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
	handler = httpx.RequestIDs(httpx.Recover(handler))
	return &http.Server{
		Handler: handler, ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 15 * time.Second, WriteTimeout: 20 * time.Second,
		IdleTimeout: 60 * time.Second, MaxHeaderBytes: 32 << 10,
	}
}

type listenerServer struct {
	listener net.Listener
	server   *http.Server
}

func serve(ctx context.Context, h *health, propagationDelay time.Duration, listeners ...listenerServer) error {
	group, runCtx := errgroup.WithContext(ctx)
	for _, endpoint := range listeners {
		group.Go(func() error {
			err := endpoint.server.Serve(endpoint.listener)
			if errors.Is(err, http.ErrServerClosed) {
				return nil
			}
			return err
		})
	}
	group.Go(func() error {
		<-runCtx.Done()
		h.draining.Store(true)
		// Existing request contexts remain independent of runCtx during drain.
		time.Sleep(propagationDelay)
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		var shutdown errgroup.Group
		for _, endpoint := range listeners {
			shutdown.Go(func() error {
				if err := endpoint.server.Shutdown(shutdownCtx); err != nil {
					return errors.Join(err, endpoint.server.Close())
				}
				return nil
			})
		}
		return shutdown.Wait()
	})
	return group.Wait()
}
