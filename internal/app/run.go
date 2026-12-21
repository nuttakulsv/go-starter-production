package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/nuttakulsv/go-starter-production/internal/httpx"
	"github.com/nuttakulsv/go-starter-production/internal/postgres"
	"golang.org/x/sync/errgroup"
)

// Run opens the database and starts the public and management listeners.
// Cancellation initiates a graceful drain before the pool closes.
func Run(ctx context.Context, cfg Config) error {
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
	public, err := net.Listen("tcp", net.JoinHostPort("", strconv.Itoa(cfg.Port)))
	if err != nil {
		return fmt.Errorf("public listener: %w", err)
	}
	defer public.Close()
	managementHost := ""
	if cfg.AppEnv == "dev" {
		managementHost = "127.0.0.1"
	}
	management, err := net.Listen("tcp", net.JoinHostPort(managementHost, strconv.Itoa(cfg.ManagementPort)))
	if err != nil {
		return fmt.Errorf("management listener: %w", err)
	}
	defer management.Close()
	cancel()

	h := &health{pool: pool}
	slog.Info("Listening", "target", cfg.Target, "public", public.Addr().String(), "management", management.Addr().String())
	return serve(ctx, h, cfg.ShutdownPropagationDelay,
		listenerServer{public, newServer(publicMux(cfg, h))},
		listenerServer{management, newServer(managementMux(h))})
}

func newServer(mux *http.ServeMux) *http.Server {
	handler := httpx.RequestIDs(httpx.SecurityHeaders(httpx.Recover(httpx.ProblemMux(mux))))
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
