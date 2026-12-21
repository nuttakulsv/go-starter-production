package app

import (
	"context"
	"errors"
	"net"
	"net/http"
	"sync"
	"time"

	"golang.org/x/sync/errgroup"
)

type listenerServer struct {
	listener net.Listener
	server   *http.Server
}

func serve(ctx context.Context, h *health, propagationDelay time.Duration, listeners ...listenerServer) error {
	return serveWithTimeout(ctx, h, propagationDelay, 30*time.Second, listeners...)
}

// Shutdown does not cancel in-flight requests, and Close does not wait for
// handlers to unwind. Own their context and join them before releasing the
// resources they use, including on the forced-close path.
func serveWithTimeout(ctx context.Context, h *health, propagationDelay, shutdownTimeout time.Duration, listeners ...listenerServer) error {
	requestCtx, cancelRequests := context.WithCancel(context.Background())
	defer cancelRequests()
	var handlers sync.RWMutex
	stopped := false
	group, runCtx := errgroup.WithContext(ctx)
	for _, endpoint := range listeners {
		endpoint.server.BaseContext = func(net.Listener) context.Context { return requestCtx }
		next := endpoint.server.Handler
		endpoint.server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			handlers.RLock()
			defer handlers.RUnlock()
			if !stopped {
				next.ServeHTTP(w, r)
			}
		})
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
		time.Sleep(propagationDelay)
		shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		var shutdown errgroup.Group
		for _, endpoint := range listeners {
			shutdown.Go(func() error {
				if err := endpoint.server.Shutdown(shutdownCtx); err != nil {
					closeErr := endpoint.server.Close()
					cancelRequests()
					return errors.Join(err, closeErr)
				}
				return nil
			})
		}
		return shutdown.Wait()
	})
	err := group.Wait()
	cancelRequests()
	handlers.Lock()
	stopped = true
	handlers.Unlock()
	return err
}
