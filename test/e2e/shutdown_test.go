package e2e

import (
	"context"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Hold a real profile write on a PostgreSQL row lock, then deliver SIGTERM
// through the same signal.NotifyContext used by cmd/starter.
func TestShutdownCommitsInFlight(t *testing.T) {
	var target topology
	for _, candidate := range topologies {
		if candidate.name == "all" {
			target = candidate
			break
		}
	}
	if target.pool == nil {
		t.Skip("requires local database and listeners")
	}
	cfg := target.config
	cfg.ShutdownPropagationDelay = 500 * time.Millisecond
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM)
	defer stop()
	base, management, done, err := launch(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		stop()
		client.CloseIdleConnections()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(35 * time.Second):
			t.Error("application never drained")
		}
	})
	if err := awaitReady(base, done); err != nil {
		t.Fatal(err)
	}
	email := uniqueEmail()
	pair := expectPair(t, rawRequest("POST", base, "/v1/auth/register",
		strings.NewReader(`{"email":"`+email+`","password":"`+originalPassword+`","name":"Before"}`),
		map[string]string{"Content-Type": "application/json"}), 201)
	tx, err := target.pool.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if _, err := tx.Exec(t.Context(), "SELECT id FROM users WHERE email = $1 FOR UPDATE", email); err != nil {
		t.Fatal(err)
	}
	result := make(chan reply, 1)
	go func() {
		result <- rawRequest("PATCH", base, "/v1/users/me", strings.NewReader(`{"name":"After"}`),
			map[string]string{"Content-Type": "application/json", "Authorization": bearer(pair)})
	}()
	// The query must be waiting for our lock before we signal the process.
	waitCtx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	for {
		var blocked bool
		err := target.pool.QueryRow(waitCtx, `
			SELECT EXISTS (SELECT 1 FROM pg_stat_activity
			WHERE pid <> pg_backend_pid() AND wait_event_type = 'Lock'
			AND query LIKE 'UPDATE users SET name = $2%')`).Scan(&blocked)
		if err != nil {
			t.Fatal(err)
		}
		if blocked {
			break
		}
		select {
		case r := <-result:
			t.Fatalf("write returned before lock release: %d (%v)", r.status, r.err)
		case <-waitCtx.Done():
			t.Fatal("write never reached the database lock")
		case <-time.After(10 * time.Millisecond):
		}
	}

	process, err := os.FindProcess(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	if err := process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(cfg.ShutdownPropagationDelay)
	for {
		r := rawRequest("GET", management, "/actuator/health/readiness", nil, nil)
		if r.status == 503 {
			expect(t, r, 503, "")
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("readiness did not flip during propagation: %d (%v)", r.status, r.err)
		}
		time.Sleep(5 * time.Millisecond)
	}
	expect(t, rawRequest("GET", management, "/actuator/health/liveness", nil, nil), 200, "")
	// Release the row after the propagation interval, while Shutdown waits.
	time.Sleep(cfg.ShutdownPropagationDelay)
	if err := tx.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	select {
	case r := <-result:
		expect(t, r, http.StatusOK, "")
	case <-time.After(5 * time.Second):
		t.Fatal("in-flight write did not complete")
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("application did not stop after the write")
	}
	var name string
	if err := target.pool.QueryRow(t.Context(), "SELECT name FROM users WHERE email = $1", email).Scan(&name); err != nil || name != "After" {
		t.Fatalf("write did not commit: name=%q err=%v", name, err)
	}
}
