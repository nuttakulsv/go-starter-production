package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nuttakulsv/go-starter-production/internal/localpg"
	"github.com/nuttakulsv/go-starter-production/internal/localpg/testpg"
	"github.com/nuttakulsv/go-starter-production/internal/postgres"
	"go.uber.org/goleak"
)

var database *localpg.Postgres

func TestMain(m *testing.M) {
	code := testpg.Run(m, &database)
	if err := goleak.Find(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		code = 1
	}
	os.Exit(code)
}

func localListener(t *testing.T) net.Listener {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	return listener
}

func get(t *testing.T, client *http.Client, base, path string) (int, string) {
	t.Helper()
	res, err := client.Get(base + path)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return res.StatusCode, string(body)
}

func waitStatus(t *testing.T, client *http.Client, base, path string, want int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		res, err := client.Get(base + path)
		if err == nil {
			_ = res.Body.Close()
			if res.StatusCode == want {
				return
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("%s did not return %d", path, want)
}

func runFixture(t *testing.T, pg *localpg.Postgres, docs bool) (string, string, context.CancelFunc, <-chan error) {
	t.Helper()
	public, management := localListener(t), localListener(t)
	publicPort := public.Addr().(*net.TCPAddr).Port
	managementPort := management.Addr().(*net.TCPAddr).Port
	_ = public.Close()
	_ = management.Close()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	cfg := Config{
		AppEnv: "dev", Target: TargetAll, Port: publicPort, ManagementPort: managementPort,
		Database: postgres.Config{URL: pg.URL(), MaxConns: 2}, SwaggerEnabled: docs,
		ShutdownPropagationDelay: time.Second,
		JWTPrivateKeyFile:        privateKeyFile(t), AccessTokenTTL: 15 * time.Minute, RefreshTokenTTL: 30 * 24 * time.Hour, HashConcurrency: 1, BodyLimit: 102400, RateLimitMax: 100, AuthRateLimitMax: 10, MaxInFlight: 64,
	}
	go func() {
		done <- Run(ctx, cfg)
		close(done)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(35 * time.Second):
			t.Error("server did not terminate")
		}
	})
	return "http://127.0.0.1:" + strconv.Itoa(publicPort),
		"http://127.0.0.1:" + strconv.Itoa(managementPort), cancel, done
}

func waitStop(t *testing.T, done <-chan error) {
	t.Helper()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(35 * time.Second):
		t.Fatal("server did not stop")
	}
}

func TestRunHealthDocsAndCleanStop(t *testing.T) {
	defer goleak.VerifyNone(t, goleak.IgnoreCurrent())
	transport := &http.Transport{DisableKeepAlives: true}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 2 * time.Second}

	public, management, cancel, done := runFixture(t, database, true)
	waitStatus(t, client, public, "/health/ready", 200)
	if code, body := get(t, client, public, "/health/live"); code != 200 || body != `{"status":"UP"}` {
		t.Fatalf("live=%d %s", code, body)
	}
	if code, body := get(t, client, management, "/actuator/health"); code != 200 || body != `{"status":"UP"}` {
		t.Fatalf("management health=%d %s", code, body)
	}
	if code, _ := get(t, client, public, "/actuator/health"); code != 401 {
		t.Fatalf("management route on public listener: %d", code)
	}
	if code, body := get(t, client, public, "/docs"); code != 200 || !strings.Contains(body, "swagger-ui-dist@5.36.0") ||
		!strings.Contains(body, "integrity=") {
		t.Fatalf("docs=%d %s", code, body)
	}
	if code, body := get(t, client, public, "/docs/json"); code != 200 {
		t.Fatalf("OpenAPI=%d %s", code, body)
	} else {
		var doc struct {
			Paths map[string]map[string]json.RawMessage
		}
		if err := json.Unmarshal([]byte(body), &doc); err != nil || doc.Paths["/v1/users/me/password"]["post"] == nil {
			t.Fatal("OpenAPI missing password-change route")
		}
	}

	cancel()
	waitStatus(t, client, public, "/health/ready", 503)
	if code, body := get(t, client, public, "/health/ready"); code != 503 || body != `{"status":"DOWN"}` {
		t.Fatalf("draining readiness=%d %s", code, body)
	}
	if code, body := get(t, client, public, "/health/live"); code != 200 || body != `{"status":"UP"}` {
		t.Fatalf("draining liveness=%d %s", code, body)
	}
	waitStop(t, done)

	// Verify a second complete lifecycle and a real dependency outage.
	outageDB, err := localpg.Start(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := outageDB.Stop(); err != nil {
			t.Error(err)
		}
	}()
	public, _, cancel, done = runFixture(t, outageDB, false)
	waitStatus(t, client, public, "/health/ready", 200)
	if code, _ := get(t, client, public, "/docs"); code != 404 {
		t.Fatalf("disabled docs=%d", code)
	}
	if code, _ := get(t, client, public, "/docs/json"); code != 404 {
		t.Fatalf("disabled OpenAPI=%d", code)
	}
	if err := outageDB.Stop(); err != nil {
		t.Fatal(err)
	}
	if code, body := get(t, client, public, "/health/ready"); code != 503 || body != `{"status":"DOWN"}` {
		t.Fatalf("outage readiness=%d %s", code, body)
	}
	if code, body := get(t, client, public, "/health/live"); code != 200 || body != `{"status":"UP"}` {
		t.Fatalf("outage liveness=%d %s", code, body)
	}
	cancel()
	waitStop(t, done)
}

func TestServeDrainsInFlight(t *testing.T) {
	defer goleak.VerifyNone(t, goleak.IgnoreCurrent())
	pool, err := postgres.Open(context.Background(), postgres.Config{URL: database.URL(), MaxConns: 2})
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	listener := localListener(t)
	h := &health{pool: pool}
	mux := http.NewServeMux()
	registerPublicRoutes(mux.Handle, Config{}, h, nil, nil)
	entered := make(chan struct{})
	release := make(chan struct{})
	mux.HandleFunc("GET /held", func(w http.ResponseWriter, r *http.Request) {
		close(entered)
		select {
		case <-release:
			_, _ = io.WriteString(w, "finished")
		case <-r.Context().Done():
			t.Error("active request canceled during graceful drain")
		}
	})
	server := newServer(mux)
	if server.ReadHeaderTimeout != 5*time.Second || server.ReadTimeout != 15*time.Second ||
		server.WriteTimeout != 20*time.Second || server.IdleTimeout != 60*time.Second || server.MaxHeaderBytes != 32<<10 {
		t.Fatal("server timeouts differ from design")
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- serve(ctx, h, 100*time.Millisecond, listenerServer{listener, server})
		close(done)
	}()
	releaseOnce := sync.OnceFunc(func() { close(release) })
	defer func() {
		cancel()
		releaseOnce()
		waitStop(t, done)
	}()

	transport := &http.Transport{DisableKeepAlives: true}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 2 * time.Second}
	base := "http://" + listener.Addr().String()
	result := make(chan string, 1)
	go func() {
		res, err := client.Get(base + "/held")
		if err != nil {
			result <- err.Error()
			return
		}
		defer res.Body.Close()
		body, _ := io.ReadAll(res.Body)
		result <- string(body)
	}()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("held request never reached handler")
	}
	cancel()
	waitStatus(t, client, base, "/health/ready", 503)
	// Release after the propagation interval, while Shutdown is waiting.
	time.Sleep(150 * time.Millisecond)
	releaseOnce()
	if body := <-result; body != "finished" {
		t.Fatalf("in-flight request returned %q", body)
	}
	waitStop(t, done)
}

func TestServeForcedClose(t *testing.T) {
	listener := localListener(t)
	entered, canceled := make(chan struct{}), make(chan struct{})
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(entered)
		<-r.Context().Done()
		close(canceled)
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- serveWithTimeout(ctx, &health{}, 0, 100*time.Millisecond, listenerServer{listener, newServer(handler)})
		close(done)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Error("forced shutdown never returned")
		}
	})
	transport := &http.Transport{DisableKeepAlives: true}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 3 * time.Second}
	result := make(chan error, 1)
	go func() {
		res, err := client.Get("http://" + listener.Addr().String())
		if res != nil {
			_ = res.Body.Close()
		}
		result <- err
	}()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("request did not reach handler")
	}
	start := time.Now()
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("forced shutdown: %v", err)
		}
		if elapsed := time.Since(start); elapsed < 100*time.Millisecond {
			t.Fatalf("shutdown closed before its deadline: %s", elapsed)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("shutdown did not force-close")
	}
	select {
	case <-canceled:
	default:
		t.Fatal("shutdown returned before the forced request unwound")
	}
	select {
	case err := <-result:
		if err == nil {
			t.Fatal("forced-closed request unexpectedly completed")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("client did not see forced close")
	}
}
