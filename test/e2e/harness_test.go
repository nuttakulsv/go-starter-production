// Package e2e exercises the public API through real HTTP listeners.
package e2e

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/nuttakulsv/go-starter-production/internal/app"
	"github.com/nuttakulsv/go-starter-production/internal/identity"
	"github.com/nuttakulsv/go-starter-production/internal/localpg"
	"github.com/nuttakulsv/go-starter-production/internal/postgres"
)

var (
	bases      []string
	client     = &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{MaxIdleConnsPerHost: 24}}
	testPool   *pgxpool.Pool
	testKey    ed25519.PrivateKey
	testConfig app.Config
)

func TestMain(m *testing.M) {
	os.Exit(runTests(m))
}

func runTests(m *testing.M) (code int) {
	defer client.CloseIdleConnections()
	if base := os.Getenv("BASE_URL"); base != "" {
		bases = []string{strings.TrimRight(base, "/")}
		return m.Run()
	}
	dir, err := os.MkdirTemp("", "starter-e2e-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	db, err := localpg.Start(filepath.Join(dir, "postgres"))
	if err != nil {
		_ = os.RemoveAll(dir)
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer func() {
		if err := db.Stop(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			code = 1
			return
		}
		_ = os.RemoveAll(dir)
	}()

	_, testKey, err = ed25519.GenerateKey(rand.Reader)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	der, err := x509.MarshalPKCS8PrivateKey(testKey)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	keyFile := filepath.Join(dir, "key.pem")
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0600); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}

	cfg := app.Config{
		AppEnv: "dev", Target: app.TargetAll,
		Database:          postgres.Config{URL: db.URL(), MaxConns: 12},
		JWTPrivateKeyFile: keyFile, AccessTokenTTL: 15 * time.Minute,
		RefreshTokenTTL: 30 * 24 * time.Hour, HashConcurrency: 12,
		RateLimitMax: 1_000_000, AuthRateLimitMax: 1_000_000,
		MaxInFlight: 128, BodyLimit: 102400,
		AdminEmail: "seed-admin@example.com", AdminPassword: originalPassword,
		SwaggerEnabled: true, CORSOrigins: []string{"https://app.example.com"},
	}
	testConfig = cfg

	// Independent all-target instances use separate pools; the same key and
	// database model multiple issuer replicas.
	ctx, cancel := context.WithCancel(context.Background())
	var servers []<-chan error
	defer func() {
		cancel()
		client.CloseIdleConnections()
		for _, done := range servers {
			select {
			case err := <-done:
				if err != nil {
					fmt.Fprintln(os.Stderr, err)
					code = 1
				}
			case <-time.After(35 * time.Second):
				fmt.Fprintln(os.Stderr, "e2e server did not stop")
				code = 1
			}
		}
	}()

	for i := 0; i < 2; i++ {
		public, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		management, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			_ = public.Close()
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		base := "http://" + public.Addr().String()
		done := make(chan error, 1)
		servers = append(servers, done)
		go func() {
			done <- app.RunOnListeners(ctx, cfg, public, management)
			close(done)
		}()
		if err := awaitReady(base, done); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		bases = append(bases, base)
	}

	testPool, err = postgres.Open(context.Background(), cfg.Database)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer testPool.Close()
	return m.Run()
}

func awaitReady(base string, done <-chan error) error {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	for {
		probe, cancelProbe := context.WithTimeout(ctx, time.Second)
		req, err := http.NewRequestWithContext(probe, "GET", base+"/health/ready", nil)
		if err != nil {
			cancelProbe()
			return err
		}
		res, err := client.Do(req)
		if err == nil {
			_ = res.Body.Close()
			if res.StatusCode == 200 {
				cancelProbe()
				return nil
			}
		}
		cancelProbe()
		select {
		case err := <-done:
			return errors.Join(errors.New("server exited during startup"), err)
		case <-ctx.Done():
			return errors.New("server readiness timed out")
		case <-time.After(20 * time.Millisecond):
		}
	}
}

// startFixture isolates settings and rate counters from the shared replicas.
func startFixture(t *testing.T, configure func(*app.Config)) string {
	t.Helper()
	if testPool == nil {
		t.Skip("requires local application settings")
	}
	cfg := testConfig
	configure(&cfg)
	public, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	management, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		_ = public.Close()
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	base := "http://" + public.Addr().String()
	go func() {
		done <- app.RunOnListeners(ctx, cfg, public, management)
		close(done)
	}()
	t.Cleanup(func() {
		cancel()
		client.CloseIdleConnections()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(35 * time.Second):
			t.Error("fixture did not stop")
		}
	})
	if err := awaitReady(base, done); err != nil {
		t.Fatal(err)
	}
	return base
}

type reply struct {
	status int
	header http.Header
	body   []byte
	pair   identity.TokenPair
	code   string
	detail string
	err    error
}

func request(replica int, method, path string, body any, authorization string) reply {
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return reply{err: err}
		}
		reader = bytes.NewReader(data)
	}
	req, err := http.NewRequest(method, bases[replica%len(bases)]+path, reader)
	if err != nil {
		return reply{err: err}
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if authorization != "" {
		req.Header.Set("Authorization", authorization)
	}
	return send(req)
}

func send(req *http.Request) reply {
	res, err := client.Do(req)
	if err != nil {
		return reply{err: err}
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(res.Body)
	r := reply{status: res.StatusCode, header: res.Header, body: raw, err: err}
	if len(raw) > 0 && strings.Contains(res.Header.Get("Content-Type"), "json") {
		var fields struct {
			identity.TokenPair
			Code   string `json:"errorCode"`
			Detail string `json:"detail"`
		}
		if err := json.Unmarshal(raw, &fields); err != nil {
			r.err = err
		}
		r.pair, r.code, r.detail = fields.TokenPair, fields.Code, fields.Detail
	}
	return r
}

func post(replica int, path string, body any, auth string) reply {
	return request(replica, "POST", path, body, auth)
}

func expect(t *testing.T, r reply, status int, code string) {
	t.Helper()
	if r.err != nil || r.status != status || r.code != code {
		t.Fatalf("got %d %q, want %d %q: %s (%v)", r.status, r.code, status, code, r.body, r.err)
	}
	if code != "" && !strings.HasPrefix(r.header.Get("Content-Type"), "application/problem+json") {
		t.Fatalf("problem content type: %q", r.header.Get("Content-Type"))
	}
}

func expectPair(t *testing.T, r reply, status int) identity.TokenPair {
	t.Helper()
	expect(t, r, status, "")
	if r.pair.TokenType != "Bearer" || r.pair.ExpiresIn != 900 || r.pair.AccessToken == "" || r.pair.RefreshToken == "" {
		t.Fatal("invalid token pair")
	}
	return r.pair
}

const originalPassword = "correct-horse-battery"

func uniqueEmail() string { return uuid.NewString() + "@example.com" }

func register(t *testing.T, email, password string) identity.TokenPair {
	t.Helper()
	return expectPair(t, post(0, "/v1/auth/register", map[string]string{"email": email, "password": password, "name": "Somchai"}, ""), 201)
}

func login(t *testing.T, email, password string) identity.TokenPair {
	t.Helper()
	return expectPair(t, post(1, "/v1/auth/login", map[string]string{"email": email, "password": password}, ""), 200)
}

func bearer(pair identity.TokenPair) string { return "Bearer " + pair.AccessToken }

func refresh(replica int, raw string) reply {
	return post(replica, "/v1/auth/refresh", map[string]string{"refreshToken": raw}, "")
}

func logout(replica int, raw string) reply {
	return post(replica, "/v1/auth/logout", map[string]string{"refreshToken": raw}, "")
}

func changePassword(pair identity.TokenPair, current, next string) reply {
	return post(0, "/v1/users/me/password", map[string]string{"currentPassword": current, "newPassword": next}, bearer(pair))
}

// An empty change-password DTO reaches validation only with a valid bearer.
// This also exercises the password route before the profile route is added.
func checkBearer(auth string) reply {
	return post(1, "/v1/users/me/password", map[string]string{}, auth)
}

func expectBearer(t *testing.T, auth, code string) {
	t.Helper()
	if code == "" {
		expect(t, checkBearer(auth), 400, "VALIDATION_FAILED")
		return
	}
	r := checkBearer(auth)
	expect(t, r, 401, code)
	if r.header.Get("WWW-Authenticate") != "Bearer" {
		t.Fatal("bearer challenge absent")
	}
}
