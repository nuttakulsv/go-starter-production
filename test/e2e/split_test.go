package e2e

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/nuttakulsv/go-starter-production/internal/token"
)

func parseURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestSplitJWKSAndIdentityOutage(t *testing.T) {
	target := splitTopology(t)
	identityBase, stopIdentity := fixture(t, target.owner)
	var upstream atomic.Pointer[url.URL]
	upstream.Store(parseURL(t, identityBase))
	var fetches atomic.Int32
	transport := &http.Transport{MaxIdleConnsPerHost: 16}
	t.Cleanup(transport.CloseIdleConnections)
	proxy := &httputil.ReverseProxy{Transport: transport, Rewrite: func(req *httputil.ProxyRequest) {
		req.SetURL(upstream.Load())
	}}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.well-known/jwks.json" {
			fetches.Add(1)
			// Make simultaneous cold misses overlap even on fast machines.
			time.Sleep(100 * time.Millisecond)
		}
		proxy.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	api := target.config
	api.IdentityURL = parseURL(t, server.URL)
	base, _ := fixture(t, api)
	email := uniqueEmail()
	registerBody := `{"email":"` + email + `","password":"` + originalPassword + `","name":"User"}`
	jsonHeaders := map[string]string{"Content-Type": "application/json"}
	post := func(path, body string) reply {
		return rawRequest("POST", base, path, strings.NewReader(body), jsonHeaders)
	}
	pair := expectPair(t, post("/v1/auth/register", registerBody), 201)
	me := func() reply {
		return rawRequest("GET", base, "/v1/users/me", nil, map[string]string{"Authorization": bearer(pair)})
	}
	if fetches.Load() != 0 {
		t.Fatal("readiness or registration warmed the JWKS cache")
	}
	for _, r := range atOnce(100, func(int) reply { return me() }) {
		expect(t, r, 200, "")
	}
	if got := fetches.Load(); got != 1 {
		t.Fatalf("100 cold bearer requests made %d JWKS fetches", got)
	}
	stopIdentity()
	expect(t, me(), 200, "")
	expect(t, rawRequest("GET", base, "/health/live", nil, nil), 200, "")
	expect(t, rawRequest("GET", base, "/health/ready", nil, nil), 503, "")
	loginBody := `{"email":"` + email + `","password":"` + originalPassword + `"}`
	refreshBody := `{"refreshToken":"` + pair.RefreshToken + `"}`
	for _, r := range []reply{
		post("/v1/auth/register", registerBody), post("/v1/auth/login", loginBody),
		post("/v1/auth/refresh", refreshBody), post("/v1/auth/logout", refreshBody),
		rawRequest("POST", base, "/v1/users/me/password", strings.NewReader(`{"currentPassword":"correct-horse-battery","newPassword":"another-password"}`),
			map[string]string{"Content-Type": "application/json", "Authorization": bearer(pair)}),
	} {
		expect(t, r, 503, "SERVICE_UNAVAILABLE")
		if r.header.Get("Retry-After") != "1" {
			t.Fatalf("dependency failure Retry-After = %q", r.header.Get("Retry-After"))
		}
	}
	// Bring identity back with a rotated signer, retaining the old public key.
	oldIssuer, err := token.NewIssuer(testKey, target.owner.AccessTokenTTL)
	if err != nil {
		t.Fatal(err)
	}
	oldKeys, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{oldIssuer.PublicKey()}})
	if err != nil {
		t.Fatal(err)
	}
	_, newKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(newKey)
	if err != nil {
		t.Fatal(err)
	}
	owner := target.owner
	dir := t.TempDir()
	owner.JWTPrivateKeyFile = filepath.Join(dir, "rotated.pem")
	owner.JWTPublicKeysFile = filepath.Join(dir, "previous.json")
	if err := os.WriteFile(owner.JWTPrivateKeyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(owner.JWTPublicKeysFile, oldKeys, 0600); err != nil {
		t.Fatal(err)
	}
	recovered, _ := fixture(t, owner)
	upstream.Store(parseURL(t, recovered))
	expect(t, rawRequest("GET", base, "/health/ready", nil, nil), 200, "")
	rotated := expectPair(t, post("/v1/auth/login", loginBody), 200)
	expect(t, rawRequest("GET", base, "/v1/users/me", nil, map[string]string{"Authorization": bearer(rotated)}), 200, "")
	if fetches.Load() != 2 {
		t.Fatalf("rotated kid did not trigger exactly one JWKS refresh: %d fetches", fetches.Load())
	}
	expectPair(t, post("/v1/auth/refresh", refreshBody), 200)
	expect(t, me(), 200, "")
}

func TestSplitRateLimitOnlyAtAPI(t *testing.T) {
	target := splitTopology(t)
	owner := target.owner
	owner.RateLimitMax, owner.AuthRateLimitMax = 1, 1
	identityBase, _ := fixture(t, owner)
	api := target.config
	api.IdentityURL = parseURL(t, identityBase)
	api.RateLimitMax, api.AuthRateLimitMax = 10, 4
	base, _ := fixture(t, api)
	awayFromMinuteBoundary()
	logout := func(base, path string) reply {
		return rawRequest("POST", base, path, strings.NewReader(`{"refreshToken":"unknown-token"}`),
			map[string]string{"Content-Type": "application/json"})
	}
	for range 4 {
		expect(t, logout(base, "/v1/auth/logout"), 204, "")
	}
	expect(t, logout(base, "/v1/auth/logout"), 429, "TOO_MANY_REQUESTS")
	// All requests arrive from the same client IP on identity's private listener.
	for range 3 {
		expect(t, logout(identityBase, "/internal/v1/auth/logout"), 204, "")
	}
	expect(t, logout(identityBase, "/v1/auth/logout"), 404, "NOT_FOUND")
}
