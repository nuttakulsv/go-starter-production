package token

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
)

type keyTransport func(*http.Request) (*http.Response, error)

func (f keyTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func remoteCache(t *testing.T, transport keyTransport) *RemoteCache {
	t.Helper()
	base, err := url.Parse("http://identity:8090")
	if err != nil {
		t.Fatal(err)
	}
	return NewRemoteCache(base, &http.Client{Transport: transport})
}

func cacheToken(t *testing.T, now time.Time) (*Issuer, string) {
	t.Helper()
	issuer, err := NewIssuer(testKey(t), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := issuer.Issue(Claims{Subject: "f02a4099-5601-4ef3-ab5f-bda5706d16b3", Role: "user", Version: 2}, now)
	if err != nil {
		t.Fatal(err)
	}
	return issuer, raw
}

func jwksResponse(keys ...jose.JSONWebKey) *http.Response {
	data, err := json.Marshal(jose.JSONWebKeySet{Keys: keys})
	if err != nil {
		panic(err)
	}
	return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(data))}
}

func TestRemoteCacheSingleflightAndCanceledCaller(t *testing.T) {
	now := time.Now()
	issuer, raw := cacheToken(t, now)
	var fetches atomic.Int32
	entered, release := make(chan struct{}), make(chan struct{})
	cache := remoteCache(t, func(r *http.Request) (*http.Response, error) {
		if r.URL.String() != "http://identity:8090/.well-known/jwks.json" || r.Method != "GET" {
			t.Errorf("unexpected JWKS request: %s %s", r.Method, r.URL)
		}
		if _, ok := r.Context().Deadline(); !ok {
			t.Error("shared fetch has no deadline")
		}
		if fetches.Add(1) == 1 {
			close(entered)
		}
		select {
		case <-release:
			return jwksResponse(issuer.PublicKey()), nil
		case <-r.Context().Done():
			return nil, r.Context().Err()
		}
	})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	first := make(chan error, 1)
	go func() {
		_, err := cache.VerifyContext(ctx, raw, now)
		first <- err
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("JWKS fetch did not start")
	}
	var wg sync.WaitGroup
	wg.Add(100)
	for range 100 {
		go func() {
			defer wg.Done()
			claims, err := cache.VerifyContext(t.Context(), raw, now)
			if err != nil || claims.Version != 2 {
				t.Errorf("parallel verification: %+v %v", claims, err)
			}
		}()
	}
	cancel()
	if err := <-first; !errors.Is(err, ErrUnavailable) {
		t.Errorf("cancelled caller: %v", err)
	}
	close(release)
	wg.Wait()
	if got := fetches.Load(); got != 1 {
		t.Fatalf("100 cold misses made %d fetches", got)
	}
}

func TestRemoteCacheRefreshRotationAndUnknownThrottle(t *testing.T) {
	now := time.Now()
	oldIssuer, oldRaw := cacheToken(t, now)
	newIssuer, newRaw := cacheToken(t, now)
	_, unknownRaw := cacheToken(t, now)
	keys := []jose.JSONWebKey{oldIssuer.PublicKey()}
	fetches := 0
	cache := remoteCache(t, func(*http.Request) (*http.Response, error) {
		fetches++
		return jwksResponse(keys...), nil
	})
	cache.now = func() time.Time { return now }
	verify := func(raw string, want error, count int) {
		t.Helper()
		_, err := cache.VerifyContext(t.Context(), raw, now)
		if !errors.Is(err, want) || fetches != count {
			t.Fatalf("verify: %v, want %v; fetches=%d, want %d", err, want, fetches, count)
		}
	}
	verify(oldRaw, nil, 1)
	keys = append(keys, newIssuer.PublicKey())
	verify(newRaw, nil, 2)
	verify(oldRaw, nil, 2)
	verify(unknownRaw, ErrInvalid, 2)
	now = now.Add(29 * time.Second)
	verify(unknownRaw, ErrInvalid, 2)
	now = now.Add(time.Second)
	verify(unknownRaw, ErrInvalid, 3)
	verify(unknownRaw, ErrInvalid, 3)
	// Freshness expires relative to the last successful fetch.
	now = now.Add(5*time.Minute - time.Second)
	verify(oldRaw, nil, 3)
	now = now.Add(time.Second)
	keys = []jose.JSONWebKey{newIssuer.PublicKey()}
	verify(newRaw, nil, 4)
	verify(oldRaw, ErrInvalid, 5)
}

func TestRemoteCacheOutageStaleLimitAndRecovery(t *testing.T) {
	now := time.Now()
	issuer, raw := cacheToken(t, now)
	down := true
	fetches := 0
	cache := remoteCache(t, func(*http.Request) (*http.Response, error) {
		fetches++
		if down {
			return nil, errors.New("connection refused")
		}
		return jwksResponse(issuer.PublicKey()), nil
	})
	cache.now = func() time.Time { return now }
	verify := func(want error, count int) {
		t.Helper()
		_, err := cache.VerifyContext(t.Context(), raw, now)
		if !errors.Is(err, want) || fetches != count {
			t.Fatalf("verify: %v, want %v; fetches=%d, want %d", err, want, fetches, count)
		}
	}
	verify(ErrUnavailable, 1)
	// Use the bearer middleware with no database. No usable keys must return
	// 503 before querying the version, even though the token is well formed.
	req := httptest.NewRequest("GET", "/v1/users/me", nil)
	req.Header.Set("Authorization", "Bearer "+raw)
	rec := httptest.NewRecorder()
	Bearer(cache, nil, http.NotFoundHandler()).ServeHTTP(rec, req)
	if rec.Code != 503 || rec.Header().Get("Retry-After") != "1" || !strings.Contains(rec.Body.String(), "SERVICE_UNAVAILABLE") {
		t.Fatalf("dependency failure: %d %s", rec.Code, rec.Body)
	}
	now = now.Add(time.Second)
	down = false
	verify(nil, 2)
	down = true
	now = now.Add(5*time.Minute - time.Second)
	verify(nil, 2)
	now = now.Add(time.Second)
	verify(nil, 3)
	verify(nil, 3)
	now = now.Add(10*time.Minute - time.Second)
	verify(nil, 4)
	now = now.Add(time.Second)
	verify(ErrUnavailable, 5)
	down = false
	now = now.Add(time.Second)
	verify(nil, 6)
}

func TestRemoteCacheRejectsUntrustedSets(t *testing.T) {
	now := time.Now()
	issuer, raw := cacheToken(t, now)
	valid := issuer.PublicKey()
	wrongAlgorithm := valid
	wrongAlgorithm.Algorithm = "HS256"
	wrongUse := valid
	wrongUse.Use = "enc"
	wrongID := valid
	wrongID.KeyID = "attacker"
	noID := valid
	noID.KeyID = ""
	privateKey := valid
	privateKey.Key = testKey(t)
	for _, keys := range [][]jose.JSONWebKey{nil, {wrongAlgorithm}, {wrongUse}, {wrongID}, {noID}, {privateKey}} {
		cache := remoteCache(t, func(*http.Request) (*http.Response, error) { return jwksResponse(keys...), nil })
		if _, err := cache.VerifyContext(t.Context(), raw, now); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("untrusted set accepted: %v", err)
		}
	}
}
