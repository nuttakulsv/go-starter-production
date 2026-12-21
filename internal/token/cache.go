package token

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/nuttakulsv/go-starter-production/internal/httpx"
	"go.opentelemetry.io/otel/propagation"
	"golang.org/x/sync/singleflight"
)

const (
	keyFreshness        = 5 * time.Minute
	keyMaxAge           = 15 * time.Minute
	unknownKeyInterval  = 30 * time.Second
	failedFetchInterval = time.Second
	keyFetchTimeout     = 3 * time.Second
)

// RemoteCache verifies tokens against a bounded, remotely refreshed trusted set.
type RemoteCache struct {
	url         string
	client      *http.Client
	now         func() time.Time
	flight      singleflight.Group
	mu          sync.Mutex
	verifier    *Verifier
	fetched     time.Time
	lastUnknown time.Time
	lastFailure time.Time
}

// NewRemoteCache creates a lazy cache for one operator-configured identity URL.
func NewRemoteCache(base *url.URL, client *http.Client) *RemoteCache {
	return &RemoteCache{url: base.JoinPath("/.well-known/jwks.json").String(), client: client, now: time.Now}
}

// Wait joins any detached refresh after the application has drained requests.
func (c *RemoteCache) Wait() {
	_, _, _ = c.flight.Do("jwks", func() (any, error) { return nil, nil })
}

// VerifyContext checks a token, refreshing the trusted keys as needed.
func (c *RemoteCache) VerifyContext(ctx context.Context, raw string, now time.Time) (Claims, error) {
	parsed, err := parseAccess(raw)
	if err != nil {
		return Claims{}, err
	}
	verifier, err := c.keys(ctx, parsed.Headers[0].KeyID)
	if err != nil {
		return Claims{}, err
	}
	return verifier.verify(parsed, now)
}

// ServeHTTP publishes the same trusted public keys as the monolith's JWKS route.
func (c *RemoteCache) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	verifier, err := c.keys(r.Context(), "")
	if err != nil {
		writeUnavailable(w, r)
		return
	}
	verifier.ServeHTTP(w, r)
}

func writeUnavailable(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Retry-After", "1")
	httpx.WriteProblem(w, r, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Identity service unavailable")
}

// Callers evaluate refreshing under the mutex; immutable verifier snapshots can
// then be used without holding it during signature verification.
func (c *RemoteCache) needsRefresh(kid string, now time.Time) bool {
	if now.Sub(c.lastFailure) < failedFetchInterval {
		return false
	}
	if c.verifier == nil || now.Sub(c.fetched) >= keyMaxAge {
		return true
	}
	if _, known := c.verifier.keys[kid]; kid != "" && !known {
		return now.Sub(c.lastUnknown) >= unknownKeyInterval
	}
	return now.Sub(c.fetched) >= keyFreshness
}

func (c *RemoteCache) usable(now time.Time) (*Verifier, error) {
	if c.verifier == nil || now.Sub(c.fetched) >= keyMaxAge {
		return nil, ErrUnavailable
	}
	return c.verifier, nil
}

func (c *RemoteCache) keys(ctx context.Context, kid string) (*Verifier, error) {
	if ctx.Err() != nil {
		return nil, ErrUnavailable
	}
	c.mu.Lock()
	if !c.needsRefresh(kid, c.now()) {
		v, err := c.usable(c.now())
		c.mu.Unlock()
		return v, err
	}
	previous := c.verifier
	c.mu.Unlock()
	// The initiating request can disappear while other callers still need keys.
	// Bound the shared fetch independently, retaining its trace context.
	result := c.flight.DoChan("jwks", func() (any, error) {
		c.mu.Lock()
		if previous != c.verifier || !c.needsRefresh(kid, c.now()) {
			c.mu.Unlock()
			return nil, nil
		}
		unknown := false
		if c.verifier != nil && kid != "" {
			_, known := c.verifier.keys[kid]
			unknown = !known
		}
		c.mu.Unlock()
		fetchCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), keyFetchTimeout)
		defer cancel()
		verifier, err := c.fetch(fetchCtx)
		c.mu.Lock()
		defer c.mu.Unlock()
		now := c.now()
		if unknown {
			c.lastUnknown = now
		}
		if err != nil {
			c.lastFailure = now
		} else {
			// A cold fetch that did not contain the requested kid counts as
			// the unknown-key refresh for that window too.
			if _, known := verifier.keys[kid]; kid != "" && !known {
				c.lastUnknown = now
			}
			c.verifier, c.fetched = verifier, now
			c.lastFailure = time.Time{}
		}
		return nil, nil
	})
	select {
	case <-ctx.Done():
		return nil, ErrUnavailable
	case <-result:
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.usable(c.now())
	}
}

func (c *RemoteCache) fetch(ctx context.Context) (*Verifier, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.url, nil)
	if err != nil {
		return nil, err
	}
	propagation.TraceContext{}.Inject(ctx, propagation.HeaderCarrier(req.Header))
	if id := httpx.RequestID(ctx); id != "" {
		req.Header.Set("X-Request-Id", id)
	}
	res, err := c.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	const maxJWKS = 64 << 10
	data, err := io.ReadAll(io.LimitReader(res.Body, maxJWKS+1))
	if err != nil || ctx.Err() != nil || len(data) > maxJWKS || res.StatusCode != http.StatusOK {
		return nil, ErrUnavailable
	}
	var set jose.JSONWebKeySet
	if err := json.Unmarshal(data, &set); err != nil {
		return nil, err
	}
	for _, key := range set.Keys {
		if key.KeyID == "" || key.Algorithm != string(jose.EdDSA) || key.Use != "sig" {
			return nil, ErrInvalid
		}
	}
	return NewVerifier(set.Keys...)
}
