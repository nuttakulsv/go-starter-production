package e2e

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nuttakulsv/go-starter-production/internal/app"
	"github.com/nuttakulsv/go-starter-production/internal/httpx"
)

const allowedOrigin = "https://app.example.com"

func rawRequest(method, base, path string, body io.Reader, headers map[string]string) reply {
	req, err := http.NewRequest(method, base+path, body)
	if err != nil {
		return reply{err: err}
	}
	for key, value := range headers {
		req.Header.Set(key, value)
	}
	return send(req)
}

func TestPlatformHealthRoutingAndIDs(t *testing.T) {
	forPublicTargets(t, testPlatformHealthRoutingAndIDs)
}

func testPlatformHealthRoutingAndIDs(t *testing.T) {
	for _, path := range []string{"/health/live", "/health/ready"} {
		r := request(0, "GET", path, nil, "")
		expect(t, r, 200, "")
		var health struct{ Status string }
		if err := json.Unmarshal(r.body, &health); err != nil || health.Status != "UP" {
			t.Fatalf("health: %s (%v)", r.body, err)
		}
		if r.header.Get("X-Content-Type-Options") != "nosniff" ||
			r.header.Get("X-Frame-Options") != "DENY" || r.header.Get("X-Powered-By") != "" {
			t.Fatalf("security headers: %v", r.header)
		}
	}
	for _, tc := range []struct{ header, want string }{
		{"trace-abc.123", "trace-abc.123"},
		{"bad id with spaces", ""},
		{strings.Repeat("x", 129), ""},
	} {
		r := rawRequest("GET", bases[0], "/health/live", nil, map[string]string{"X-Request-Id": tc.header})
		expect(t, r, 200, "")
		id := r.header.Get("X-Request-Id")
		if tc.want != "" && id != tc.want || tc.want == "" && !regexp.MustCompile("^[0-9a-f]{32}$").MatchString(id) {
			t.Fatalf("request ID=%q for %q", id, tc.header)
		}
	}
	r := rawRequest("POST", bases[0], "/v1/auth/login", strings.NewReader(`{"email":`),
		map[string]string{"Content-Type": "application/json", "X-Request-Id": "broken-json"})
	expect(t, r, 400, "BAD_REQUEST")
	var p httpx.Problem
	if err := json.Unmarshal(r.body, &p); err != nil || p.RequestID != "broken-json" || r.header.Get("X-Request-Id") != p.RequestID {
		t.Fatalf("request ID missing from problem: %s (%v)", r.body, err)
	}
	const missing = "/v1/does-not-exist"
	expect(t, request(0, "GET", missing, nil, ""), 401, "AUTH_TOKEN_MISSING")
	pair := register(t, uniqueEmail(), originalPassword)
	r = request(0, "GET", missing+"?x=1", nil, bearer(pair))
	expect(t, r, 404, "NOT_FOUND")
	if err := json.Unmarshal(r.body, &p); err != nil || p.Type != "about:blank" || p.Title != "Not Found" || p.Status != 404 ||
		p.Instance != missing || p.RequestID != r.header.Get("X-Request-Id") {
		t.Fatalf("routing problem: %s (%v)", r.body, err)
	}
	r = request(0, "PUT", "/v1/users/me", nil, bearer(pair))
	expect(t, r, 405, "METHOD_NOT_ALLOWED")
	for _, method := range []string{"GET", "HEAD", "PATCH"} {
		if !strings.Contains(r.header.Get("Allow"), method) {
			t.Fatalf("Allow=%q, missing %s", r.header.Get("Allow"), method)
		}
	}
	r = request(0, "HEAD", "/v1/users/me", nil, bearer(pair))
	expect(t, r, 200, "")
	if len(r.body) != 0 {
		t.Fatalf("HEAD returned a body: %s", r.body)
	}
	for _, path := range []string{"/actuator/health", "/actuator/prometheus"} {
		expect(t, request(0, "GET", path, nil, ""), 401, "AUTH_TOKEN_MISSING")
		expect(t, request(0, "GET", path, nil, bearer(pair)), 404, "NOT_FOUND")
	}
}

func expectCORS(t *testing.T, r reply) {
	t.Helper()
	if r.header.Get("Access-Control-Allow-Origin") != allowedOrigin ||
		!strings.Contains(r.header.Get("Access-Control-Expose-Headers"), "X-Request-Id") ||
		!strings.Contains(r.header.Get("Access-Control-Expose-Headers"), "Retry-After") ||
		!strings.Contains(strings.Join(r.header.Values("Vary"), ","), "Origin") {
		t.Fatalf("CORS headers: %v", r.header)
	}
}

func TestPlatformCORSAndOpenAPI(t *testing.T) { forPublicTargets(t, testPlatformCORSAndOpenAPI) }

func testPlatformCORSAndOpenAPI(t *testing.T) {
	if testPool == nil {
		t.Skip("requires known CORS and Swagger settings")
	}
	r := rawRequest("GET", bases[0], "/health/live", nil, map[string]string{"Origin": allowedOrigin})
	expect(t, r, 200, "")
	expectCORS(t, r)
	r = rawRequest("GET", bases[0], "/health/live", nil, map[string]string{"Origin": "https://evil.example.com"})
	expect(t, r, 403, "")
	if r.header.Get("Access-Control-Allow-Origin") != "" {
		t.Fatal("unconfigured origin allowed")
	}
	r = rawRequest("OPTIONS", bases[0], "/v1/users/me", nil, map[string]string{
		"Origin": allowedOrigin, "Access-Control-Request-Method": "PATCH", "Access-Control-Request-Headers": "Authorization, X-Custom",
	})
	expect(t, r, 200, "")
	expectCORS(t, r)
	if r.header.Get("Access-Control-Allow-Methods") != "GET, POST, PUT, PATCH, DELETE, OPTIONS" ||
		r.header.Get("Access-Control-Allow-Headers") != "Authorization, X-Custom" {
		t.Fatalf("preflight headers: %v", r.header)
	}
	r = request(0, "GET", "/docs/json", nil, "")
	expect(t, r, 200, "")
	var document struct {
		Paths map[string]map[string]struct {
			Parameters  json.RawMessage
			RequestBody struct {
				Content map[string]struct {
					Schema struct {
						Ref string `json:"$ref"`
					}
				}
			}
		}
		Components struct {
			Schemas map[string]struct{ Required []string }
		}
	}
	if err := json.Unmarshal(r.body, &document); err != nil {
		t.Fatal(err)
	}
	if document.Paths["/v1/auth/register"]["post"].RequestBody.Content["application/json"].Schema.Ref != "#/components/schemas/RegisterRequest" ||
		len(document.Components.Schemas["RegisterRequest"].Required) != 3 ||
		document.Paths["/v1/users/me"]["get"].Parameters != nil {
		t.Fatalf("OpenAPI record contract mismatch")
	}
}

func TestPlatformBodyBoundaries(t *testing.T) { forPublicTargets(t, testPlatformBodyBoundaries) }

func testPlatformBodyBoundaries(t *testing.T) {
	if testPool == nil {
		t.Skip("requires known body limit and CORS settings")
	}
	const limit = 102400
	const jsonBody = `{"refreshToken":"unknown-token"}`
	for _, chunked := range []bool{false, true} {
		for _, size := range []int{limit - 1, limit, limit + 1} {
			t.Run(fmt.Sprintf("chunked=%t/size=%d", chunked, size), func(t *testing.T) {
				body := strings.NewReader(jsonBody + strings.Repeat(" ", size-len(jsonBody)))
				var reader io.Reader = body
				if chunked {
					// Hide the length from NewRequest so the transport streams it.
					reader = io.NopCloser(body)
				}
				r := rawRequest("POST", bases[0], "/v1/auth/logout", reader,
					map[string]string{"Content-Type": "application/json", "Origin": allowedOrigin})
				expectCORS(t, r)
				if size > limit {
					expect(t, r, 413, "CONTENT_TOO_LARGE")
					if r.detail != "Request body is larger than 102400 bytes" {
						t.Fatalf("body limit detail: %s", r.detail)
					}
				} else {
					expect(t, r, 204, "")
				}
			})
		}
	}
}

func awayFromMinuteBoundary() {
	now := time.Now()
	next := now.Truncate(time.Minute).Add(time.Minute)
	if next.Sub(now) < 10*time.Second {
		time.Sleep(next.Sub(now) + 100*time.Millisecond)
	}
}

func TestProductionSettings(t *testing.T) { forPublicTargets(t, testProductionSettings) }

func testProductionSettings(t *testing.T) {
	base := startFixture(t, func(cfg *app.Config) {
		cfg.AuthRateLimitMax = 2
		cfg.SwaggerEnabled = false
	})
	awayFromMinuteBoundary()
	login := func(path string) reply {
		return rawRequest("POST", base, path, strings.NewReader(`{"email":"nobody@example.com","password":"whatever"}`),
			map[string]string{"Content-Type": "application/json", "Origin": allowedOrigin})
	}
	for range 2 {
		expect(t, login("/v1/auth/login"), 401, "AUTH_INVALID_CREDENTIALS")
	}
	r := login("/v1/%61uth/login")
	expect(t, r, 429, "TOO_MANY_REQUESTS")
	expectCORS(t, r)
	if retryAfter, err := strconv.Atoi(r.header.Get("Retry-After")); err != nil || retryAfter < 1 || retryAfter > 60 {
		t.Fatalf("Retry-After=%q", r.header.Get("Retry-After"))
	}
	var problem httpx.Problem
	if err := json.Unmarshal(r.body, &problem); err != nil || problem.Instance != "/v1/%61uth/login" {
		t.Fatalf("encoded path problem: %s (%v)", r.body, err)
	}
	expect(t, rawRequest("GET", base, "/health/live", nil, nil), 200, "")
	expect(t, rawRequest("GET", base, "/docs/json", nil, nil), 404, "NOT_FOUND")
	expect(t, rawRequest("GET", base, "/docs", nil, nil), 404, "NOT_FOUND")
}

func TestParallelRateLimit(t *testing.T) { forPublicTargets(t, testParallelRateLimit) }

func testParallelRateLimit(t *testing.T) {
	base := startFixture(t, func(cfg *app.Config) {
		cfg.RateLimitMax = 40
	})
	awayFromMinuteBoundary()
	replies := atOnce(100, func(_ int) reply {
		return rawRequest("GET", base, "/v1/users/me", nil, nil)
	})
	admitted, limited := 0, 0
	for _, r := range replies {
		if r.status == 401 {
			expect(t, r, 401, "AUTH_TOKEN_MISSING")
			admitted++
		} else {
			expect(t, r, 429, "TOO_MANY_REQUESTS")
			limited++
		}
	}
	if admitted != 40 || limited != 60 {
		t.Fatalf("admitted=%d, limited=%d", admitted, limited)
	}
	t.Logf("100 concurrent requests from one IP: %d admitted, %d rate limited", admitted, limited)
}
