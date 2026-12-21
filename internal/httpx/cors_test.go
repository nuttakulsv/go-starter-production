package httpx

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestCORSOriginsAndPreflight(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) })
	handler := CORS([]string{"https://app.example.com", "https://*.other.example", "http://localhost:[*]"}, next)
	for _, tc := range []struct {
		origin, method, requested string
		status                    int
		allowed                   bool
	}{
		{"https://app.example.com", "GET", "", 204, true},
		{"https://team.other.example", "PATCH", "", 204, true},
		{"https://team.other.example.evil", "GET", "", 403, false},
		{"https://other.example", "GET", "", 403, false},
		{"http://localhost:3000", "GET", "", 204, true},
		{"https://app.example.com", "OPTIONS", "PATCH", 200, true},
		{"https://app.example.com", "OPTIONS", "TRACE", 403, false},
		{"https://evil.example.com", "OPTIONS", "PATCH", 403, false},
		{"", "GET", "", 204, false},
		{"http://origin.example", "POST", "", 204, false},
	} {
		t.Run(tc.origin+"/"+tc.method+"/"+tc.requested, func(t *testing.T) {
			r := httptest.NewRequest(tc.method, "http://origin.example/v1/users/me", nil)
			r.Header.Set("Origin", tc.origin)
			r.Header.Set("Access-Control-Request-Method", tc.requested)
			r.Header.Set("Access-Control-Request-Headers", "Authorization, X-Anything")
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)
			if w.Code != tc.status || !strings.Contains(strings.Join(w.Header().Values("Vary"), ","), "Origin") {
				t.Fatalf("status=%d headers=%v", w.Code, w.Header())
			}
			if tc.allowed {
				if w.Header().Get("Access-Control-Allow-Origin") != tc.origin ||
					w.Header().Get("Access-Control-Expose-Headers") != "X-Request-Id, Retry-After" {
					t.Fatalf("missing CORS headers: %v", w.Header())
				}
			} else if w.Header().Get("Access-Control-Allow-Origin") != "" {
				t.Fatalf("unexpected allowed origin: %v", w.Header())
			}
			if tc.status == 200 {
				if w.Header().Get("Access-Control-Allow-Methods") != "GET, POST, PUT, PATCH, DELETE, OPTIONS" ||
					w.Header().Get("Access-Control-Allow-Headers") != "Authorization, X-Anything" {
					t.Fatalf("preflight headers: %v", w.Header())
				}
			}
		})
	}
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("Origin", "https://app.example.com")
	CORS(nil, next).ServeHTTP(w, r)
	if w.Code != 204 || len(w.Header()) != 0 {
		t.Fatalf("empty origins: status=%d headers=%v", w.Code, w.Header())
	}
}

func TestCORSBeforeBodyAndRateLimit(t *testing.T) {
	limiter := NewRateLimiter(100, 1, nil)
	limiter.now = func() time.Time { return time.Unix(100, 0) }
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct{}
		if DecodeJSON(w, r, &body) {
			w.WriteHeader(204)
		}
	})
	const origin = "https://app.example.com"
	handler := RequestIDs(CORS([]string{origin}, BodyLimit(4, limiter.Middleware(Admission(64, SecurityHeaders(next))))))
	for _, tc := range []struct {
		path, body string
		status     int
		code       string
	}{
		{"/v1/auth/login", "{}   ", 413, "CONTENT_TOO_LARGE"},
		{"/v1/auth/login", "{}  ", 204, ""},
		{"/v1/%61uth/login", "{}", 429, "TOO_MANY_REQUESTS"},
	} {
		r := httptest.NewRequest("POST", tc.path, strings.NewReader(tc.body))
		r.Header.Set("Origin", origin)
		r.Header.Set("X-Request-Id", "cors.test")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if tc.code != "" {
			readProblem(t, w, tc.status, tc.code)
			if w.Header().Get("X-Content-Type-Options") != "" {
				t.Fatal("early rejection reached security")
			}
		} else if w.Code != tc.status || w.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Fatalf("admitted status=%d headers=%v", w.Code, w.Header())
		}
		if w.Header().Get("Access-Control-Allow-Origin") != origin ||
			w.Header().Get("Access-Control-Expose-Headers") != "X-Request-Id, Retry-After" ||
			w.Header().Get("X-Request-Id") != "cors.test" {
			t.Fatalf("missing early headers %v", w.Header())
		}
		if tc.status == 429 && w.Header().Get("Retry-After") != "20" {
			t.Fatalf("Retry-After=%s", w.Header().Get("Retry-After"))
		}
	}
}

func TestParallelRateLimitHTTP(t *testing.T) {
	limiter := NewRateLimiter(40, 40, nil)
	limiter.now = func() time.Time { return time.Unix(100, 0) }
	handler := limiter.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(401)
	}))
	var wg sync.WaitGroup
	start := make(chan struct{})
	statuses := make([]int, 100)
	for i := range statuses {
		wg.Go(func() {
			<-start
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, httptest.NewRequest("GET", "/v1/users/me", nil))
			statuses[i] = w.Code
		})
	}
	close(start)
	wg.Wait()
	counts := make(map[int]int)
	for _, status := range statuses {
		counts[status]++
	}
	if counts[401] != 40 || counts[429] != 60 {
		t.Fatalf("statuses=%v", counts)
	}
}
