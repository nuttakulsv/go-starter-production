package httpx

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"
)

func TestAuthQuotaIncludesPasswordChange(t *testing.T) {
	limiter := NewRateLimiter(10, 2, nil)
	limiter.now = func() time.Time { return time.Unix(100, 0) }
	handler := limiter.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(204)
	}))
	for _, test := range []struct {
		path string
		want int
	}{
		{"/v1/%61uth/login", 204},
		{"/v1/users/me/password", 204},
		{"/v1/auth/register", 429},
		{"/v1/users/me", 204},
		{"/health/live", 204},
	} {
		req := httptest.NewRequest("POST", test.path, nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != test.want {
			t.Fatalf("%s status %d, want %d", test.path, rec.Code, test.want)
		}
		if test.want == 429 && rec.Header().Get("Retry-After") == "" {
			t.Fatal("rate limit response missing Retry-After")
		}
	}
}

func TestRateLimitWindowAndTrustedHops(t *testing.T) {
	limiter := NewRateLimiter(2, 1, []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")})
	req := httptest.NewRequest("GET", "/v1/users/me", nil)
	req.RemoteAddr = "10.0.0.1:1000"
	req.Header.Set("X-Forwarded-For", "203.0.113.1, 192.0.2.1, 10.0.0.2")
	ip := limiter.clientIP(req)
	if ip.String() != "192.0.2.1" {
		t.Fatalf("effective IP %v", ip)
	}
	for _, test := range []struct {
		auth   bool
		minute int64
		want   int
	}{
		{true, 1, 0}, {true, 1, 429}, {false, 1, 429}, {true, 2, 0}, {false, 2, 0},
	} {
		if got := limiter.hit(ip, test.auth, test.minute); got != test.want {
			t.Fatalf("limit result %d, want %d", got, test.want)
		}
	}
}

func TestRateLimitKeysIPv6By64AndDegradesWhenFull(t *testing.T) {
	l := NewRateLimiter(2, 2, nil)
	// Rotating the low 64 bits must not buy a fresh budget.
	for i, addr := range []string{"2001:db8::1", "2001:db8::2", "2001:db8::ffff:1"} {
		want := 0
		if i == 2 {
			want = http.StatusTooManyRequests
		}
		if got := l.hit(netip.MustParseAddr(addr), false, 1); got != want {
			t.Fatalf("%s: got %d, want %d", addr, got, want)
		}
	}
	if got := l.hit(netip.MustParseAddr("2001:db8:0:1::1"), false, 1); got != 0 {
		t.Fatalf("another /64 must have its own budget, got %d", got)
	}
	// Once the shards are full, a newcomer is counted under its /24 or /48: one
	// network's flood of fresh addresses shares one budget, other networks keep theirs.
	l = NewRateLimiter(2, 2, nil)
	l.capacity = [2]int{0, 64} // every shard already full of client keys
	for _, c := range []struct {
		addr string
		want int
	}{
		{"198.51.100.1", 0}, {"198.51.100.2", 0}, {"198.51.100.3", http.StatusTooManyRequests},
		{"203.0.113.9", 0},
		{"2001:db8:1:2::1", 0}, {"2001:db8:1:3::1", 0}, {"2001:db8:1:4::1", http.StatusTooManyRequests},
		{"2001:db8:2::1", 0},
	} {
		if got := l.hit(netip.MustParseAddr(c.addr), false, 1); got != c.want {
			t.Fatalf("full shards, %s: got %d, want %d", c.addr, got, c.want)
		}
	}
	// With the coarse keys full as well, newcomers share the overflow budget
	// instead of being refused outright.
	l = NewRateLimiter(2, 2, nil)
	l.capacity = [2]int{0, 0}
	for i, addr := range []string{"198.51.100.1", "203.0.113.9", "192.0.2.1"} {
		want := 0
		if i == 2 {
			want = http.StatusTooManyRequests
		}
		if got := l.hit(netip.MustParseAddr(addr), false, 1); got != want {
			t.Fatalf("overflow, %s: got %d, want %d", addr, got, want)
		}
	}
}
