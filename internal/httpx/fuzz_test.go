package httpx

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

func FuzzRequestID(f *testing.F) {
	for _, seed := range []string{"", "abc-123", "a b", strings.Repeat("x", 129), "trace:1.2_3", "\x00", "ไทย"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, header string) {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.Header["X-Request-Id"] = []string{header}
		id := requestID(r)
		if !safeRequestID(id) {
			t.Fatalf("unsafe id %q from %q", id, header)
		}
		if safeRequestID(header) && id != header {
			t.Fatalf("safe id %q replaced by %q", header, id)
		}
	})
}

func FuzzEmail(f *testing.F) {
	for _, seed := range []string{"a@b.co", "A@EXAMPLE.COM", "no-at", "a@@b", "สมชาย@ตัวอย่าง.ไทย", " a@b.co ", "\"q\"@[IPv6:::1]", strings.Repeat("a", 65) + "@b.co"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, email string) {
		var v Validation
		v.Email("email", &email)
		_ = NormalizeEmail(email)
		for _, issue := range v {
			if issue.Path != "email" {
				t.Fatalf("issue on %q", issue.Path)
			}
		}
	})
}

func BenchmarkWriteProblem(b *testing.B) {
	r := httptest.NewRequest(http.MethodPost, "/v1/auth/register", nil)
	issues := []FieldIssue{{Path: "email", Message: "must be a well-formed email address"}}
	b.ReportAllocs()
	for b.Loop() {
		WriteProblem(httptest.NewRecorder(), r, http.StatusBadRequest, "VALIDATION_FAILED", "Validation failed", issues...)
	}
}

func BenchmarkDecodeRegister(b *testing.B) {
	body := []byte(`{"email":"somchai@example.com","password":"correct-horse-battery","name":"สมชาย ใจดี"}`)
	var dst struct {
		Email, Password, Name *string
	}
	b.ReportAllocs()
	for b.Loop() {
		r := httptest.NewRequest(http.MethodPost, "/v1/auth/register", bytes.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		if !DecodeJSON(httptest.NewRecorder(), r, &dst) {
			b.Fatal("decode failed")
		}
	}
}

// One client hammering its own counter: every goroutine contends on one shard lock.
func BenchmarkRateLimitHotIP(b *testing.B) {
	l := NewRateLimiter(1<<30, 1<<30, nil)
	ip := netip.MustParseAddr("203.0.113.7")
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			l.hit(ip, false, 1)
		}
	})
}

// Many clients: the 64 shards spread the lock contention.
func BenchmarkRateLimitManyIPs(b *testing.B) {
	l := NewRateLimiter(1<<30, 1<<30, nil)
	b.RunParallel(func(pb *testing.PB) {
		var i uint32
		for pb.Next() {
			i++
			l.hit(netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}), false, 1)
		}
	})
}
