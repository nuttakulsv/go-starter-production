package token

import (
	"crypto/ed25519"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func FuzzBearerHeader(f *testing.F) {
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	issuer, _ := NewIssuer(key, time.Minute)
	verifier, _ := NewVerifier(issuer.PublicKey())
	valid, _ := issuer.Issue(Claims{Subject: "f02a4099-5601-4ef3-ab5f-bda5706d16b3", Role: "user"}, time.Now())
	for _, seed := range []string{"", "Bearer", "Bearer ", "bearer x", "Bearer " + valid, "Bearer  " + valid, "Basic abc", "Bearer a.b.c", "Bearer " + valid + "x"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, header string) {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "/v1/users/me", nil)
		r.Header["Authorization"] = []string{header}
		claims, ok := VerifyAuthorization(w, r, verifier, "Authorization")
		if ok != (w.Code == http.StatusOK) || (ok && claims.Subject == "") {
			t.Fatalf("ok=%v status=%d subject=%q for %q", ok, w.Code, claims.Subject, header)
		}
		if !ok && w.Code != http.StatusUnauthorized {
			t.Fatalf("status %d for %q", w.Code, header)
		}
	})
}

func BenchmarkVerifyAccessToken(b *testing.B) {
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	issuer, _ := NewIssuer(key, time.Minute)
	verifier, _ := NewVerifier(issuer.PublicKey())
	raw, _ := issuer.Issue(Claims{Subject: "f02a4099-5601-4ef3-ab5f-bda5706d16b3", Role: "user", Version: 1}, time.Now())
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if _, err := verifier.Verify(raw, time.Now()); err != nil {
				b.Fatal(err)
			}
		}
	})
}
