package token

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

func testKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func sign(t *testing.T, key ed25519.PrivateKey, kid string, claims any) string {
	t.Helper()
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.EdDSA, Key: key}, (&jose.SignerOptions{}).WithHeader("kid", kid))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := jwt.Signed(signer).Claims(claims).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestIssueVerify(t *testing.T) {
	key := testKey(t)
	issuer, err := NewIssuer(key, 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := NewVerifier(issuer.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Truncate(time.Second)
	want := Claims{Subject: "f02a4099-5601-4ef3-ab5f-bda5706d16b3", Role: "user", Version: 3}
	raw, err := issuer.Issue(want, now)
	if err != nil {
		t.Fatal(err)
	}
	got, err := verifier.Verify(raw, now)
	if err != nil || got != want || issuer.ExpiresIn() != 900 {
		t.Fatalf("verify: %+v %v", got, err)
	}
	parts := strings.Split(raw, ".")
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var wire map[string]any
	if err := json.Unmarshal(payload, &wire); err != nil || len(wire) != 5 ||
		wire["sub"] != want.Subject || wire["role"] != want.Role || wire["ver"] != float64(3) ||
		wire["iat"] != float64(now.Unix()) || wire["exp"] != float64(now.Add(15*time.Minute).Unix()) {
		t.Fatalf("claims: %v, %v", wire, err)
	}

	for _, offset := range []time.Duration{15 * time.Minute, 16 * time.Minute} {
		if _, err := verifier.Verify(raw, now.Add(offset)); err != nil {
			t.Fatalf("at %v: %v", offset, err)
		}
	}
	if _, err := verifier.Verify(raw, now.Add(16*time.Minute+time.Second)); !errors.Is(err, ErrExpired) {
		t.Fatalf("past skew: %v", err)
	}

	claims := map[string]any{"sub": want.Subject, "role": "user", "ver": 3, "iat": now.Unix(), "exp": now.Add(time.Minute).Unix()}
	kid := issuer.PublicKey().KeyID
	wire["role"] = "admin"
	edited, err := json.Marshal(wire)
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]string{
		"tampered payload": parts[0] + "." + base64.RawURLEncoding.EncodeToString(edited) + "." + parts[2],
		"other key":        sign(t, testKey(t), kid, claims),
		"alg none":         base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","kid":"`+kid+`"}`)) + "." + parts[1] + ".",
		"unknown kid":      sign(t, key, "unknown", claims),
		"missing kid":      sign(t, key, "", claims),
	}
	delete(claims, "exp")
	cases["missing exp"] = sign(t, key, kid, claims)
	claims["exp"] = now.Add(time.Minute).Unix()
	delete(claims, "ver")
	cases["missing ver"] = sign(t, key, kid, claims)
	claims["ver"] = 3
	claims["sub"] = "unknown"
	cases["invalid sub"] = sign(t, key, kid, claims)
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := verifier.Verify(raw, now); !errors.Is(err, ErrInvalid) {
				t.Fatalf("expected invalid, got %v", err)
			}
		})
	}
}

func TestJWKSRotationAndPEM(t *testing.T) {
	key := testKey(t)
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "key.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadPrivateKey(path)
	if err != nil || !key.Equal(loaded) {
		t.Fatalf("load private key: %v", err)
	}
	first, err := NewIssuer(loaded, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	second, err := NewIssuer(testKey(t), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := NewVerifier(first.PublicKey(), second.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	verifier.ServeHTTP(rec, httptest.NewRequest("GET", "/.well-known/jwks.json", nil))
	var set struct {
		Keys []map[string]string `json:"keys"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &set); err != nil || len(set.Keys) != 2 {
		t.Fatalf("JWKS: %s (%v)", rec.Body, err)
	}
	for _, key := range set.Keys {
		if len(key) != 6 || key["kty"] != "OKP" || key["crv"] != "Ed25519" || key["alg"] != "EdDSA" ||
			key["use"] != "sig" || key["kid"] == "" || key["x"] == "" {
			t.Fatalf("unexpected public JWK: %v", key)
		}
	}
	publicPath := filepath.Join(t.TempDir(), "jwks.json")
	if err := os.WriteFile(publicPath, rec.Body.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	keys, err := LoadPublicKeys(publicPath)
	if err != nil {
		t.Fatal(err)
	}
	rotated, err := NewVerifier(keys...)
	if err != nil {
		t.Fatal(err)
	}
	for _, issuer := range []*Issuer{first, second} {
		raw, err := issuer.Issue(Claims{Subject: "f02a4099-5601-4ef3-ab5f-bda5706d16b3", Role: "admin"}, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := rotated.Verify(raw, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := NewVerifier(jose.JSONWebKey{Key: key}); err == nil {
		t.Fatal("private key admitted to public set")
	}
	wrong := first.PublicKey()
	wrong.Algorithm = "HS256"
	if _, err := NewVerifier(wrong); err == nil {
		t.Fatal("unexpected algorithm admitted")
	}
}

func TestBearerHeadersAndPublicRoutes(t *testing.T) {
	issuer, err := NewIssuer(testKey(t), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := NewVerifier(issuer.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	handler := Bearer(verifier, nil, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	for _, path := range []string{"/v1/auth/register", "/health/live", "/docs/json", "/.well-known/jwks.json"} {
		req := httptest.NewRequest("POST", path, nil)
		req.Header.Set("Authorization", "Bearer broken")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != 204 {
			t.Fatalf("public %s: %d", path, rec.Code)
		}
	}
	for header, code := range map[string]string{
		"":                 "AUTH_TOKEN_MISSING",
		"Basic Zm9v":       "AUTH_TOKEN_MISSING",
		"Bearer":           "AUTH_TOKEN_INVALID",
		"Bearer two words": "AUTH_TOKEN_INVALID",
		"bearer junk":      "AUTH_TOKEN_INVALID",
		"BearerXYZ":        "AUTH_TOKEN_INVALID",
	} {
		req := httptest.NewRequest("GET", "/v1/users/me", nil)
		req.Header.Set("Authorization", header)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != 401 || rec.Header().Get("WWW-Authenticate") != "Bearer" || !strings.Contains(rec.Body.String(), code) {
			t.Fatalf("header %q: %d %s", header, rec.Code, rec.Body)
		}
	}
}

func TestRequireRole(t *testing.T) {
	handler := RequireRole("admin", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	for role, status := range map[string]int{"user": 403, "admin": 204} {
		req := httptest.NewRequest("GET", "/v1/users", nil)
		req = req.WithContext(context.WithValue(req.Context(), claimsKey{}, Claims{Role: role}))
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != status {
			t.Fatalf("role %s: %d", role, rec.Code)
		}
		if status == 403 && (!strings.Contains(rec.Body.String(), "AUTH_FORBIDDEN") || !strings.Contains(rec.Body.String(), "Insufficient role")) {
			t.Fatalf("forbidden response %s", rec.Body)
		}
	}
}
