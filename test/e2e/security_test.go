package e2e

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/go-jose/go-jose/v4"
)

func TestAttackBearerTokens(t *testing.T) { forPublicTargets(t, testAttackBearerTokens) }

func testAttackBearerTokens(t *testing.T) {
	pair := register(t, uniqueEmail(), originalPassword)
	parts := strings.Split(pair.AccessToken, ".")
	if len(parts) != 3 {
		t.Fatal("access token is not a compact JWT")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil || claims["role"] != "user" {
		t.Fatalf("unexpected claims: %v", err)
	}
	claims["role"] = "admin"
	edited, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	forged := parts[0] + "." + base64.RawURLEncoding.EncodeToString(edited) + "." + parts[2]

	header, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatal(err)
	}
	var fields struct{ Kid string }
	if err := json.Unmarshal(header, &fields); err != nil || fields.Kid == "" {
		t.Fatalf("missing signing key ID: %v", err)
	}
	_, otherKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// Claim the trusted key ID but sign with an attacker's key.
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.EdDSA, Key: otherKey},
		(&jose.SignerOptions{}).WithHeader("kid", fields.Kid))
	if err != nil {
		t.Fatal(err)
	}
	signed, err := signer.Sign(edited)
	if err != nil {
		t.Fatal(err)
	}
	wrongKey, err := signed.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	unsigned := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`)) + "." + base64.RawURLEncoding.EncodeToString(edited) + "."
	for _, tc := range []struct {
		name, auth, code string
	}{
		{"edited claims", "Bearer " + forged, "AUTH_TOKEN_INVALID"},
		{"wrong key", "Bearer " + wrongKey, "AUTH_TOKEN_INVALID"},
		{"unsigned", "Bearer " + unsigned, "AUTH_TOKEN_INVALID"},
		{"refresh as access", "Bearer " + pair.RefreshToken, "AUTH_TOKEN_INVALID"},
		{"without scheme", pair.AccessToken, "AUTH_TOKEN_MISSING"},
		{"empty bearer", "Bearer", "AUTH_TOKEN_INVALID"},
		{"malformed bearer", "Bearer two words", "AUTH_TOKEN_INVALID"},
		{"multiple credentials", bearer(pair) + ", Bearer garbage", "AUTH_TOKEN_INVALID"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := request(0, "GET", "/v1/users", nil, tc.auth)
			expect(t, r, 401, tc.code)
			if r.header.Get("WWW-Authenticate") != "Bearer" ||
				r.header.Get("X-Content-Type-Options") != "nosniff" {
				t.Fatalf("missing security headers: %v", r.header)
			}
		})
	}
}

func TestAttackRegistrationMassAssignment(t *testing.T) {
	forPublicTargets(t, testAttackRegistrationMassAssignment)
}

func testAttackRegistrationMassAssignment(t *testing.T) {
	const suppliedID = "00000000-0000-0000-0000-000000000001"
	email := uniqueEmail()
	pair := expectPair(t, post(0, "/v1/auth/register", map[string]string{
		"email": email, "password": originalPassword, "name": "Mallory", "role": "admin", "id": suppliedID,
	}, ""), 201)
	user := readProfile(t, request(0, "GET", "/v1/users/me", nil, bearer(pair)))
	if user.ID == suppliedID || user.Email != email || user.Role != "user" {
		t.Fatalf("register accepted supplied identity: %+v", user)
	}
	expect(t, request(0, "GET", "/v1/users", nil, bearer(pair)), 403, "AUTH_FORBIDDEN")
}

func TestAttackJSONAndSQL(t *testing.T) { forPublicTargets(t, testAttackJSONAndSQL) }

func testAttackJSONAndSQL(t *testing.T) {
	deep := strings.Repeat("[", 5000) + strings.Repeat("]", 5000)
	req, err := http.NewRequest("POST", bases[0]+"/v1/auth/login", strings.NewReader(`{"email":`+deep+`}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	r := send(req)
	expect(t, r, 400, "BAD_REQUEST")
	for _, secret := range []string{"exception", "jackson", "at com.", "at org.", "goroutine", "encoding/json", "unmarshal", "panic"} {
		if strings.Contains(strings.ToLower(string(r.body)), secret) {
			t.Fatalf("unreadable JSON leaked internals: %s", r.body)
		}
	}
	// A syntactically valid email with SQL syntax is still a credential lookup.
	loginRequest := func(email string) reply {
		return post(0, "/v1/auth/login", map[string]string{"email": email, "password": "anything-at-all"}, "")
	}
	unknown := loginRequest(uniqueEmail())
	sql := loginRequest("x'or'1'='1'--@example.com")
	expect(t, unknown, 401, "AUTH_INVALID_CREDENTIALS")
	expect(t, sql, 401, "AUTH_INVALID_CREDENTIALS")
	if sql.detail != unknown.detail || sql.detail != "Invalid email or password" {
		t.Fatal("SQL-looking email changed credential failure")
	}
	expect(t, loginRequest("' OR 1=1 --"), 400, "VALIDATION_FAILED")
}
