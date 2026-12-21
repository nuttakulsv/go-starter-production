package e2e

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/nuttakulsv/go-starter-production/internal/httpx"
	"github.com/nuttakulsv/go-starter-production/internal/token"
)

func TestRegistrationAndLogin(t *testing.T) { forPublicTargets(t, testRegistrationAndLogin) }

func testRegistrationAndLogin(t *testing.T) {
	email := uniqueEmail()
	pair := expectPair(t, post(0, "/v1/auth/register", map[string]string{
		"email": "  " + strings.ToUpper(email) + " ", "password": originalPassword, "name": "  สมชาย  ",
		"role": "admin", "id": "00000000-0000-0000-0000-000000000000",
	}, "Bearer ignored"), 201)
	raw, err := base64.RawURLEncoding.DecodeString(pair.RefreshToken)
	if err != nil || len(raw) != 32 {
		t.Fatal("refresh token format")
	}
	payload, err := base64.RawURLEncoding.DecodeString(strings.Split(pair.AccessToken, ".")[1])
	if err != nil {
		t.Fatal(err)
	}
	var claims struct {
		Subject string `json:"sub"`
		Role    string `json:"role"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil || claims.Role != "user" || claims.Subject == "00000000-0000-0000-0000-000000000000" {
		t.Fatal("registration accepted supplied role or id")
	}
	expectBearer(t, bearer(pair), "")
	login(t, email, originalPassword)
	expect(t, post(1, "/v1/auth/register", map[string]string{"email": strings.ToUpper(email), "password": originalPassword, "name": "Duplicate"}, ""), 409, "AUTH_EMAIL_TAKEN")
	wrong := post(0, "/v1/auth/login", map[string]string{"email": email, "password": "wrong-password"}, "")
	unknown := post(1, "/v1/auth/login", map[string]string{"email": uniqueEmail(), "password": "wrong-password"}, "")
	expect(t, wrong, 401, "AUTH_INVALID_CREDENTIALS")
	expect(t, unknown, 401, "AUTH_INVALID_CREDENTIALS")
	if wrong.detail != "Invalid email or password" || unknown.detail != wrong.detail ||
		unknown.header.Get("WWW-Authenticate") != "" || wrong.header.Get("WWW-Authenticate") != "" {
		t.Fatal("login failures differ")
	}
}

func TestRotationReplayLogoutAndIndependentFamilies(t *testing.T) {
	forPublicTargets(t, testRotationReplayLogoutAndIndependentFamilies)
}

func testRotationReplayLogoutAndIndependentFamilies(t *testing.T) {
	email := uniqueEmail()
	first := register(t, email, originalPassword)
	another := login(t, email, originalPassword)
	second := expectPair(t, post(1, "/v1/auth/refresh", map[string]string{"refreshToken": first.RefreshToken}, "Bearer expired-or-garbage"), 200)
	third := expectPair(t, refresh(0, second.RefreshToken), 200)
	if first.RefreshToken == second.RefreshToken || second.RefreshToken == third.RefreshToken {
		t.Fatal("refresh token did not rotate")
	}
	r := refresh(1, first.RefreshToken)
	expect(t, r, 401, "AUTH_REFRESH_REUSED")
	if r.detail != "Refresh token was already used. All sessions from this sign-in have been revoked." {
		t.Fatal("reuse detail changed")
	}
	expect(t, refresh(0, third.RefreshToken), 401, "AUTH_REFRESH_REUSED")
	expectBearer(t, bearer(first), "")
	anotherSuccessor := expectPair(t, refresh(1, another.RefreshToken), 200)
	r = logout(0, another.RefreshToken)
	expect(t, r, 204, "")
	if len(r.body) != 0 {
		t.Fatal("logout returned a body")
	}
	expect(t, refresh(1, anotherSuccessor.RefreshToken), 401, "AUTH_REFRESH_REUSED")
	expect(t, logout(0, "made-up"), 204, "")
	expect(t, refresh(0, "made-up"), 401, "AUTH_REFRESH_INVALID")
	expect(t, logout(1, "made-up"), 204, "")
}

func TestBearerRejections(t *testing.T) { forPublicTargets(t, testBearerRejections) }

func testBearerRejections(t *testing.T) {
	pair := register(t, uniqueEmail(), originalPassword)
	expectBearer(t, "", "AUTH_TOKEN_MISSING")
	expectBearer(t, "Basic aaa", "AUTH_TOKEN_MISSING")
	expectBearer(t, bearer(pair)+"x", "AUTH_TOKEN_INVALID")
	expectBearer(t, "Bearer two words", "AUTH_TOKEN_INVALID")
	expectBearer(t, "Bearer "+pair.RefreshToken, "AUTH_TOKEN_INVALID")
	payload := strings.Split(pair.AccessToken, ".")[1]
	unsigned := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`)) + "." + payload + "."
	expectBearer(t, "Bearer "+unsigned, "AUTH_TOKEN_INVALID")
	expectBearer(t, bearer(pair), "")
}

func TestSignedExpiredAndVersionClaims(t *testing.T) {
	forPublicTargets(t, testSignedExpiredAndVersionClaims)
}

func testSignedExpiredAndVersionClaims(t *testing.T) {
	if testKey == nil {
		t.Skip("requires local issuer key")
	}
	pair := register(t, uniqueEmail(), originalPassword)
	issuer, err := token.NewIssuer(testKey, 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := token.NewVerifier(issuer.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	identity, err := verifier.Verify(pair.AccessToken, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	expired, err := issuer.Issue(identity, time.Now().Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	expectBearer(t, "Bearer "+expired, "AUTH_TOKEN_EXPIRED")

	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.EdDSA, Key: testKey},
		(&jose.SignerOptions{}).WithHeader("kid", issuer.PublicKey().KeyID))
	if err != nil {
		t.Fatal(err)
	}
	claims := map[string]any{"sub": identity.Subject, "role": "user", "iat": time.Now().Unix(), "ver": 0}
	signed := func() string {
		t.Helper()
		raw, err := jwt.Signed(signer).Claims(claims).Serialize()
		if err != nil {
			t.Fatal(err)
		}
		return "Bearer " + raw
	}
	expectBearer(t, signed(), "AUTH_TOKEN_INVALID")
	claims["exp"] = time.Now().Add(time.Minute).Unix()
	claims["ver"] = 7
	expectBearer(t, signed(), "AUTH_TOKEN_INVALID")
	claims["ver"] = 0
	expectBearer(t, signed(), "")
	claims["sub"] = "00000000-0000-0000-0000-000000000000"
	expectBearer(t, signed(), "AUTH_TOKEN_INVALID")
}

func TestAuthValidation(t *testing.T) { forPublicTargets(t, testAuthValidation) }

func testAuthValidation(t *testing.T) {
	r := post(0, "/v1/auth/register", map[string]string{"email": "not-an-email", "password": "short"}, "")
	expect(t, r, 400, "VALIDATION_FAILED")
	var problem httpx.Problem
	if err := json.Unmarshal(r.body, &problem); err != nil {
		t.Fatal(err)
	}
	want := []httpx.FieldIssue{
		{Path: "email", Message: "must be a well-formed email address"},
		{Path: "name", Message: "must not be blank"},
		{Path: "password", Message: "size must be between 8 and 256"},
	}
	if len(problem.Errors) != len(want) {
		t.Fatalf("issues: %v", problem.Errors)
	}
	for i, issue := range problem.Errors {
		if issue != want[i] {
			t.Fatalf("issue %d: %v", i, issue)
		}
	}
	r = post(0, "/v1/auth/register", map[string]string{"email": uniqueEmail(), "password": originalPassword, "name": "a\u0000b"}, "")
	expect(t, r, 400, "VALIDATION_FAILED")
	if !strings.Contains(string(r.body), "must not contain control characters") {
		t.Fatal("control character message missing")
	}
	expect(t, post(0, "/v1/auth/logout", map[string]string{"refreshToken": "\t  "}, ""), 400, "VALIDATION_FAILED")
}

func TestPasswordChangeSignsOutEveryDevice(t *testing.T) {
	forPublicTargets(t, testPasswordChangeSignsOutEveryDevice)
}

func testPasswordChangeSignsOutEveryDevice(t *testing.T) {
	email := uniqueEmail()
	phone := register(t, email, originalPassword)
	laptop := login(t, email, originalPassword)
	rotated := expectPair(t, refresh(1, phone.RefreshToken), 200)
	fresh := expectPair(t, changePassword(phone, originalPassword, "another-horse-battery"), 200)
	for _, old := range []string{phone.AccessToken, laptop.AccessToken, rotated.AccessToken} {
		expectBearer(t, "Bearer "+old, "AUTH_TOKEN_INVALID")
	}
	for _, raw := range []string{phone.RefreshToken, laptop.RefreshToken, rotated.RefreshToken} {
		expect(t, refresh(1, raw), 401, "AUTH_REFRESH_INVALID")
	}
	expectBearer(t, bearer(fresh), "")
	expect(t, post(0, "/v1/auth/login", map[string]string{"email": email, "password": originalPassword}, ""), 401, "AUTH_INVALID_CREDENTIALS")
	login(t, email, "another-horse-battery")
	expectPair(t, refresh(1, fresh.RefreshToken), 200)
}

func TestPasswordChangeWrongCurrentAndValidation(t *testing.T) {
	forPublicTargets(t, testPasswordChangeWrongCurrentAndValidation)
}

func testPasswordChangeWrongCurrentAndValidation(t *testing.T) {
	email := uniqueEmail()
	pair := register(t, email, originalPassword)
	r := changePassword(pair, "wrong-password", "another-horse-battery")
	expect(t, r, 403, "AUTH_INVALID_CREDENTIALS")
	if r.detail != "Current password is incorrect" {
		t.Fatalf("wrong password detail: %s", r.detail)
	}
	expectBearer(t, bearer(pair), "")
	login(t, email, originalPassword)
	expectPair(t, refresh(1, pair.RefreshToken), 200)
	r = changePassword(pair, originalPassword, "short")
	expect(t, r, 400, "VALIDATION_FAILED")
	var problem httpx.Problem
	if err := json.Unmarshal(r.body, &problem); err != nil || len(problem.Errors) != 1 || problem.Errors[0].Path != "newPassword" ||
		problem.Errors[0].Message != "size must be between 8 and 256" {
		t.Fatalf("password validation: %s", r.body)
	}
	expectBearer(t, "", "AUTH_TOKEN_MISSING")
}
