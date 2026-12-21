package e2e

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nuttakulsv/go-starter-production/internal/identity"
	"github.com/nuttakulsv/go-starter-production/internal/token"
)

func localDB(t *testing.T) context.Context {
	t.Helper()
	if testPool == nil {
		t.Skip("requires the locally managed PostgreSQL database")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func digest(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func TestJWKS(t *testing.T) { forPublicTargets(t, testJWKS) }

func testJWKS(t *testing.T) {
	r := request(0, "GET", "/.well-known/jwks.json", nil, "Bearer ignored")
	expect(t, r, 200, "")
	var set struct {
		Keys []map[string]any `json:"keys"`
	}
	if err := json.Unmarshal(r.body, &set); err != nil || len(set.Keys) < 1 {
		t.Fatalf("invalid JWKS: %s (%v)", r.body, err)
	}
	for _, key := range set.Keys {
		if key["kty"] != "OKP" || key["crv"] != "Ed25519" || key["alg"] != "EdDSA" || key["use"] != "sig" ||
			key["x"] == nil || key["kid"] == nil || key["d"] != nil {
			t.Fatalf("unexpected JWK: %v", key)
		}
	}
}

func TestRefreshDigestExpiryAndCleanup(t *testing.T) {
	forPublicTargets(t, testRefreshDigestExpiryAndCleanup)
}

func testRefreshDigestExpiryAndCleanup(t *testing.T) {
	ctx := localDB(t)
	email := uniqueEmail()
	pair := register(t, email, originalPassword)
	var storedHash string
	if err := testPool.QueryRow(ctx, `
		SELECT r.token_hash FROM refresh_tokens r JOIN users u ON u.id=r.user_id WHERE u.email=$1`, email).Scan(&storedHash); err != nil || storedHash != digest(pair.RefreshToken) {
		t.Fatalf("stored refresh digest differs from SHA-256 of token string: %v", err)
	}
	expire := func(raw string) {
		t.Helper()
		tag, err := testPool.Exec(ctx, "UPDATE refresh_tokens SET expires_at=now()-interval '1 second' WHERE token_hash=$1", digest(raw))
		if err != nil || tag.RowsAffected() != 1 {
			t.Fatalf("expire token: %v", err)
		}
	}
	expire(pair.RefreshToken)
	expect(t, refresh(0, pair.RefreshToken), 401, "AUTH_REFRESH_EXPIRED")
	expect(t, logout(1, pair.RefreshToken), 204, "")
	expect(t, refresh(0, pair.RefreshToken), 401, "AUTH_REFRESH_REUSED")
	newPair := login(t, email, originalPassword)
	// Issuance removes the fully expired family.
	expect(t, refresh(1, pair.RefreshToken), 401, "AUTH_REFRESH_INVALID")
	successor := expectPair(t, refresh(0, newPair.RefreshToken), 200)
	expire(newPair.RefreshToken)
	login(t, email, originalPassword)
	// The expired parent must remain as replay evidence while its child lives.
	expect(t, refresh(1, newPair.RefreshToken), 401, "AUTH_REFRESH_REUSED")
	expect(t, refresh(0, successor.RefreshToken), 401, "AUTH_REFRESH_REUSED")
}

func TestIssuanceRollback(t *testing.T) { forPublicTargets(t, testIssuanceRollback) }

func testIssuanceRollback(t *testing.T) {
	ctx := localDB(t)
	rotationEmail := "rollback-" + uniqueEmail()
	pair := register(t, rotationEmail, originalPassword)
	_, err := testPool.Exec(ctx, `
		CREATE FUNCTION e2e_reject_refresh() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			IF EXISTS (SELECT 1 FROM users WHERE id=NEW.user_id AND email LIKE 'rollback-%') THEN
				RAISE EXCEPTION 'injected refresh insert failure';
			END IF;
			RETURN NEW;
		END $$`)
	if err != nil {
		t.Fatal(err)
	}
	dropTrigger := func() {
		t.Helper()
		if _, err := testPool.Exec(ctx, "DROP TRIGGER IF EXISTS e2e_reject_refresh ON refresh_tokens"); err != nil {
			t.Error(err)
		}
	}
	t.Cleanup(func() {
		dropTrigger()
		if _, err := testPool.Exec(ctx, "DROP FUNCTION IF EXISTS e2e_reject_refresh()"); err != nil {
			t.Error(err)
		}
	})
	if _, err := testPool.Exec(ctx, `
		CREATE TRIGGER e2e_reject_refresh BEFORE INSERT ON refresh_tokens FOR EACH ROW EXECUTE FUNCTION e2e_reject_refresh()`); err != nil {
		t.Fatal(err)
	}
	newEmail := "rollback-" + uniqueEmail()
	expect(t, post(0, "/v1/auth/register", map[string]string{"email": newEmail, "name": "User", "password": originalPassword}, ""), 500, "INTERNAL_SERVER_ERROR")
	var exists bool
	if err := testPool.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM users WHERE email=$1)", newEmail).Scan(&exists); err != nil || exists {
		t.Fatalf("failed registration left a user: %t (%v)", exists, err)
	}
	expect(t, refresh(1, pair.RefreshToken), 500, "INTERNAL_SERVER_ERROR")
	dropTrigger()
	expectPair(t, refresh(0, pair.RefreshToken), 200)
}

func TestAdminSeedAndMetricHooks(t *testing.T) { forPublicTargets(t, testAdminSeedAndMetricHooks) }

func testAdminSeedAndMetricHooks(t *testing.T) {
	ctx := localDB(t)
	issuer, err := token.NewIssuer(testKey, 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := token.NewVerifier(issuer.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	var failures, reuses atomic.Int32
	svc, err := identity.New(ctx, testPool, issuer, 30*24*time.Hour, 1, identity.Metrics{
		LoginFailure: func() { failures.Add(1) },
		RefreshReuse: func() { reuses.Add(1) },
	})
	if err != nil {
		t.Fatal(err)
	}
	role := func(email, password string) string {
		t.Helper()
		pair := login(t, email, password)
		claims, err := verifier.Verify(pair.AccessToken, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		return claims.Role
	}
	if got := role("seed-admin@example.com", originalPassword); got != "admin" {
		t.Fatalf("startup admin role %s", got)
	}
	email := uniqueEmail()
	pair := register(t, email, originalPassword)
	if err := svc.SeedAdmin(ctx, email, "incorrect-password"); err != nil {
		t.Fatal(err)
	}
	if got := role(email, originalPassword); got != "user" {
		t.Fatal("incorrect seed password promoted existing user")
	}
	if err := svc.SeedAdmin(ctx, email, originalPassword); err != nil {
		t.Fatal(err)
	}
	if got := role(email, originalPassword); got != "admin" {
		t.Fatal("matching seed password did not promote existing user")
	}
	if err := svc.SeedAdmin(ctx, email, "another-password"); err != nil {
		t.Fatal(err)
	}
	if got := role(email, originalPassword); got != "admin" {
		t.Fatal("seeding existing admin changed credentials")
	}

	for _, attempt := range []identity.LoginInput{
		{Email: email, Password: "wrong-password"},
		{Email: uniqueEmail(), Password: "wrong-password"},
	} {
		_, err := svc.Login(ctx, attempt)
		var failure *identity.Failure
		if !errors.As(err, &failure) || failure.Code != "AUTH_INVALID_CREDENTIALS" {
			t.Fatalf("login failure: %v", err)
		}
	}
	if failures.Load() != 2 {
		t.Fatalf("failure counter %d", failures.Load())
	}

	rotated, err := svc.Refresh(ctx, pair.RefreshToken)
	if err != nil {
		t.Fatal(err)
	}
	_, err = svc.Refresh(ctx, pair.RefreshToken)
	var failure *identity.Failure
	if !errors.As(err, &failure) || failure.Code != "AUTH_REFRESH_REUSED" || reuses.Load() != 1 {
		t.Fatalf("replay err %v counter %d", err, reuses.Load())
	}
	// A different issuer must observe the committed family revocation.
	expect(t, refresh(1, rotated.RefreshToken), 401, "AUTH_REFRESH_REUSED")
}

// Two identity replicas starting together both try to create the admin; the
// one that loses the insert must accept the winner's row, not fail startup.
func TestConcurrentAdminSeed(t *testing.T) { forPublicTargets(t, testConcurrentAdminSeed) }

func testConcurrentAdminSeed(t *testing.T) {
	ctx := localDB(t)
	issuer, err := token.NewIssuer(testKey, 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	const replicas = 4
	svc, err := identity.New(ctx, testPool, issuer, 30*24*time.Hour, replicas, identity.Metrics{})
	if err != nil {
		t.Fatal(err)
	}
	email := uniqueEmail()
	errs := make(chan error, replicas)
	for range replicas {
		go func() { errs <- svc.SeedAdmin(ctx, email, originalPassword) }()
	}
	for range replicas {
		if err := <-errs; err != nil {
			t.Errorf("seed failed: %v", err)
		}
	}
	if got := login(t, email, originalPassword); got.AccessToken == "" {
		t.Fatal("seeded admin cannot sign in")
	}
}
