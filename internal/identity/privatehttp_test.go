package identity

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/nuttakulsv/go-starter-production/internal/httpx"
	"github.com/nuttakulsv/go-starter-production/internal/token"
)

type unreadableBody struct{ t *testing.T }

func (b unreadableBody) Read([]byte) (int, error) {
	b.t.Fatal("unauthenticated request body was read")
	return 0, nil
}

func (unreadableBody) Close() error { return nil }

func TestPrivateWorkloadAuthentication(t *testing.T) {
	stub := &sessionStub{}
	mux := http.NewServeMux()
	RegisterPrivateRoutes(mux.Handle, stub, nil)
	for _, path := range []string{"/health/live", "/health/ready", "/.well-known/jwks.json"} {
		mux.HandleFunc("GET "+path, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	}
	handler := AuthenticateWorkload(testInternalToken, httpx.BodyLimit(100, httpx.ProblemMux(mux)))
	for _, path := range []string{"/internal/v1/auth/register", "/internal/v1/auth/login", "/internal/v1/auth/refresh", "/internal/v1/auth/logout", "/internal/v1/users/me/password", "/internal/unknown", "/extra/../internal/v1/auth/logout", "/%69nternal/v1/auth/logout"} {
		for _, headers := range [][]string{nil, {"Bearer wrong"}, {"Bearer " + testInternalToken + "x"}, {"Bearer " + testInternalToken, "Bearer wrong"}} {
			req := httptest.NewRequest("POST", path, unreadableBody{t})
			req.ContentLength = 1000 // Authentication must also precede a size rejection.
			req.Header.Set("Content-Type", "application/json")
			for _, header := range headers {
				req.Header.Add("Authorization", header)
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			assertPrivateProblem(t, rec, 401, "AUTH_TOKEN_INVALID")
		}
	}
	if len(stub.inputs) != 0 {
		t.Fatal("unauthenticated request reached a session operation")
	}
	req := httptest.NewRequest("POST", "/internal/v1/auth/logout", strings.NewReader(`{"refreshToken":"refresh"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+testInternalToken)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != 204 || !reflect.DeepEqual(stub.inputs, []any{"refresh"}) {
		t.Fatal("authenticated workload could not invoke logout")
	}
	for _, path := range []string{"/health/live", "/health/ready", "/.well-known/jwks.json"} {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
		if rec.Code != 200 {
			t.Errorf("open endpoint %s returned %d", path, rec.Code)
		}
	}
}

func TestPrivatePasswordVerifiesUserCredential(t *testing.T) {
	issuer, verifier := privateTestKeys(t)
	otherIssuer, _ := privateTestKeys(t)
	claims := token.Claims{Subject: "f02a4099-5601-4ef3-ab5f-bda5706d16b3", Role: "user", Version: 3}
	sign := func(issuer *token.Issuer, now time.Time) string {
		t.Helper()
		raw, err := issuer.Issue(claims, now)
		if err != nil {
			t.Fatal(err)
		}
		return "Bearer " + raw
	}
	stub := &sessionStub{}
	mux := http.NewServeMux()
	RegisterPrivateRoutes(mux.Handle, stub, verifier)
	handler := AuthenticateWorkload(testInternalToken, httpx.ProblemMux(mux))
	for _, test := range []struct {
		header string
		code   string
	}{
		{"", "AUTH_TOKEN_MISSING"},
		{"Bearer invalid", "AUTH_TOKEN_INVALID"},
		{sign(otherIssuer, time.Now()), "AUTH_TOKEN_INVALID"},
		{sign(issuer, time.Now().Add(-2*time.Hour)), "AUTH_TOKEN_EXPIRED"},
	} {
		req := httptest.NewRequest("POST", "/internal/v1/users/me/password", unreadableBody{t})
		req.Header.Set("Authorization", "Bearer "+testInternalToken)
		req.Header.Set("X-User-Authorization", test.header)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		assertPrivateProblem(t, rec, 401, test.code)
	}
	if len(stub.inputs) != 0 {
		t.Fatal("invalid user credential reached password change")
	}
	// A caller cannot supply a victim's identity or version through JSON.
	req := httptest.NewRequest("POST", "/internal/v1/users/me/password", strings.NewReader(`{"subject":"d87ba5a0-985d-432d-a33d-4892438cbc9e","tokenVersion":0,"currentPassword":"current","newPassword":"new-password"}`))
	req.Header.Set("Authorization", "Bearer "+testInternalToken)
	req.Header.Set("X-User-Authorization", sign(issuer, time.Now()))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	want := ChangePasswordInput{Claims: claims, CurrentPassword: "current", NewPassword: "new-password"}
	if rec.Code != 200 || !reflect.DeepEqual(stub.inputs, []any{want}) {
		t.Fatal("password change did not use the verified subject and version")
	}
}

func assertPrivateProblem(t *testing.T, rec *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	var problem httpx.Problem
	if err := json.Unmarshal(rec.Body.Bytes(), &problem); err != nil || rec.Code != status || problem.ErrorCode != code ||
		rec.Header().Get("Content-Type") != "application/problem+json" {
		t.Fatalf("expected %d %s, got %d %s", status, code, rec.Code, problem.ErrorCode)
	}
}
