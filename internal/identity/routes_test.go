package identity

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/nuttakulsv/go-starter-production/internal/httpx"
)

func ptr(value string) *string { return &value }

func TestRegisterValidationNormalization(t *testing.T) {
	body := registerRequest{
		Email:    ptr("\u001c İ@ตัวอย่าง.ไทย\u2003"),
		Password: ptr("        "),
		Name:     ptr("\tสมชาย  ใจดี\u2003"),
	}
	if issues := body.validate(); len(issues) != 0 {
		t.Fatalf("issues: %v", issues)
	}
	if *body.Email != "i\u0307@ตัวอย่าง.ไทย" || *body.Password != "        " || *body.Name != "สมชาย  ใจดี" {
		t.Fatalf("normalization: %+v", body)
	}
	for _, fixture := range []struct {
		name   string
		body   registerRequest
		issues httpx.Validation
	}{
		{"omitted", registerRequest{}, httpx.Validation{
			{Path: "email", Message: "must not be blank"},
			{Path: "password", Message: "must not be null"},
			{Path: "name", Message: "must not be blank"},
		}},
		{"empty", registerRequest{ptr(""), ptr(""), ptr("")}, httpx.Validation{
			{Path: "email", Message: "must not be blank"},
			{Path: "password", Message: "size must be between 8 and 256"},
			{Path: "name", Message: "must not be blank"},
		}},
		{"utf16", registerRequest{ptr("user@example.com"), ptr("😀😀😀"), ptr(strings.Repeat("😀", 51))}, httpx.Validation{
			{Path: "password", Message: "size must be between 8 and 256"},
			{Path: "name", Message: "size must be between 0 and 100"},
		}},
		{"control", registerRequest{ptr("user@example.com"), ptr("12345678"), ptr("a\u0000b")}, httpx.Validation{
			{Path: "name", Message: "must not contain control characters"},
		}},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			if issues := fixture.body.validate(); !reflect.DeepEqual(issues, fixture.issues) {
				t.Fatalf("got %v want %v", issues, fixture.issues)
			}
		})
	}
	refresh := refreshRequest{ptr(" arbitrary-token ")}
	if issues := refresh.validate(); len(issues) != 0 || *refresh.RefreshToken != " arbitrary-token " {
		t.Fatal("refresh token was trimmed or rejected")
	}
}

func TestValidationAndHashCapacityResponses(t *testing.T) {
	// Nil pool and issuer deliberately detect accidental business calls on
	// invalid requests. Capacity rejection happens before registration SQL.
	gate := newHashGate(1)
	release, err := gate.acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	gate.waiting <- struct{}{}
	gate.waiting <- struct{}{}
	sessions := &Service{passwords: gate}
	mux := http.NewServeMux()
	RegisterRoutes(mux.Handle, sessions)
	cases := []struct {
		body   string
		status int
		code   string
	}{
		{`{}`, 400, "VALIDATION_FAILED"},
		{`{"email":null,"name":null,"password":null}`, 400, "VALIDATION_FAILED"},
		{`{"EMAIL":"user@example.com","name":"Name","password":"password"}`, 400, "VALIDATION_FAILED"},
		{`{"email":"user@example.com","name":"Name","password":"password"}`, 503, "SERVICE_UNAVAILABLE"},
		{`{"email":`, 400, "BAD_REQUEST"},
	}
	for _, test := range cases {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest("POST", "/v1/auth/register", strings.NewReader(test.body))
		req.Header.Set("Content-Type", "application/json")
		mux.ServeHTTP(rec, req)
		var problem httpx.Problem
		if err := json.Unmarshal(rec.Body.Bytes(), &problem); err != nil || rec.Code != test.status || problem.ErrorCode != test.code {
			t.Fatalf("body %s: %d %s (%v)", test.body, rec.Code, rec.Body, err)
		}
		if test.status == 503 && rec.Header().Get("Retry-After") != "1" {
			t.Fatal("capacity response missing Retry-After")
		}
	}
}
