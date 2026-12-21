package httpx

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"go.opentelemetry.io/otel/trace"
)

func readProblem(t *testing.T, w *httptest.ResponseRecorder, status int, code string) Problem {
	t.Helper()
	if w.Code != status || w.Header().Get("Content-Type") != "application/problem+json" {
		t.Fatalf("status=%d, content type=%s, body=%s", w.Code, w.Header().Get("Content-Type"), w.Body)
	}
	var p Problem
	if err := json.Unmarshal(w.Body.Bytes(), &p); err != nil {
		t.Fatal(err)
	}
	if p.Status != status || p.ErrorCode != code || p.Type != "about:blank" ||
		p.RequestID == "" || p.RequestID != w.Header().Get("X-Request-Id") {
		t.Fatalf("unexpected problem: %+v", p)
	}
	return p
}

func TestProblemMux(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /known/{name}", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(r.PathValue("name")))
	})
	handler := RequestIDs(SecurityHeaders(ProblemMux(mux)))

	tests := []struct {
		method, path, code, instance string
		status                       int
	}{
		{"GET", "/missing%2Fpath?a=secret", "NOT_FOUND", "/missing%2Fpath", 404},
		{"POST", "/known/item", "METHOD_NOT_ALLOWED", "/known/item", 405},
	}
	for _, test := range tests {
		t.Run(test.code, func(t *testing.T) {
			w := httptest.NewRecorder()
			r := httptest.NewRequest(test.method, test.path, nil)
			r.Header.Set("X-Request-Id", "web.42")
			handler.ServeHTTP(w, r)
			p := readProblem(t, w, test.status, test.code)
			if p.Title != http.StatusText(test.status) || p.Instance != test.instance || p.RequestID != "web.42" {
				t.Fatalf("unexpected problem %+v", p)
			}
			if strings.Contains(w.Body.String(), "errors") || strings.Contains(w.Body.String(), "detail") {
				t.Fatalf("unexpected optional fields: %s", w.Body)
			}
			if test.status == 405 && w.Header().Get("Allow") != "GET, HEAD" {
				t.Fatalf("Allow=%q", w.Header().Get("Allow"))
			}
			if w.Header().Get("X-Content-Type-Options") != "nosniff" || w.Header().Get("X-Frame-Options") != "DENY" {
				t.Fatal("missing security headers")
			}
		})
	}

	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest("GET", "/known/item", nil))
	if w.Code != 200 || w.Body.String() != "item" {
		t.Fatalf("route=%d %s", w.Code, w.Body)
	}
}

func TestRequestsIDs(t *testing.T) {
	const traceID = "0af7651916cd43dd8448eb211c80319c"
	const parent = "00-" + traceID + "-b7ad6b7169203331-01"
	tests := []struct {
		header, traceparent, want string
		active                    bool
	}{
		{"web.42:_-", parent, "web.42:_-", false},
		{"invalid space", parent, traceID, false},
		{strings.Repeat("x", 128), "", strings.Repeat("x", 128), false},
		{strings.Repeat("x", 129), "", "", false},
		{"💣", "invalid", "", false},
		{"", "", traceID, true},
		{"", "00-00000000000000000000000000000000-b7ad6b7169203331-01", "", false},
	}
	for _, test := range tests {
		r := httptest.NewRequest("GET", "/", nil)
		r.Header.Add("X-Request-Id", test.header)
		r.Header.Add("X-Request-Id", "second")
		r.Header.Set("traceparent", test.traceparent)
		if test.active {
			id, _ := trace.TraceIDFromHex(traceID)
			span, _ := trace.SpanIDFromHex("b7ad6b7169203331")
			r = r.WithContext(trace.ContextWithSpanContext(context.Background(), trace.NewSpanContext(trace.SpanContextConfig{TraceID: id, SpanID: span})))
		}
		w := httptest.NewRecorder()
		handler := RequestIDs(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			id := RequestID(r.Context())
			if w.Header().Get("X-Request-Id") != id || id == "second" {
				t.Fatalf("id header not set before handler: %q", id)
			}
			if test.want != "" && id != test.want {
				t.Fatalf("request ID=%q, want %q", id, test.want)
			}
			if test.want == "" && !regexp.MustCompile("^[0-9a-f]{32}$").MatchString(id) {
				t.Fatalf("random ID=%q", id)
			}
			w.WriteHeader(http.StatusNoContent)
		}))
		handler.ServeHTTP(w, r)
	}
}

func TestRecover(t *testing.T) {
	handler := RequestIDs(SecurityHeaders(Recover(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		panic("private-panic-value")
	}))))
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest("GET", "/panic", nil))
	p := readProblem(t, w, 500, "INTERNAL_SERVER_ERROR")
	if p.Detail != "Something went wrong on our side." || strings.Contains(w.Body.String(), "private-panic-value") {
		t.Fatalf("unexpected panic response: %s", w.Body)
	}
	if w.Header().Get("X-Frame-Options") != "DENY" {
		t.Fatal("missing security header")
	}
}

func TestDecodeJSON(t *testing.T) {
	type request struct {
		Name *string `json:"name"`
	}
	for _, body := range []string{"", "null", "[]", "{", `{"name":123}`, `{"name":true}`, `{"name":{}}`, `{"name":"ok"} {}`} {
		t.Run(body, func(t *testing.T) {
			r := httptest.NewRequest("POST", "/", strings.NewReader(body))
			w := httptest.NewRecorder()
			var dst request
			if DecodeJSON(w, r, &dst) {
				t.Fatal("unreadable body accepted")
			}
			readProblem(t, w, 400, "BAD_REQUEST")
		})
	}
	for _, body := range []string{`{"name":null}`, `{}`, `{"NAME":9, "extra":true}`} {
		r := httptest.NewRequest("POST", "/", strings.NewReader(body))
		var dst request
		if !DecodeJSON(httptest.NewRecorder(), r, &dst) || dst.Name != nil {
			t.Fatalf("null, missing or unknown input %s bound as %+v", body, dst)
		}
	}
	var dst request
	if !DecodeJSON(httptest.NewRecorder(), httptest.NewRequest("POST", "/", strings.NewReader(`{"name":"สมชาย","role":"admin"}`)), &dst) ||
		dst.Name == nil || *dst.Name != "สมชาย" {
		t.Fatalf("valid request did not bind: %+v", dst)
	}

	w := httptest.NewRecorder()
	r := httptest.NewRequest("POST", "/", strings.NewReader(`{"name":"ok"}   `))
	r.Body = http.MaxBytesReader(w, r.Body, 14)
	if DecodeJSON(w, r, &dst) {
		t.Fatal("oversized request accepted")
	}
	p := readProblem(t, w, 413, "CONTENT_TOO_LARGE")
	if p.Title != "Content Too Large" || p.Detail != "Request body is larger than 14 bytes" {
		t.Fatalf("unexpected body-limit problem %+v", p)
	}
}

func TestValidation(t *testing.T) {
	var v Validation
	empty := ""
	long := "😀😀😀😀😀"
	invalidName := "a\x00b"
	invalidEmail := "invalid-email"
	v.NotNull("password", nil)
	v.NotBlank("name", &empty)
	v.Size("name", &long, 0, 8)
	v.NoControls("name", &invalidName)
	v.Email("email", &invalidEmail)
	v.Range("limit", 0, 1, 100)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("POST", "/v1/auth/register", nil)
	if !v.WriteIfInvalid(w, r) {
		t.Fatal("validation did not fail")
	}
	p := readProblem(t, w, 400, "VALIDATION_FAILED")
	want := []FieldIssue{
		{"email", "must be a well-formed email address"},
		{"limit", "must be greater than or equal to 1"},
		{"name", "must not be blank"},
		{"name", "size must be between 0 and 8"},
		{"name", "must not contain control characters"},
		{"password", "must not be null"},
	}
	if !reflect.DeepEqual(p.Errors, want) || p.Detail != "Request validation failed" {
		t.Fatalf("issues=%+v", p.Errors)
	}
	if UTF16Length("😀สมชาย") != 7 || Strip("\u001c  สมชาย\u2003") != "สมชาย" || Strip("\u00a0") != "\u00a0" {
		t.Fatal("Java Unicode semantics differ")
	}
	if actual := NormalizeEmail(" İ@EXAMPLE.COM "); actual != "i\u0307@example.com" {
		t.Fatalf("email normalized to %q", actual)
	}
	var valid Validation
	email := "somchai@例え.テスト"
	valid.Email("email", &email)
	valid.Size("password", &empty, 0, 256)
	if valid.WriteIfInvalid(httptest.NewRecorder(), r) {
		t.Fatalf("valid fields rejected: %+v", valid)
	}
}
