package identity

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/nuttakulsv/go-starter-production/internal/httpx"
	"github.com/nuttakulsv/go-starter-production/internal/token"
)

type sessionTransport func(*http.Request) (*http.Response, error)

const testInternalToken = "test-internal-workload-token-1234567890"

func (f sessionTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func fakeClient(t *testing.T, transport sessionTransport) *Client {
	t.Helper()
	base, err := url.Parse("http://identity:8090")
	if err != nil {
		t.Fatal(err)
	}
	client := NewHTTPClient()
	client.Transport = transport
	return NewClient(base, client, testInternalToken)
}

type sessionStub struct {
	inputs []any
	err    error
}

var stubPair = TokenPair{TokenType: "Bearer", AccessToken: "access", RefreshToken: "refresh", ExpiresIn: 900}

func (s *sessionStub) Register(_ context.Context, input RegisterInput) (TokenPair, error) {
	s.inputs = append(s.inputs, input)
	return stubPair, s.err
}

func (s *sessionStub) Login(_ context.Context, input LoginInput) (TokenPair, error) {
	s.inputs = append(s.inputs, input)
	return stubPair, s.err
}

func (s *sessionStub) Refresh(_ context.Context, input string) (TokenPair, error) {
	s.inputs = append(s.inputs, input)
	return stubPair, s.err
}

func (s *sessionStub) Logout(_ context.Context, input string) error {
	s.inputs = append(s.inputs, input)
	return s.err
}

func (s *sessionStub) ChangePassword(_ context.Context, input ChangePasswordInput) (TokenPair, error) {
	s.inputs = append(s.inputs, input)
	return stubPair, s.err
}

func TestPrivateSessionRoundTrip(t *testing.T) {
	stub := &sessionStub{}
	issuer, verifier := privateTestKeys(t)
	claims := token.Claims{Subject: "f02a4099-5601-4ef3-ab5f-bda5706d16b3", Role: "user", Version: 3}
	access, err := issuer.Issue(claims, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	RegisterPrivateRoutes(mux.Handle, stub, verifier)
	handler := httpx.RequestIDs(AuthenticateWorkload(testInternalToken, httpx.ProblemMux(mux)))
	const traceparent = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
	const requestID = "request-123"
	var deadline time.Time
	client := fakeClient(t, func(r *http.Request) (*http.Response, error) {
		if r.Method != "POST" || r.URL.Host != "identity:8090" || r.GetBody != nil || r.ContentLength <= 0 ||
			r.Header.Get("X-Request-Id") != requestID || r.Header.Get("traceparent") != traceparent ||
			r.Header.Get("Authorization") != "Bearer "+testInternalToken {
			t.Errorf("incorrect upstream request metadata for %s %s", r.Method, r.URL)
		}
		if r.URL.Path == "/internal/v1/users/me/password" {
			if r.Header.Get("X-User-Authorization") != "Bearer "+access {
				t.Error("password change did not forward the user's bearer token")
			}
			data, err := io.ReadAll(r.Body)
			_ = r.Body.Close()
			if err != nil || string(data) != `{"currentPassword":"password","newPassword":"new-password"}` {
				t.Fatal("password change forwarded unexpected body fields")
			}
			r.Body = io.NopCloser(strings.NewReader(string(data)))
		} else if r.Header.Get("X-User-Authorization") != "" {
			t.Error("unexpected user bearer token")
		}
		if d, ok := r.Context().Deadline(); !ok || !d.Equal(deadline) {
			t.Errorf("deadline = %v, want %v", d, deadline)
		}
		defer r.Body.Close()
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, r)
		return rec.Result(), nil
	})
	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("traceparent", traceparent)
	req.Header.Set("X-Request-Id", requestID)
	httpx.RequestIDs(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), time.Second)
		defer cancel()
		deadline, _ = ctx.Deadline()
		registration := RegisterInput{Email: "user@example.com", Password: "password", Name: "สมชาย"}
		login := LoginInput{Email: "user@example.com", Password: "password"}
		change := ChangePasswordInput{
			Claims:          token.Claims{Subject: "d87ba5a0-985d-432d-a33d-4892438cbc9e", Version: 42},
			CurrentPassword: "password", NewPassword: "new-password",
			UserAuthorization: "Bearer " + access,
		}
		checkPair := func(pair TokenPair, err error) {
			t.Helper()
			if err != nil || pair != stubPair {
				t.Fatalf("pair = %+v (%v)", pair, err)
			}
		}
		checkPair(client.Register(ctx, registration))
		checkPair(client.Login(ctx, login))
		checkPair(client.Refresh(ctx, "refresh"))
		if err := client.Logout(ctx, "refresh"); err != nil {
			t.Fatal(err)
		}
		checkPair(client.ChangePassword(ctx, change))
		change.Claims = claims
		change.UserAuthorization = ""
		if want := []any{registration, login, "refresh", "refresh", change}; !reflect.DeepEqual(stub.inputs, want) {
			t.Fatal("private service did not receive the expected inputs and verified claims")
		}
	})).ServeHTTP(httptest.NewRecorder(), req)
}

func privateTestKeys(t *testing.T) (*token.Issuer, *token.Verifier) {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := token.NewIssuer(key, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := token.NewVerifier(issuer.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	return issuer, verifier
}

func TestClientFailureParity(t *testing.T) {
	for _, want := range []*Failure{errEmailTaken, errCredentials, errCurrentPassword, errRefreshInvalid,
		errRefreshExpired, errRefreshReused, errHashCapacity, errUserGone, errTokenInvalid, errTokenExpired, errTokenMissing, errInternal} {
		t.Run(want.Code+"/"+http.StatusText(want.Status), func(t *testing.T) {
			stub := &sessionStub{err: want}
			private := http.NewServeMux()
			RegisterPrivateRoutes(private.Handle, stub, nil)
			handler := AuthenticateWorkload(testInternalToken, private)
			client := fakeClient(t, func(r *http.Request) (*http.Response, error) {
				defer r.Body.Close()
				rec := httptest.NewRecorder()
				handler.ServeHTTP(rec, r)
				return rec.Result(), nil
			})
			invoke := func(sessions Sessions) *httptest.ResponseRecorder {
				mux := http.NewServeMux()
				RegisterRoutes(mux.Handle, sessions)
				req := httptest.NewRequest("POST", "/v1/auth/refresh", strings.NewReader(`{"refreshToken":"refresh"}`))
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("X-Request-Id", "same-id")
				rec := httptest.NewRecorder()
				httpx.RequestIDs(mux).ServeHTTP(rec, req)
				return rec
			}
			local, remote := invoke(stub), invoke(client)
			if local.Code != remote.Code || local.Body.String() != remote.Body.String() || !reflect.DeepEqual(local.Header(), remote.Header()) {
				t.Fatalf("local = %d %s %v; remote = %d %s %v", local.Code, local.Body, local.Header(), remote.Code, remote.Body, remote.Header())
			}
		})
	}
}

func TestClientUnavailableAndNoRetries(t *testing.T) {
	for _, test := range []struct {
		name      string
		roundTrip sessionTransport
	}{
		{"connection failure", func(*http.Request) (*http.Response, error) { return nil, errors.New("private secret") }},
		{"deadline", func(r *http.Request) (*http.Response, error) { <-r.Context().Done(); return nil, r.Context().Err() }},
		{"redirect", func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 307, Header: http.Header{"Location": {"http://untrusted.example/"}}, Body: io.NopCloser(strings.NewReader(""))}, nil
		}},
		{"bad response", func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 502, Body: io.NopCloser(strings.NewReader("private secret"))}, nil
		}},
		{"malformed success", func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{}`))}, nil
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			calls := 0
			client := fakeClient(t, func(r *http.Request) (*http.Response, error) {
				calls++
				defer r.Body.Close()
				return test.roundTrip(r)
			})
			ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
			defer cancel()
			_, err := client.Refresh(ctx, "rotation")
			if !errors.Is(err, errUnavailable) || calls != 1 {
				t.Fatalf("error=%v, transport calls=%d", err, calls)
			}
			rec := httptest.NewRecorder()
			writeFailure(rec, httptest.NewRequest("POST", "/v1/auth/refresh", nil), err)
			var problem httpx.Problem
			if err := json.Unmarshal(rec.Body.Bytes(), &problem); err != nil || rec.Code != 503 || problem.ErrorCode != "SERVICE_UNAVAILABLE" ||
				rec.Header().Get("Retry-After") != "1" || strings.Contains(rec.Body.String(), "private secret") {
				t.Fatalf("dependency failure: %d %s (%v)", rec.Code, rec.Body, err)
			}
		})
	}
}
