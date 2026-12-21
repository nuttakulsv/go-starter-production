package identity

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/nuttakulsv/go-starter-production/internal/httpx"
	"go.opentelemetry.io/otel/propagation"
)

const sessionTimeout = 10 * time.Second

// NewHTTPClient creates the shared transport for private identity requests.
// HTTP/1 avoids HTTP/2 stream replay on a refused stream or GOAWAY.
func NewHTTPClient() *http.Client {
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	return &http.Client{
		Transport: &http.Transport{
			Protocols:    protocols,
			DialContext:  (&net.Dialer{Timeout: 2 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
			MaxIdleConns: 64, MaxIdleConnsPerHost: 32, MaxConnsPerHost: 128,
			IdleConnTimeout: 45 * time.Second, TLSHandshakeTimeout: 2 * time.Second,
			ResponseHeaderTimeout: sessionTimeout, MaxResponseHeaderBytes: 32 << 10,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// Client implements Sessions over a fixed, private identity origin.
type Client struct {
	base          *url.URL
	http          *http.Client
	internalToken string
}

// NewClient constructs a session adapter using the application's shared client.
func NewClient(base *url.URL, client *http.Client, internalToken string) *Client {
	return &Client{base: base, http: client, internalToken: internalToken}
}

// Register delegates registration to identity.
func (c *Client) Register(ctx context.Context, input RegisterInput) (TokenPair, error) {
	return c.post(ctx, "/internal/v1/auth/register", input, http.StatusCreated, "")
}

// Login delegates credential verification to identity.
func (c *Client) Login(ctx context.Context, input LoginInput) (TokenPair, error) {
	return c.post(ctx, "/internal/v1/auth/login", input, http.StatusOK, "")
}

// Refresh delegates token rotation to identity.
func (c *Client) Refresh(ctx context.Context, raw string) (TokenPair, error) {
	return c.post(ctx, "/internal/v1/auth/refresh", refreshRequest{RefreshToken: &raw}, http.StatusOK, "")
}

// Logout delegates refresh family revocation to identity.
func (c *Client) Logout(ctx context.Context, raw string) error {
	_, err := c.post(ctx, "/internal/v1/auth/logout", refreshRequest{RefreshToken: &raw}, http.StatusNoContent, "")
	return err
}

// ChangePassword forwards the original user credential for identity to verify.
func (c *Client) ChangePassword(ctx context.Context, input ChangePasswordInput) (TokenPair, error) {
	return c.post(ctx, "/internal/v1/users/me/password", changePasswordRequest{
		CurrentPassword: &input.CurrentPassword, NewPassword: &input.NewPassword,
	}, http.StatusOK, input.UserAuthorization)
}

func (c *Client) post(ctx context.Context, path string, input any, expected int, userAuthorization string) (TokenPair, error) {
	ctx, cancel := context.WithTimeout(ctx, sessionTimeout)
	defer cancel()
	var body bytes.Buffer
	encoder := json.NewEncoder(&body)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(input); err != nil {
		return TokenPair{}, errInternal
	}
	body.Truncate(body.Len() - 1) // Encoder appends a newline unnecessary on the wire.
	// A non-rewindable, non-empty body prevents net/http from replaying a POST,
	// even on a reused connection that failed before writing any bytes.
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base.JoinPath(path).String(), io.NopCloser(&body)) //nolint:gosec // path is a constant
	if err != nil {
		return TokenPair{}, errUnavailable
	}
	req.ContentLength = int64(body.Len())
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+c.internalToken)
	if userAuthorization != "" {
		req.Header.Set("X-User-Authorization", userAuthorization)
	}
	propagation.TraceContext{}.Inject(ctx, propagation.HeaderCarrier(req.Header))
	if id := httpx.RequestID(ctx); id != "" {
		req.Header.Set("X-Request-Id", id)
	}
	res, err := c.http.Do(req)
	if err != nil {
		return TokenPair{}, errUnavailable
	}
	defer res.Body.Close()
	const maxResponse = 64 << 10
	data, err := io.ReadAll(io.LimitReader(res.Body, maxResponse+1))
	if err != nil || len(data) > maxResponse || ctx.Err() != nil {
		return TokenPair{}, errUnavailable
	}
	if res.StatusCode != expected {
		return TokenPair{}, remoteFailure(res.StatusCode, data)
	}
	if expected == http.StatusNoContent {
		return TokenPair{}, nil
	}
	var pair TokenPair
	if err := json.Unmarshal(data, &pair); err != nil || pair.TokenType != "Bearer" || pair.AccessToken == "" || pair.RefreshToken == "" || pair.ExpiresIn <= 0 {
		return TokenPair{}, errUnavailable
	}
	return pair, nil
}

func remoteFailure(status int, data []byte) error {
	var problem httpx.Problem
	if err := json.Unmarshal(data, &problem); err != nil || problem.Status != status {
		return errUnavailable
	}
	for _, failure := range []*Failure{errEmailTaken, errCredentials, errCurrentPassword, errRefreshInvalid,
		errRefreshExpired, errRefreshReused, errUserGone, errTokenInvalid, errTokenExpired, errTokenMissing, errInternal} {
		if failure.Status == status && failure.Code == problem.ErrorCode {
			return failure
		}
	}
	if status == http.StatusServiceUnavailable && problem.ErrorCode == errHashCapacity.Code && problem.Detail == errHashCapacity.Detail {
		return errHashCapacity
	}
	// These can arise from the private listener's independent body and binding limits.
	switch {
	case status == 400 && problem.ErrorCode == "VALIDATION_FAILED",
		status == 400 && problem.ErrorCode == "BAD_REQUEST",
		status == 413 && problem.ErrorCode == "CONTENT_TOO_LARGE",
		status == 415 && problem.ErrorCode == "UNSUPPORTED_MEDIA_TYPE":
		return &Failure{Status: status, Code: problem.ErrorCode, Detail: problem.Detail, Issues: problem.Errors}
	default:
		return errUnavailable
	}
}

// Ready probes identity's readiness endpoint within the caller's deadline.
func (c *Client) Ready(ctx context.Context) bool {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base.JoinPath("/health/ready").String(), nil)
	if err != nil {
		return false
	}
	res, err := c.http.Do(req)
	if err != nil {
		return false
	}
	defer res.Body.Close()
	_, err = io.Copy(io.Discard, io.LimitReader(res.Body, 1024))
	return err == nil && res.StatusCode == http.StatusOK
}
