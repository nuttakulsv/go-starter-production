package identity

import (
	"net/http"

	"github.com/nuttakulsv/go-starter-production/internal/httpx"
)

// Failure describes a business or capacity failure that can be returned over HTTP.
type Failure struct {
	Status int
	Code   string
	Detail string
	Issues []httpx.FieldIssue
}

// Error returns the stable problem code.
func (f *Failure) Error() string { return f.Code }

var (
	errEmailTaken      = &Failure{Status: http.StatusConflict, Code: "AUTH_EMAIL_TAKEN", Detail: "Email is already registered"}
	errCredentials     = &Failure{Status: http.StatusUnauthorized, Code: "AUTH_INVALID_CREDENTIALS", Detail: "Invalid email or password"}
	errCurrentPassword = &Failure{Status: http.StatusForbidden, Code: "AUTH_INVALID_CREDENTIALS", Detail: "Current password is incorrect"}
	errRefreshInvalid  = &Failure{Status: http.StatusUnauthorized, Code: "AUTH_REFRESH_INVALID", Detail: "Unknown refresh token"}
	errRefreshExpired  = &Failure{Status: http.StatusUnauthorized, Code: "AUTH_REFRESH_EXPIRED", Detail: "Refresh token expired"}
	errRefreshReused   = &Failure{Status: http.StatusUnauthorized, Code: "AUTH_REFRESH_REUSED", Detail: "Refresh token was already used. All sessions from this sign-in have been revoked."}
	errHashCapacity    = &Failure{Status: http.StatusServiceUnavailable, Code: "SERVICE_UNAVAILABLE", Detail: "Too many requests, try again later"}
	errUserGone        = &Failure{Status: http.StatusNotFound, Code: "NOT_FOUND", Detail: "User no longer exists"}
	errTokenInvalid    = &Failure{Status: http.StatusUnauthorized, Code: "AUTH_TOKEN_INVALID", Detail: "Invalid access token"}
	errTokenExpired    = &Failure{Status: http.StatusUnauthorized, Code: "AUTH_TOKEN_EXPIRED", Detail: "Access token expired"}
	errTokenMissing    = &Failure{Status: http.StatusUnauthorized, Code: "AUTH_TOKEN_MISSING", Detail: "Missing bearer token"}
	errUnavailable     = &Failure{Status: http.StatusServiceUnavailable, Code: "SERVICE_UNAVAILABLE", Detail: "Identity service unavailable"}
	errInternal        = &Failure{Status: http.StatusInternalServerError, Code: "INTERNAL_SERVER_ERROR", Detail: "Something went wrong on our side."}
)
