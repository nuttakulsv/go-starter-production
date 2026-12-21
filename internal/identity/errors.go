package identity

import "net/http"

// Failure describes a business or capacity failure that can be returned over HTTP.
type Failure struct {
	Status int
	Code   string
	Detail string
}

// Error returns the stable problem code.
func (f *Failure) Error() string { return f.Code }

var (
	errEmailTaken      = &Failure{http.StatusConflict, "AUTH_EMAIL_TAKEN", "Email is already registered"}
	errCredentials     = &Failure{http.StatusUnauthorized, "AUTH_INVALID_CREDENTIALS", "Invalid email or password"}
	errCurrentPassword = &Failure{http.StatusForbidden, "AUTH_INVALID_CREDENTIALS", "Current password is incorrect"}
	errRefreshInvalid  = &Failure{http.StatusUnauthorized, "AUTH_REFRESH_INVALID", "Unknown refresh token"}
	errRefreshExpired  = &Failure{http.StatusUnauthorized, "AUTH_REFRESH_EXPIRED", "Refresh token expired"}
	errRefreshReused   = &Failure{http.StatusUnauthorized, "AUTH_REFRESH_REUSED", "Refresh token was already used. All sessions from this sign-in have been revoked."}
	errHashCapacity    = &Failure{http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Too many requests, try again later"}
	errUserGone        = &Failure{http.StatusNotFound, "NOT_FOUND", "User no longer exists"}
	errTokenInvalid    = &Failure{http.StatusUnauthorized, "AUTH_TOKEN_INVALID", "Invalid access token"}
)
