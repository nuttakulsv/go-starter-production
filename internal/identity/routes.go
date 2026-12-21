package identity

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"mime"
	"net/http"
	"strings"

	"github.com/nuttakulsv/go-starter-production/internal/httpx"
	"github.com/nuttakulsv/go-starter-production/internal/token"
)

// Sessions is the public routes' session backend. A split deployment can
// implement the same operations over its private identity connection.
type Sessions interface {
	Register(context.Context, RegisterInput) (TokenPair, error)
	Login(context.Context, LoginInput) (TokenPair, error)
	Refresh(context.Context, string) (TokenPair, error)
	Logout(context.Context, string) error
	ChangePassword(context.Context, ChangePasswordInput) (TokenPair, error)
}

type authRoutes struct {
	sessions Sessions
}

// RegisterRoutes binds the public session and password change operations.
// The password route expects the token.Bearer middleware on the public mux.
func RegisterRoutes(mux *http.ServeMux, sessions Sessions) {
	routes := authRoutes{sessions: sessions}
	mux.HandleFunc("POST /v1/auth/register", routes.register)
	mux.HandleFunc("POST /v1/auth/login", routes.login)
	mux.HandleFunc("POST /v1/auth/refresh", routes.refresh)
	mux.HandleFunc("POST /v1/auth/logout", routes.logout)
	mux.HandleFunc("POST /v1/users/me/password", routes.changePassword)
}

type registerRequest struct {
	Email    *string `json:"email"`
	Password *string `json:"password"`
	Name     *string `json:"name"`
}

type loginRequest struct {
	Email    *string `json:"email"`
	Password *string `json:"password"`
}

type refreshRequest struct {
	RefreshToken *string `json:"refreshToken"`
}

type changePasswordRequest struct {
	CurrentPassword *string `json:"currentPassword"`
	NewPassword     *string `json:"newPassword"`
}

func normalize(value *string, fn func(string) string) {
	if value != nil {
		*value = fn(*value)
	}
}

func validateEmail(v *httpx.Validation, email *string) {
	normalize(email, httpx.NormalizeEmail)
	v.NotBlank("email", email)
	v.Email("email", email)
}

func validatePassword(v *httpx.Validation, path string, password *string, min int) {
	v.NotNull(path, password)
	v.Size(path, password, min, 256)
}

func (b *registerRequest) validate() httpx.Validation {
	var v httpx.Validation
	validateEmail(&v, b.Email)
	v.Size("email", b.Email, 0, 254)
	validatePassword(&v, "password", b.Password, 8)
	normalize(b.Name, httpx.Strip)
	v.NotBlank("name", b.Name)
	v.Size("name", b.Name, 0, 100)
	v.NoControls("name", b.Name)
	return v
}

func (b *loginRequest) validate() httpx.Validation {
	var v httpx.Validation
	validateEmail(&v, b.Email)
	validatePassword(&v, "password", b.Password, 1)
	return v
}

func (b *refreshRequest) validate() httpx.Validation {
	var v httpx.Validation
	v.NotBlank("refreshToken", b.RefreshToken)
	v.Size("refreshToken", b.RefreshToken, 0, 512)
	return v
}

func (b *changePasswordRequest) validate() httpx.Validation {
	var v httpx.Validation
	validatePassword(&v, "currentPassword", b.CurrentPassword, 1)
	validatePassword(&v, "newPassword", b.NewPassword, 8)
	return v
}

func decodeRequest(w http.ResponseWriter, r *http.Request, dst any) bool {
	if contentType := r.Header.Get("Content-Type"); contentType != "" {
		media, _, err := mime.ParseMediaType(contentType)
		if err != nil || (media != "application/json" &&
			!(strings.HasPrefix(media, "application/") && strings.HasSuffix(media, "+json"))) {
			httpx.WriteProblem(w, r, http.StatusUnsupportedMediaType, "", "")
			return false
		}
	} else if r.ContentLength != 0 {
		httpx.WriteProblem(w, r, http.StatusUnsupportedMediaType, "", "")
		return false
	}
	return httpx.DecodeJSON(w, r, dst)
}

func (a authRoutes) register(w http.ResponseWriter, r *http.Request) {
	var body registerRequest
	if !decodeRequest(w, r, &body) || body.validate().WriteIfInvalid(w, r) {
		return
	}
	pair, err := a.sessions.Register(r.Context(), RegisterInput{Email: *body.Email, Password: *body.Password, Name: *body.Name})
	writePair(w, r, http.StatusCreated, pair, err)
}

func (a authRoutes) login(w http.ResponseWriter, r *http.Request) {
	var body loginRequest
	if !decodeRequest(w, r, &body) || body.validate().WriteIfInvalid(w, r) {
		return
	}
	pair, err := a.sessions.Login(r.Context(), LoginInput{Email: *body.Email, Password: *body.Password})
	writePair(w, r, http.StatusOK, pair, err)
}

func (a authRoutes) refresh(w http.ResponseWriter, r *http.Request) {
	var body refreshRequest
	if !decodeRequest(w, r, &body) || body.validate().WriteIfInvalid(w, r) {
		return
	}
	pair, err := a.sessions.Refresh(r.Context(), *body.RefreshToken)
	writePair(w, r, http.StatusOK, pair, err)
}

func (a authRoutes) logout(w http.ResponseWriter, r *http.Request) {
	var body refreshRequest
	if !decodeRequest(w, r, &body) || body.validate().WriteIfInvalid(w, r) {
		return
	}
	if err := a.sessions.Logout(r.Context(), *body.RefreshToken); err != nil {
		writeFailure(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a authRoutes) changePassword(w http.ResponseWriter, r *http.Request) {
	claims, ok := token.Current(r.Context())
	if !ok {
		w.Header().Set("WWW-Authenticate", "Bearer")
		httpx.WriteProblem(w, r, http.StatusUnauthorized, "AUTH_TOKEN_MISSING", "Missing bearer token")
		return
	}
	var body changePasswordRequest
	if !decodeRequest(w, r, &body) || body.validate().WriteIfInvalid(w, r) {
		return
	}
	pair, err := a.sessions.ChangePassword(r.Context(), ChangePasswordInput{Claims: claims, CurrentPassword: *body.CurrentPassword, NewPassword: *body.NewPassword})
	writePair(w, r, http.StatusOK, pair, err)
}

func writePair(w http.ResponseWriter, r *http.Request, status int, pair TokenPair, err error) {
	if err != nil {
		writeFailure(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(pair)
}

func writeFailure(w http.ResponseWriter, r *http.Request, err error) {
	var failure *Failure
	if errors.As(err, &failure) {
		if failure.Status == http.StatusServiceUnavailable {
			w.Header().Set("Retry-After", "1")
		}
		if failure.Code == "AUTH_TOKEN_INVALID" {
			w.Header().Set("WWW-Authenticate", "Bearer")
		}
		httpx.WriteProblem(w, r, failure.Status, failure.Code, failure.Detail)
		return
	}
	// Database errors can include credential data in constraint diagnostics.
	slog.Error("Identity operation failed", "requestId", httpx.RequestID(r.Context()))
	httpx.WriteProblem(w, r, http.StatusInternalServerError, "", "Something went wrong on our side.")
}
