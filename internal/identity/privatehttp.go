package identity

import (
	"net/http"

	"github.com/google/uuid"
	"github.com/nuttakulsv/go-starter-production/internal/httpx"
	"github.com/nuttakulsv/go-starter-production/internal/token"
)

// RegisterPrivateRoutes exposes session operations to trusted API workloads.
// The API authenticates the caller; the version is checked again by ChangePassword
// under the identity service's user lock. Restrict ingress to authenticated workloads.
func RegisterPrivateRoutes(register func(string, http.Handler), sessions Sessions) {
	routes := authRoutes{sessions: sessions}
	routes.registerAuth(register, "/internal/v1")
	register("POST /internal/v1/users/{id}/password", http.HandlerFunc(routes.changePrivatePassword))
}

type privatePasswordRequest struct {
	CurrentPassword *string `json:"currentPassword"`
	NewPassword     *string `json:"newPassword"`
	TokenVersion    *int32  `json:"tokenVersion"`
}

func (a authRoutes) changePrivatePassword(w http.ResponseWriter, r *http.Request) {
	var body privatePasswordRequest
	if !httpx.DecodeRequest(w, r, &body) {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil || body.TokenVersion == nil || *body.TokenVersion < 0 {
		writeFailure(w, r, errTokenInvalid)
		return
	}
	passwords := changePasswordRequest{CurrentPassword: body.CurrentPassword, NewPassword: body.NewPassword}
	if passwords.validate().WriteIfInvalid(w, r) {
		return
	}
	pair, err := a.sessions.ChangePassword(r.Context(), ChangePasswordInput{
		Claims:          token.Claims{Subject: id.String(), Version: *body.TokenVersion},
		CurrentPassword: *body.CurrentPassword, NewPassword: *body.NewPassword,
	})
	writePair(w, r, http.StatusOK, pair, err)
}
