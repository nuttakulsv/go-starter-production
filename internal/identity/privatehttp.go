package identity

import (
	"crypto/subtle"
	"net/http"
	"path"
	"strings"

	"github.com/nuttakulsv/go-starter-production/internal/token"
)

// AuthenticateWorkload requires the shared token on the private route namespace.
// Check both the original and cleaned paths before the mux can redirect a request.
func AuthenticateWorkload(internalToken string, next http.Handler) http.Handler {
	expected := []byte("Bearer " + internalToken)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if privatePath(r.URL.Path) || privatePath(path.Clean(r.URL.Path)) {
			if internalToken == "" || len(r.Header.Values("Authorization")) != 1 ||
				subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), expected) != 1 {
				writeFailure(w, r, errTokenInvalid)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func privatePath(p string) bool {
	return p == "/internal" || strings.HasPrefix(p, "/internal/")
}

// RegisterPrivateRoutes binds session operations behind AuthenticateWorkload.
// Password changes also verify the user's access token with identity's keys.
func RegisterPrivateRoutes(register func(string, http.Handler), sessions Sessions, verifier token.AccessVerifier) {
	routes := authRoutes{sessions: sessions}
	routes.registerAuth(register, "/internal/v1")
	register("POST /internal/v1/users/me/password", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims, ok := token.VerifyAuthorization(w, r, verifier, "X-User-Authorization")
		if ok {
			routes.changePasswordFor(w, r, claims, "")
		}
	}))
}
