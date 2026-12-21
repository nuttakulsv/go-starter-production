package token

import (
	"errors"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/google/uuid"
)

// ErrInvalid indicates an unacceptable access token.
var ErrInvalid = errors.New("invalid access token")

// ErrExpired indicates a signed access token outside the expiry tolerance.
var ErrExpired = errors.New("access token expired")

// Verify checks the signature, required claims and timestamps with 60 seconds of skew.
func (v *Verifier) Verify(raw string, now time.Time) (Claims, error) {
	parsed, err := jwt.ParseSigned(raw, []jose.SignatureAlgorithm{jose.EdDSA})
	if err != nil || len(parsed.Headers) != 1 {
		return Claims{}, ErrInvalid
	}
	key, ok := v.keys[parsed.Headers[0].KeyID]
	if !ok {
		return Claims{}, ErrInvalid
	}
	var claims signedClaims
	if err := parsed.Claims(key, &claims); err != nil {
		return Claims{}, ErrInvalid
	}
	id, err := uuid.Parse(claims.Subject)
	if err != nil || len(claims.Subject) != 36 || claims.Version == nil || *claims.Version < 0 ||
		claims.Expiry == nil || claims.IssuedAt == nil ||
		(claims.Role != "user" && claims.Role != "admin") {
		return Claims{}, ErrInvalid
	}
	if err := claims.ValidateWithLeeway(jwt.Expected{Time: now}, time.Minute); err != nil {
		if errors.Is(err, jwt.ErrExpired) {
			return Claims{}, ErrExpired
		}
		return Claims{}, ErrInvalid
	}
	return Claims{Subject: id.String(), Role: claims.Role, Version: *claims.Version}, nil
}
