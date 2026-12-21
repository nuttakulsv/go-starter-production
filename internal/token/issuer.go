// Package token issues and verifies Ed25519 access tokens.
package token

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// Claims are the authenticated identity and access token version.
type Claims struct {
	Subject string
	Role    string
	Version int32
}

type signedClaims struct {
	jwt.Claims
	Role    string `json:"role"`
	Version *int32 `json:"ver"`
}

// Issuer signs access tokens with the active private key.
type Issuer struct {
	signer jose.Signer
	public jose.JSONWebKey
	ttl    time.Duration
}

// LoadPrivateKey loads a PKCS#8 PEM Ed25519 private key.
func LoadPrivateKey(path string) (ed25519.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, errors.New("could not read private key file")
	}
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "PRIVATE KEY" || strings.TrimSpace(string(rest)) != "" {
		return nil, errors.New("expected one PKCS#8 PEM private key")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	key, ok := parsed.(ed25519.PrivateKey)
	if err != nil || !ok {
		return nil, errors.New("expected Ed25519 private key")
	}
	return key, nil
}

// NewIssuer creates an issuer with the configured access token lifetime.
func NewIssuer(key ed25519.PrivateKey, ttl time.Duration) (*Issuer, error) {
	if len(key) != ed25519.PrivateKeySize || ttl < time.Second {
		return nil, errors.New("invalid issuer key or lifetime")
	}
	pub, err := publicKey(jose.JSONWebKey{Key: key.Public()})
	if err != nil {
		return nil, err
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.EdDSA, Key: key},
		(&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", pub.KeyID))
	if err != nil {
		return nil, err
	}
	return &Issuer{signer: signer, public: pub, ttl: ttl}, nil
}

// ExpiresIn returns the configured lifetime in whole seconds.
func (i *Issuer) ExpiresIn() int64 { return int64(i.ttl / time.Second) }

// Issue creates a signed JWT for the supplied identity.
func (i *Issuer) Issue(claims Claims, now time.Time) (string, error) {
	return jwt.Signed(i.signer).Claims(signedClaims{
		Claims: jwt.Claims{Subject: claims.Subject, IssuedAt: jwt.NewNumericDate(now), Expiry: jwt.NewNumericDate(now.Add(i.ttl))},
		Role:   claims.Role, Version: &claims.Version,
	}).Serialize()
}

// PublicKey returns the active signer's public JWK.
func (i *Issuer) PublicKey() jose.JSONWebKey {
	key, _ := publicKey(i.public)
	return key
}
