package token

import (
	"crypto"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"os"

	"github.com/go-jose/go-jose/v4"
)

func publicKey(key jose.JSONWebKey) (jose.JSONWebKey, error) {
	pub, ok := key.Key.(ed25519.PublicKey)
	if !ok || len(pub) != ed25519.PublicKeySize || !key.Valid() ||
		(key.Algorithm != "" && key.Algorithm != string(jose.EdDSA)) ||
		(key.Use != "" && key.Use != "sig") {
		return jose.JSONWebKey{}, errors.New("expected an Ed25519 public signing key")
	}
	// Publish only the parameters needed for signature verification.
	canonical := jose.JSONWebKey{Key: append(ed25519.PublicKey(nil), pub...), Algorithm: string(jose.EdDSA), Use: "sig"}
	thumbprint, err := canonical.Thumbprint(crypto.SHA256)
	if err != nil {
		return jose.JSONWebKey{}, err
	}
	canonical.KeyID = base64.RawURLEncoding.EncodeToString(thumbprint)
	if key.KeyID != "" && key.KeyID != canonical.KeyID {
		return jose.JSONWebKey{}, errors.New("public key ID must match its JWK thumbprint")
	}
	return canonical, nil
}

// LoadPublicKeys loads optional previous or future keys from a JSON JWK set.
func LoadPublicKeys(path string) ([]jose.JSONWebKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, errors.New("could not read public keys file")
	}
	var set jose.JSONWebKeySet
	if err := json.Unmarshal(data, &set); err != nil || set.Keys == nil {
		return nil, errors.New("expected a public JWK set")
	}
	for i, key := range set.Keys {
		set.Keys[i], err = publicKey(key)
		if err != nil {
			return nil, err
		}
	}
	return set.Keys, nil
}

// Verifier holds an immutable set of trusted public signing keys.
type Verifier struct {
	keys map[string]ed25519.PublicKey
	set  jose.JSONWebKeySet
}

// NewVerifier validates the key set and indexes keys by thumbprint.
func NewVerifier(keys ...jose.JSONWebKey) (*Verifier, error) {
	v := &Verifier{keys: make(map[string]ed25519.PublicKey), set: jose.JSONWebKeySet{Keys: []jose.JSONWebKey{}}}
	for _, key := range keys {
		canonical, err := publicKey(key)
		if err != nil {
			return nil, err
		}
		if _, exists := v.keys[canonical.KeyID]; exists {
			continue
		}
		v.keys[canonical.KeyID] = canonical.Key.(ed25519.PublicKey)
		v.set.Keys = append(v.set.Keys, canonical)
	}
	if len(v.keys) == 0 {
		return nil, errors.New("no trusted signing keys")
	}
	return v, nil
}

// ServeHTTP publishes the trusted public signing keys as a JWKS document.
func (v *Verifier) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v.set)
}
