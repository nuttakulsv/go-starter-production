package app

import (
	"context"
	"net/http"

	"github.com/go-jose/go-jose/v4"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/nuttakulsv/go-starter-production/internal/identity"
	"github.com/nuttakulsv/go-starter-production/internal/token"
)

type keySource interface {
	token.AccessVerifier
	http.Handler
}

func localIdentity(ctx context.Context, cfg Config, pool *pgxpool.Pool, metrics identity.Metrics) (*identity.Service, *token.Verifier, error) {
	key, err := token.LoadPrivateKey(cfg.JWTPrivateKeyFile)
	if err != nil {
		return nil, nil, err
	}
	issuer, err := token.NewIssuer(key, cfg.AccessTokenTTL)
	if err != nil {
		return nil, nil, err
	}
	keys := []jose.JSONWebKey{issuer.PublicKey()}
	if cfg.JWTPublicKeysFile != "" {
		extra, err := token.LoadPublicKeys(cfg.JWTPublicKeysFile)
		if err != nil {
			return nil, nil, err
		}
		keys = append(keys, extra...)
	}
	verifier, err := token.NewVerifier(keys...)
	if err != nil {
		return nil, nil, err
	}
	service, err := identity.New(ctx, pool, issuer, cfg.RefreshTokenTTL, cfg.HashConcurrency, metrics)
	if err != nil {
		return nil, nil, err
	}
	if err := service.SeedAdmin(ctx, cfg.AdminEmail, cfg.AdminPassword); err != nil {
		return nil, nil, err
	}
	return service, verifier, nil
}
