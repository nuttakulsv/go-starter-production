package e2e

import (
	"context"
	"crypto/rand"
	"errors"
	"net/url"
	"os"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/nuttakulsv/go-starter-production/internal/postgres"
)

// Install the deployment's actual grants, then use that login for every API
// replica and fixture in the split public suite.
func restrictedDatabase(ctx context.Context, owner *pgxpool.Pool, cfg postgres.Config) (postgres.Config, error) {
	roles, err := os.ReadFile("../../deploy/roles.sql")
	if err != nil {
		return postgres.Config{}, err
	}
	if _, err := owner.Exec(ctx, string(roles)); err != nil {
		return postgres.Config{}, err
	}
	cfg.Username, cfg.Password = "starter_api", rand.Text()
	// rand.Text uses a fixed base32 alphabet; PostgreSQL's ALTER ROLE utility
	// statement does not accept bind parameters for the password.
	if _, err := owner.Exec(ctx, "ALTER ROLE starter_api PASSWORD '"+cfg.Password+"'"); err != nil {
		return postgres.Config{}, err
	}
	connection, err := url.Parse(cfg.URL)
	if err != nil {
		return postgres.Config{}, err
	}
	connection.User = url.UserPassword(cfg.Username, cfg.Password)
	cfg.URL = connection.String()
	return cfg, nil
}

func splitTopology(t *testing.T) topology {
	t.Helper()
	for _, target := range topologies {
		if target.name == "split" {
			return target
		}
	}
	t.Skip("requires locally managed split deployment")
	return topology{}
}

func TestSplitPermissions(t *testing.T) {
	target := splitTopology(t)
	pool, err := postgres.Open(t.Context(), target.config.Database)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	var role string
	if err := pool.QueryRow(t.Context(), "SELECT current_user").Scan(&role); err != nil || role != "starter_api" {
		t.Fatalf("API role = %q (%v)", role, err)
	}
	for _, query := range []string{
		"SELECT password_hash FROM users LIMIT 1",
		"SELECT * FROM users LIMIT 1",
		"UPDATE users SET role = 'admin' WHERE false",
		"UPDATE users SET token_version = 1 WHERE false",
		"UPDATE users SET password_hash = '' WHERE false",
		"DELETE FROM users WHERE false",
		"INSERT INTO users(email, password_hash, name) VALUES ('x', 'x', 'x')",
		"SELECT id FROM refresh_tokens LIMIT 1",
		"DELETE FROM refresh_tokens WHERE false",
		"CREATE TABLE public.api_should_not_create (id int)",
	} {
		_, err := pool.Exec(t.Context(), query)
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
			t.Errorf("expected insufficient privilege for %q, got %v", query, err)
		}
	}
}
