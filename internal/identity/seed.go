package identity

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/nuttakulsv/go-starter-production/internal/httpx"
)

// SeedAdmin creates an admin or promotes a user only after verifying the
// configured password. A password mismatch leaves the existing user alone.
func (s *Service) SeedAdmin(ctx context.Context, email, password string) error {
	if email == "" || password == "" {
		return nil
	}
	// Avoid a race between two startups, or a registration and startup.
	lookupCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	u, err := scanUser(s.pool.QueryRow(lookupCtx, "SELECT "+userColumns+" FROM users WHERE email = $1", email))
	cancel()
	if errors.Is(err, pgx.ErrNoRows) {
		// Assign, never redeclare, err in this block: the check below must see the re-read's result.
		var hash string
		if hash, err = s.passwords.hash(ctx, password); err != nil {
			return err
		}
		insertCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		tag, insertErr := s.pool.Exec(insertCtx, `
			INSERT INTO users (email, name, password_hash, role) VALUES ($1, 'Admin', $2, 'admin')
			ON CONFLICT (email) DO NOTHING`, email, hash)
		if insertErr != nil || tag.RowsAffected() == 1 {
			return insertErr
		}
		// Another replica or a registration won the insert: apply the promotion rules to its row.
		u, err = scanUser(s.pool.QueryRow(insertCtx, "SELECT "+userColumns+" FROM users WHERE email = $1", email))
	}
	if err != nil {
		return err
	}
	if u.role == "admin" {
		return nil
	}
	match, err := s.passwords.verify(ctx, password, u.passwordHash)
	if err != nil {
		return err
	}
	if !match {
		httpx.Logger(ctx).WarnContext(ctx, "Configured admin password does not match existing user")
		return nil
	}
	updateCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	// A concurrently changed password must prevent promotion.
	_, err = s.pool.Exec(updateCtx, `
		UPDATE users SET role = 'admin', updated_at = now()
		WHERE id = $1 AND password_hash = $2 AND token_version = $3`, u.id, u.passwordHash, u.version)
	return err
}
