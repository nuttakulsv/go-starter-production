package identity

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

type user struct {
	id           string
	role         string
	passwordHash string
	version      int32
}

func scanUser(row pgx.Row) (u user, err error) {
	err = row.Scan(&u.id, &u.role, &u.passwordHash, &u.version)
	return
}

const userColumns = "id::text, role, password_hash, token_version"

type refreshRow struct {
	id        string
	userID    string
	familyID  string
	expiresAt time.Time
	revokedAt *time.Time
}

func scanRefresh(row pgx.Row) (stored refreshRow, err error) {
	err = row.Scan(&stored.id, &stored.userID, &stored.familyID, &stored.expiresAt, &stored.revokedAt)
	return
}

const refreshColumns = "id::text, user_id::text, family_id::text, expires_at, revoked_at"

// Lock every session mutation of an existing user on the transaction connection.
// The explicit UUID cast gives the same canonical text key across all issuers.
func lockUser(ctx context.Context, tx pgx.Tx, userID string) error {
	_, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1::uuid::text, 0))", userID)
	return err
}

func rollback(tx pgx.Tx) {
	// A canceled request must still release its transaction and user lock.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = tx.Rollback(ctx)
}

func revokeFamily(ctx context.Context, tx pgx.Tx, familyID string, now time.Time) error {
	_, err := tx.Exec(ctx, "UPDATE refresh_tokens SET revoked_at = $2 WHERE family_id = $1 AND revoked_at IS NULL", familyID, now)
	return err
}

func cleanupExpired(ctx context.Context, tx pgx.Tx, userID string, now time.Time) error {
	_, err := tx.Exec(ctx, `
		DELETE FROM refresh_tokens t WHERE t.user_id = $1 AND t.expires_at < $2
		AND NOT EXISTS (SELECT 1 FROM refresh_tokens f WHERE f.family_id = t.family_id AND f.expires_at >= $2)`,
		userID, now)
	return err
}
