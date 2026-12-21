// Package users implements authenticated profile and administrator directory operations.
package users

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// User contains the public fields of an account.
type User struct {
	ID        string    `json:"id"`
	Email     string    `json:"email"`
	Name      string    `json:"name"`
	Role      string    `json:"role"`
	CreatedAt time.Time `json:"createdAt"`
}

// PageMeta describes a page of the entire user directory.
type PageMeta struct {
	Page       int   `json:"page"`
	Limit      int   `json:"limit"`
	Total      int64 `json:"total"`
	TotalPages int64 `json:"totalPages"`
}

// UserPage is the paginated user directory.
type UserPage struct {
	Data []User   `json:"data"`
	Meta PageMeta `json:"meta"`
}

const userColumns = "id::text, email, name, role, created_at"

func scanUser(row pgx.Row) (u User, err error) {
	err = row.Scan(&u.ID, &u.Email, &u.Name, &u.Role, &u.CreatedAt)
	u.CreatedAt = u.CreatedAt.UTC()
	return
}

func find(ctx context.Context, pool *pgxpool.Pool, id string) (User, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	return scanUser(pool.QueryRow(ctx, "SELECT "+userColumns+" FROM users WHERE id = $1", id))
}

func rename(ctx context.Context, pool *pgxpool.Pool, id, name string) (User, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	return scanUser(pool.QueryRow(ctx, "UPDATE users SET name = $2, updated_at = now() WHERE id = $1 RETURNING "+userColumns, id, name))
}

func list(ctx context.Context, pool *pgxpool.Pool, page, limit int) (UserPage, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	result := UserPage{Data: make([]User, 0, limit), Meta: PageMeta{Page: page, Limit: limit}}
	// Count and page must describe the same snapshot during concurrent writes.
	tx, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return result, err
	}
	defer func() {
		// Release the connection even if the request was canceled.
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = tx.Rollback(cleanup)
	}()

	if err := tx.QueryRow(ctx, "SELECT count(id) FROM users").Scan(&result.Meta.Total); err != nil {
		return result, err
	}
	result.Meta.TotalPages = (result.Meta.Total + int64(limit) - 1) / int64(limit)
	offset := int64(page-1) * int64(limit)
	rows, err := tx.Query(ctx, "SELECT "+userColumns+" FROM users ORDER BY created_at DESC, id DESC LIMIT $1 OFFSET $2", limit, offset)
	if err != nil {
		return result, err
	}
	defer rows.Close()
	for rows.Next() {
		user, err := scanUser(rows)
		if err != nil {
			return result, err
		}
		result.Data = append(result.Data, user)
	}
	if err := rows.Err(); err != nil {
		return result, err
	}
	return result, tx.Commit(ctx)
}
