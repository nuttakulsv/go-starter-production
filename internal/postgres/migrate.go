package postgres

import (
	"context"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"fmt"
	"io/fs"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed migrations/*.sql
var migrationFiles embed.FS

// Migrate applies pending SQL migrations atomically under a database-wide lock.
func Migrate(ctx context.Context, pool *pgxpool.Pool) error {
	return migrate(ctx, pool, migrationFiles)
}

type migration struct {
	version  int
	sql      string
	checksum string
}

func readMigrations(files fs.FS) ([]migration, error) {
	names, err := fs.Glob(files, "migrations/*.sql")
	if err != nil {
		return nil, err
	}
	migrations := make([]migration, 0, len(names))
	for _, name := range names {
		number, _, ok := strings.Cut(strings.TrimPrefix(name, "migrations/"), "_")
		version, err := strconv.Atoi(number)
		if !ok || err != nil || version < 1 || len(migrations) > 0 && migrations[len(migrations)-1].version >= version {
			return nil, fmt.Errorf("invalid migration sequence: %s", name)
		}
		body, err := fs.ReadFile(files, name)
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(body)
		migrations = append(migrations, migration{version, string(body), hex.EncodeToString(sum[:])})
	}
	return migrations, nil
}

func migrate(ctx context.Context, pool *pgxpool.Pool, files fs.FS) error {
	migrations, err := readMigrations(files)
	if err != nil {
		return err
	}
	tx, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return err
	}
	defer func() {
		rollbackCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = tx.Rollback(rollbackCtx)
	}()
	// The transaction lock covers history creation as well as DDL. READ
	// COMMITTED lets a waiting migrator see its predecessor's committed history.
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended('go-starter-production:migrations', 0))"); err != nil {
		return fmt.Errorf("lock migrations: %w", err)
	}
	if _, err := tx.Exec(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
		version integer PRIMARY KEY,
		checksum text NOT NULL,
		applied_at timestamptz NOT NULL DEFAULT now()
	)`); err != nil {
		return fmt.Errorf("create migration history: %w", err)
	}
	rows, err := tx.Query(ctx, "SELECT version, checksum FROM schema_migrations")
	if err != nil {
		return err
	}
	history, err := pgx.CollectRows(rows, pgx.RowToStructByPos[struct {
		Version  int
		Checksum string
	}])
	if err != nil {
		return err
	}
	applied := make(map[int]string, len(history))
	for _, row := range history {
		applied[row.Version] = row.Checksum
	}
	for _, m := range migrations {
		if checksum, exists := applied[m.version]; exists {
			if checksum != m.checksum {
				return fmt.Errorf("migration %03d checksum mismatch", m.version)
			}
			delete(applied, m.version)
			continue
		}
		if _, err := tx.Exec(ctx, m.sql, pgx.QueryExecModeSimpleProtocol); err != nil {
			return fmt.Errorf("apply migration %03d: %w", m.version, err)
		}
		if _, err := tx.Exec(ctx, "INSERT INTO schema_migrations (version, checksum) VALUES ($1, $2)", m.version, m.checksum); err != nil {
			return fmt.Errorf("record migration %03d: %w", m.version, err)
		}
	}
	if len(applied) != 0 {
		return fmt.Errorf("database contains unknown migrations")
	}
	return tx.Commit(ctx)
}
