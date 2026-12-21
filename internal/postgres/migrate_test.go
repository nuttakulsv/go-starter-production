package postgres

import (
	"context"
	"os"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/nuttakulsv/go-starter-production/internal/localpg"
	"github.com/nuttakulsv/go-starter-production/internal/localpg/testpg"
)

var database *localpg.Postgres

func TestMain(m *testing.M) {
	os.Exit(testpg.Run(m, &database))
}

func TestMigrate(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	config := Config{URL: database.URL(), MaxConns: 2}
	first, err := Open(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	second, err := Open(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()

	t.Run("concurrent migrators", func(t *testing.T) {
		start := make(chan struct{})
		errs := make(chan error, 2)
		var wg sync.WaitGroup
		for _, pool := range []func() error{
			func() error { return Migrate(ctx, first) },
			func() error { return Migrate(ctx, second) },
		} {
			wg.Go(func() {
				<-start
				errs <- pool()
			})
		}
		close(start)
		wg.Wait()
		close(errs)
		for err := range errs {
			if err != nil {
				t.Fatal(err)
			}
		}
	})

	var count int
	var checksum, transaction string
	var applied time.Time
	if err := first.QueryRow(ctx, "SELECT count(*) FROM schema_migrations").Scan(&count); err != nil || count != 1 {
		t.Fatalf("migration count=%d, error=%v", count, err)
	}
	if err := first.QueryRow(ctx, "SELECT checksum, applied_at, xmin::text FROM schema_migrations WHERE version=1").Scan(&checksum, &applied, &transaction); err != nil {
		t.Fatal(err)
	}

	t.Run("second migration is no-op", func(t *testing.T) {
		if err := Migrate(ctx, first); err != nil {
			t.Fatal(err)
		}
		var afterChecksum, afterTransaction string
		var afterApplied time.Time
		err := first.QueryRow(ctx, "SELECT checksum, applied_at, xmin::text FROM schema_migrations WHERE version=1").Scan(&afterChecksum, &afterApplied, &afterTransaction)
		if err != nil || checksum != afterChecksum || transaction != afterTransaction || !applied.Equal(afterApplied) {
			t.Fatalf("migration history changed, err=%v", err)
		}
	})

	t.Run("changed checksum fails", func(t *testing.T) {
		sql, err := migrationFiles.ReadFile("migrations/001_init.sql")
		if err != nil {
			t.Fatal(err)
		}
		changed := fstest.MapFS{"migrations/001_init.sql": {Data: append(sql, []byte("\n-- changed")...)}}
		if err := migrate(ctx, first, changed); err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
			t.Fatalf("expected checksum mismatch, got %v", err)
		}
		if err := Migrate(ctx, first); err != nil {
			t.Fatalf("migration history damaged by failed check: %v", err)
		}
	})

	t.Run("spring schema and pagination index", func(t *testing.T) {
		var id, role string
		var version int
		err := first.QueryRow(ctx, `INSERT INTO users (email,password_hash,name) VALUES ('a@example.com','hash','Name')
			RETURNING id,role,token_version`).Scan(&id, &role, &version)
		if err != nil || role != "user" || version != 0 {
			t.Fatalf("user defaults: role=%s version=%d err=%v", role, version, err)
		}
		_, err = first.Exec(ctx, `INSERT INTO refresh_tokens (user_id,family_id,token_hash,expires_at)
			VALUES ($1,gen_random_uuid(),'token',now())`, id)
		if err != nil {
			t.Fatal(err)
		}
		var definition string
		err = first.QueryRow(ctx, "SELECT indexdef FROM pg_indexes WHERE indexname='users_created_at_id_idx'").Scan(&definition)
		if err != nil || !strings.Contains(definition, "(created_at DESC, id DESC)") {
			t.Fatalf("pagination index: %s %v", definition, err)
		}
		if _, err := first.Exec(ctx, "DELETE FROM users WHERE id=$1", id); err != nil {
			t.Fatal(err)
		}
		var remaining int
		err = first.QueryRow(ctx, "SELECT count(*) FROM refresh_tokens").Scan(&remaining)
		if err != nil || remaining != 0 {
			t.Fatalf("cascade delete: remaining=%d error=%v", remaining, err)
		}
	})
}
