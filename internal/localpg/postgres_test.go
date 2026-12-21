package localpg

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestStartStopAndReuseData(t *testing.T) {
	dir := t.TempDir()
	pg, err := Start(dir)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	t.Cleanup(func() {
		if err := pg.Stop(); err != nil {
			t.Error(err)
		}
	})
	conn, err := pgx.Connect(ctx, pg.URL())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	var serverVersion string
	err = conn.QueryRow(ctx, "SHOW server_version").Scan(&serverVersion)
	if err != nil || !strings.HasPrefix(serverVersion, "17.12") {
		t.Fatalf("version=%q, error=%v", serverVersion, err)
	}
	if _, err := conn.Exec(ctx, "CREATE TABLE persisted (name text); INSERT INTO persisted VALUES ('kept')"); err != nil {
		t.Fatal(err)
	}
	if err := conn.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if err := pg.Stop(); err != nil {
		t.Fatal(err)
	}

	restarted, err := Start(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := restarted.Stop(); err != nil {
			t.Error(err)
		}
	})
	conn, err = pgx.Connect(ctx, restarted.URL())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	var name string
	if err := conn.QueryRow(ctx, "SELECT name FROM persisted").Scan(&name); err != nil || name != "kept" {
		t.Fatalf("data was not preserved: %q, %v", name, err)
	}
}
