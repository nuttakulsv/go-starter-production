package postgres

import (
	"strings"
	"testing"
	"time"
)

func TestPoolConfig(t *testing.T) {
	for _, url := range []string{"postgres://old:pass@localhost/starter", "postgresql://localhost/starter", "jdbc:postgresql://localhost/starter"} {
		cfg, err := (Config{URL: url, Username: "app", Password: "override", MaxConns: 2}).PoolConfig()
		if err != nil {
			t.Fatal(err)
		}
		if cfg.MaxConns != 2 || cfg.MinConns != 0 || cfg.ConnConfig.User != "app" || cfg.ConnConfig.Password != "override" ||
			cfg.ConnConfig.Database != "starter" || cfg.ConnConfig.ConnectTimeout != 5*time.Second {
			t.Fatal("pool config did not apply settings")
		}
	}
	_, err := (Config{URL: "postgres://user:password-secret@localhost:bad/starter", MaxConns: 1}).PoolConfig()
	if err == nil || strings.Contains(err.Error(), "password-secret") {
		t.Fatal("invalid URL must fail without leaking credentials")
	}
}
