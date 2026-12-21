// Command dev starts the complete application with persistent local PostgreSQL.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/nuttakulsv/go-starter-production/internal/app"
	"github.com/nuttakulsv/go-starter-production/internal/localpg"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() (err error) {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := os.MkdirAll(".data", 0700); err != nil {
		return err
	}
	keyFile := filepath.Join(".data", "dev-key.pem")
	if err := ensureKey(keyFile); err != nil {
		return err
	}
	pg, err := localpg.Start(filepath.Join(".data", "postgres"))
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, pg.Stop()) }()

	// The local cluster and issuer key are always owned by this launcher.
	for key, value := range map[string]string{
		"DATABASE_URL": pg.URL(), "DATABASE_USERNAME": "", "DATABASE_PASSWORD": "",
		"JWT_PRIVATE_KEY_FILE": keyFile, "TARGET": "all",
	} {
		if err := os.Setenv(key, value); err != nil {
			return err
		}
	}
	cfg, err := app.LoadConfig([]string{"-target=all"})
	if err != nil {
		return err
	}
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: cfg.LogLevel})))
	return app.Run(ctx, cfg)
}

func ensureKey(path string) error {
	if _, err := os.Stat(path); err == nil {
		return os.Chmod(path, 0600)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	file, err := os.CreateTemp(filepath.Dir(path), "dev-key-")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	encoded := pem.Encode(file, &pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if err := errors.Join(encoded, file.Close()); err != nil {
		return err
	}
	// Link instead of replacing an existing key if two launchers race.
	if err := os.Link(file.Name(), path); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	return nil
}
