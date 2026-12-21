// Command dev starts the complete application with persistent local PostgreSQL.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"

	"github.com/nuttakulsv/go-starter-production/internal/app"
	"github.com/nuttakulsv/go-starter-production/internal/localpg"
	"github.com/nuttakulsv/go-starter-production/internal/observe"
	"golang.org/x/sync/errgroup"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() (err error) {
	flags := flag.NewFlagSet("dev", flag.ContinueOnError)
	split := flags.Bool("split", false, "run separate identity and API targets")
	dbOnly := flags.String("db-only", "", "start only PostgreSQL with its data in this directory, print its URL and wait (used by bench/run.sh)")
	if err := flags.Parse(os.Args[1:]); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("expected only -split or -db-only DIR")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if *dbOnly != "" {
		pg, err := localpg.Start(*dbOnly)
		if err != nil {
			return err
		}
		fmt.Println(pg.URL())
		<-ctx.Done()
		return pg.Stop()
	}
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
	if *split {
		var random [32]byte
		if _, err := rand.Read(random[:]); err != nil {
			return err
		}
		if err := os.Setenv("INTERNAL_TOKEN", base64.RawURLEncoding.EncodeToString(random[:])); err != nil {
			return errors.New("could not configure internal token")
		}
	}
	cfg, err := app.LoadConfig([]string{"-target=all"})
	if err != nil {
		return err
	}
	slog.SetDefault(observe.NewLogger(os.Stderr, cfg.LogLevel))
	if *split {
		identity := cfg
		identity.Target, identity.Port, identity.ManagementPort = app.TargetIdentity, 8090, 8091
		api := cfg
		api.Target, api.Port, api.ManagementPort = app.TargetAPI, 8080, 8081
		host := identity.BindAddress
		switch host {
		case "", "0.0.0.0":
			host = "127.0.0.1"
		case "::":
			host = "::1"
		}
		api.IdentityURL = &url.URL{Scheme: "http", Host: net.JoinHostPort(host, strconv.Itoa(identity.Port))}
		api.JWTPrivateKeyFile, api.JWTPublicKeysFile = "", ""
		api.AdminEmail, api.AdminPassword = "", ""
		group, splitCtx := errgroup.WithContext(ctx)
		group.Go(func() error { return app.Run(splitCtx, identity) })
		group.Go(func() error { return app.Run(splitCtx, api) })
		return group.Wait()
	}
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
