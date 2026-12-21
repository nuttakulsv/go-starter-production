// Package localpg launches a pinned embedded PostgreSQL for development and tests.
package localpg

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	embeddedpostgres "github.com/fergusstrange/embedded-postgres"
)

const version = embeddedpostgres.PostgresVersion("17.12.0")

// Postgres owns one local cluster. The data directory survives Stop and Start.
type Postgres struct {
	server *embeddedpostgres.EmbeddedPostgres
	url    string
}

// Start launches PostgreSQL on an available loopback port, reusing data in dir.
func Start(dir string) (*Postgres, error) {
	dir, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	dataPath := filepath.Join(dir, "data")
	password, err := clusterPassword(filepath.Join(dir, "password"))
	if err != nil {
		return nil, err
	}
	// The embedded launcher recreates data it considers incompatible. Guard
	// existing clusters so an incompatible version or damaged marker fails safely.
	if entries, err := os.ReadDir(dataPath); err == nil && len(entries) > 0 {
		marker, err := os.ReadFile(filepath.Join(dataPath, "PG_VERSION"))
		if err != nil || strings.TrimSpace(string(marker)) != "17" {
			return nil, errors.New("existing embedded PostgreSQL data is incompatible")
		}
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	shared, err := sharedDir()
	if err != nil {
		return nil, err
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	port := listener.Addr().(*net.TCPAddr).Port
	if err := listener.Close(); err != nil {
		return nil, err
	}

	config := embeddedpostgres.DefaultConfig().
		Version(version).
		Port(uint32(port)).
		Database("starter").
		Username("postgres").
		Password(password).
		RuntimePath(filepath.Join(dir, "runtime")).
		DataPath(dataPath).
		// One extracted copy of the binaries serves every cluster on the machine.
		BinariesPath(filepath.Join(shared, string(version))).
		CachePath(os.Getenv("EMBEDDED_POSTGRES_CACHE")).
		Locale("C").
		Encoding("UTF8").
		StartParameters(map[string]string{
			"listen_addresses":        "127.0.0.1",
			"unix_socket_directories": "",
			// Commits do not wait for fsync: a slow disk (CI runners have multi-second
			// spikes) cannot stall a request, and an OS crash loses at most the last
			// fraction of a second of dev data, never consistency.
			"synchronous_commit": "off",
		}).
		Logger(io.Discard)
	server := embeddedpostgres.NewDatabase(config)
	unlock, err := lock(shared)
	if err != nil {
		return nil, err
	}
	err = server.Start()
	unlock()
	// A first start downloads the binaries with http.Get; drop the idle connection it leaves
	// behind so that goroutine-leak checks in the tests that started it stay meaningful.
	http.DefaultClient.CloseIdleConnections()
	if err != nil {
		return nil, fmt.Errorf("start embedded PostgreSQL: %w", err)
	}
	connectionURL := (&url.URL{
		Scheme: "postgresql", User: url.UserPassword("postgres", password),
		Host: net.JoinHostPort("127.0.0.1", strconv.Itoa(port)),
		Path: "/starter", RawQuery: "sslmode=disable",
	}).String()
	return &Postgres{server: server, url: connectionURL}, nil
}

// URL returns the connection URL for this cluster's starter database.
func (p *Postgres) URL() string {
	return p.url
}

// Stop shuts down the cluster and leaves its data on disk for subsequent starts.
func (p *Postgres) Stop() error {
	err := p.server.Stop()
	if errors.Is(err, embeddedpostgres.ErrServerNotStarted) {
		return nil
	}
	return err
}

// clusterPassword reads the cluster's password, creating a random one the first time.
// Loopback is reachable by every local user, so a fixed password would not do.
func clusterPassword(path string) (string, error) {
	if b, err := os.ReadFile(path); err == nil {
		return strings.TrimSpace(string(b)), nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	password := rand.Text()
	return password, os.WriteFile(path, []byte(password), 0o600)
}

// sharedDir holds the extracted binaries: $EMBEDDED_POSTGRES_DIR, or the user cache directory.
func sharedDir() (string, error) {
	dir := os.Getenv("EMBEDDED_POSTGRES_DIR")
	if dir == "" {
		cache, err := os.UserCacheDir()
		if err != nil {
			return "", err
		}
		dir = filepath.Join(cache, "go-starter-production", "postgres")
	}
	return dir, os.MkdirAll(dir, 0o700)
}

// lock serialises starts across processes: `go test` runs each package in its own
// process, and the first start extracts the binaries that the others reuse.
// A directory is used because os.Mkdir is atomic on every OS.
func lock(dir string) (unlock func(), err error) {
	path := filepath.Join(dir, ".lock")
	for start := time.Now(); ; time.Sleep(50 * time.Millisecond) {
		err := os.Mkdir(path, 0o700)
		if err == nil {
			return func() { _ = os.Remove(path) }, nil
		}
		if !errors.Is(err, fs.ErrExist) {
			return nil, err
		}
		// A lock this old was left by a killed process; a first download and extraction takes well under it.
		if info, err := os.Stat(path); err == nil && time.Since(info.ModTime()) > 10*time.Minute {
			_ = os.Remove(path)
		}
		if time.Since(start) > 15*time.Minute {
			return nil, fmt.Errorf("timed out waiting for %s", path)
		}
	}
}
