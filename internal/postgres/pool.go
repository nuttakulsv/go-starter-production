// Package postgres owns the database connection pool and schema migrations.
package postgres

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Config contains the connection settings shared by database-owning targets.
type Config struct {
	URL      string
	Username string
	Password string
	MaxConns int32
}

// PoolConfig validates and translates the supported URL formats into pgx settings.
func (c Config) PoolConfig() (*pgxpool.Config, error) {
	url := strings.TrimPrefix(c.URL, "jdbc:")
	if !strings.HasPrefix(url, "postgres://") && !strings.HasPrefix(url, "postgresql://") ||
		strings.HasPrefix(c.URL, "jdbc:postgres://") {
		return nil, errors.New("DATABASE_URL must be a postgres://, postgresql:// or jdbc:postgresql:// URL")
	}
	config, err := pgxpool.ParseConfig(url)
	if err != nil {
		// Driver parsing errors can contain the original URL and its credentials.
		return nil, errors.New("DATABASE_URL is invalid")
	}
	if c.MaxConns < 1 {
		return nil, errors.New("DATABASE_POOL_MAX must be at least 1")
	}
	if c.Username != "" {
		config.ConnConfig.User = c.Username
	}
	if c.Password != "" {
		config.ConnConfig.Password = c.Password
	}
	config.MaxConns = c.MaxConns
	config.MinConns = 0
	config.MinIdleConns = 0
	config.ConnConfig.ConnectTimeout = 5 * time.Second
	config.MaxConnLifetime = 30 * time.Minute
	config.MaxConnLifetimeJitter = 5 * time.Minute
	return config, nil
}

// Open creates a pool and checks connectivity before returning it.
func Open(ctx context.Context, c Config) (*pgxpool.Pool, error) {
	config, err := c.PoolConfig()
	if err != nil {
		return nil, err
	}
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		return nil, errors.New("could not create database pool")
	}
	pingCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := pool.Ping(pingCtx); err != nil {
		pool.Close()
		return nil, errors.New("database connection check failed")
	}
	return pool, nil
}
