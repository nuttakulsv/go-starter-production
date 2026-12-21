// Command starter runs the application with deployed configuration.
package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/nuttakulsv/go-starter-production/internal/app"
	"github.com/nuttakulsv/go-starter-production/internal/observe"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	if len(os.Args) == 2 && os.Args[1] == "-healthcheck" {
		return healthcheck()
	}
	cfg, err := app.LoadConfig(os.Args[1:])
	if err != nil {
		return err
	}
	slog.SetDefault(observe.NewLogger(os.Stderr, cfg.LogLevel))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return app.Run(ctx, cfg)
}
