// Package testpg manages an independent temporary PostgreSQL cluster per test package.
package testpg

import (
	"fmt"
	"os"
	"testing"

	"github.com/nuttakulsv/go-starter-production/internal/localpg"
)

// Run starts an isolated cluster and runs the package's tests, ensuring the
// cluster stops before returning an exit code to TestMain.
func Run(m *testing.M, database **localpg.Postgres) (code int) {
	dir, err := os.MkdirTemp("", "starter-pg-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	pg, err := localpg.Start(dir)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		_ = os.RemoveAll(dir)
		return 1
	}
	*database = pg
	defer func() {
		if err := pg.Stop(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			code = 1
			return
		}
		_ = os.RemoveAll(dir)
	}()
	return m.Run()
}
