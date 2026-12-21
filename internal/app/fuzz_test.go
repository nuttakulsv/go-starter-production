package app

import "testing"

func FuzzParseDurationAndSize(f *testing.F) {
	for _, seed := range []string{"15m", "30d", "1s", "0s", "-1s", "100KB", "2MB", "1GB", "9999999999999TB", "1.5h", "d", "", " 1m"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, value string) {
		if d, err := parseDuration(value); err == nil && d < 0 {
			t.Fatalf("negative duration %v from %q", d, value)
		}
		if n, err := parseSize(value); err == nil && n <= 0 {
			t.Fatalf("non-positive size %d from %q", n, value)
		}
	})
}
