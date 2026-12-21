package identity

import (
	"context"
	"testing"
)

// verify must reject anything but the one supported PHC envelope before it
// allocates Argon2 memory, so stored values cannot choose their own cost.
func FuzzVerifyPHC(f *testing.F) {
	for _, seed := range []string{"", "$argon2id$v=19$m=19456,t=2,p=1$", "$argon2id$v=19$m=4194304,t=100,p=1$c2FsdHNhbHRzYWx0c2FsdA$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g", "$2a$10$abcdefghijklmnopqrstuv", "plain"} {
		f.Add(seed)
	}
	gate := newHashGate(1)
	f.Fuzz(func(t *testing.T, stored string) {
		if ok, err := gate.verify(context.Background(), "correct-horse-battery", stored); ok || err != nil {
			t.Fatalf("verify(%q) = %v, %v", stored, ok, err)
		}
	})
}
