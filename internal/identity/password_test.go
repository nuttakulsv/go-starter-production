package identity

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// Generated with Spring Security 7.2.1 Argon2PasswordEncoder(16,32,1,19456,2),
// after java.text.Normalizer NFKC, using the sibling PasswordEncoderTests inputs.
const springThaiHash = "$argon2id$v=19$m=19456,t=2,p=1$203IWeTejUhGbKmlTp/J4Q$aA+KABJPXA0agIpZJC0ZAaqVc3hg0Q0U2HK8eUuFTo4"
const springLongThaiHash = "$argon2id$v=19$m=19456,t=2,p=1$W1A62oroSwuw4I8WJAZhVA$2GVGp8HjugYmCRLRA2FEAmOKh49W1qxtHxz791jfBtg"

func TestPasswordSpringFixtures(t *testing.T) {
	gate := newHashGate(1)
	ctx := context.Background()
	for _, fixture := range []struct {
		password, hash string
		want           bool
	}{
		{"รหัส\u0e33ผ่าน", springThaiHash, true},
		{"รหัส\u0e4d\u0e32ผ่าน", springThaiHash, true},
		{"รหัส\u0e4d\u0e32ผ่า", springThaiHash, false},
		{strings.Repeat("ก", 40), springLongThaiHash, true},
		{strings.Repeat("ก", 39) + "ข", springLongThaiHash, false},
		{"x", "not-a-hash", false},
		{"x", "$argon2id$broken", false},
		{"x", strings.Replace(springThaiHash, "m=19456", "m=99999", 1), false},
	} {
		ok, err := gate.verify(ctx, fixture.password, fixture.hash)
		if err != nil || ok != fixture.want {
			t.Fatalf("fixture: got %t, %v, want %t", ok, err, fixture.want)
		}
	}
	a, err := gate.hash(ctx, "รหัส\u0e33ผ่าน")
	if err != nil || !strings.HasPrefix(a, hashPrefix) {
		t.Fatalf("hash format: %v", err)
	}
	b, err := gate.hash(ctx, "รหัส\u0e33ผ่าน")
	if err != nil || a == b {
		t.Fatal("salt was not randomized")
	}
	if ok, err := gate.verify(ctx, "รหัส\u0e4d\u0e32ผ่าน", a); err != nil || !ok {
		t.Fatalf("round trip: %t %v", ok, err)
	}
}

func waitQueue(t *testing.T, g *hashGate, count int) {
	t.Helper()
	deadline := time.Now().Add(75 * time.Millisecond)
	for len(g.waiting) != count {
		if time.Now().After(deadline) {
			t.Fatalf("waiting count %d, want %d", len(g.waiting), count)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestHashGate(t *testing.T) {
	g := newHashGate(1)
	release, err := g.acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	// Waiters cannot start work while the active slot is held.
	enqueue := func(ctx context.Context) <-chan error {
		done := make(chan error, 1)
		go func() {
			release, err := g.acquire(ctx)
			if err == nil {
				release()
			}
			done <- err
		}()
		return done
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	first := enqueue(ctx)
	waitQueue(t, g, 1)
	second := enqueue(context.Background())
	waitQueue(t, g, 2)
	if _, err := g.acquire(context.Background()); !errors.Is(err, errHashCapacity) {
		t.Fatalf("full queue: %v", err)
	}
	cancel()
	if err := <-first; !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled waiter: %v", err)
	}
	waitQueue(t, g, 1)
	third := enqueue(context.Background())
	waitQueue(t, g, 2)
	if err := <-second; !errors.Is(err, errHashCapacity) {
		t.Fatalf("timeout: %v", err)
	}
	if err := <-third; !errors.Is(err, errHashCapacity) {
		t.Fatalf("timeout: %v", err)
	}
	if len(g.active) != 1 || len(g.waiting) != 0 {
		t.Fatal("gate lost capacity during rejection")
	}
	release()
	release, err = g.acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	success := enqueue(context.Background())
	waitQueue(t, g, 1)
	release()
	if err := <-success; err != nil {
		t.Fatalf("waiter did not recover: %v", err)
	}
	if g.rejected.Load() != 3 {
		t.Fatalf("capacity rejections = %d, want 3", g.rejected.Load())
	}
	if len(g.active) != 0 || len(g.waiting) != 0 {
		t.Fatal("gate leaked capacity")
	}
}
