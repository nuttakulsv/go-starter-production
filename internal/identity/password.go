package identity

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/argon2"
	"golang.org/x/text/unicode/norm"
)

const (
	hashMemory      = 19456
	hashIterations  = 2
	hashParallelism = 1
	saltSize        = 16
	hashSize        = 32
	hashPrefix      = "$argon2id$v=19$m=19456,t=2,p=1$"
)

type hashGate struct {
	active   chan struct{}
	waiting  chan struct{}
	rejected atomic.Uint64
}

func newHashGate(concurrency int) *hashGate {
	return &hashGate{
		active:  make(chan struct{}, concurrency),
		waiting: make(chan struct{}, 2*concurrency),
	}
}

func (g *hashGate) acquire(ctx context.Context) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	release := func() { <-g.active }
	select {
	case g.active <- struct{}{}:
		return release, nil
	default:
	}
	select {
	case g.waiting <- struct{}{}:
		defer func() { <-g.waiting }()
	default:
		g.rejected.Add(1)
		return nil, errHashCapacity
	}

	timer := time.NewTimer(100 * time.Millisecond)
	defer timer.Stop()
	select {
	case g.active <- struct{}{}:
		if err := ctx.Err(); err != nil {
			release()
			return nil, err
		}
		return release, nil
	case <-timer.C:
		g.rejected.Add(1)
		return nil, errHashCapacity
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (g *hashGate) hash(ctx context.Context, password string) (string, error) {
	release, err := g.acquire(ctx)
	if err != nil {
		return "", err
	}
	defer release()
	var salt [saltSize]byte
	if _, err := rand.Read(salt[:]); err != nil {
		return "", err
	}
	key := passwordKey(password, salt[:])
	return hashPrefix + base64.RawStdEncoding.EncodeToString(salt[:]) + "$" +
		base64.RawStdEncoding.EncodeToString(key), ctx.Err()
}

func (g *hashGate) verify(ctx context.Context, password, stored string) (bool, error) {
	// Validate the complete supported PHC envelope before allocating Argon2 memory.
	if len(stored) != len(hashPrefix)+base64.RawStdEncoding.EncodedLen(saltSize)+1+base64.RawStdEncoding.EncodedLen(hashSize) ||
		!strings.HasPrefix(stored, hashPrefix) {
		return false, nil
	}
	saltText, keyText, ok := strings.Cut(stored[len(hashPrefix):], "$")
	if !ok {
		return false, nil
	}
	salt, err := base64.RawStdEncoding.Strict().DecodeString(saltText)
	if err != nil || len(salt) != saltSize {
		return false, nil
	}
	key, err := base64.RawStdEncoding.Strict().DecodeString(keyText)
	if err != nil || len(key) != hashSize {
		return false, nil
	}
	release, err := g.acquire(ctx)
	if err != nil {
		return false, err
	}
	defer release()
	match := subtle.ConstantTimeCompare(passwordKey(password, salt), key) == 1
	return match, ctx.Err()
}

func passwordKey(password string, salt []byte) []byte {
	return argon2.IDKey([]byte(norm.NFKC.String(password)), salt, hashIterations, hashMemory, hashParallelism, hashSize)
}
