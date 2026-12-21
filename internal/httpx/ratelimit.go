package httpx

import (
	"context"
	"hash/maphash"
	"math"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	rateShardCapacity  = 4096 // client keys per shard and minute: 262,144 in all
	rateCoarseCapacity = 1024 // extra /24 and /48 keys per shard once it is full
)

// rateKey counts IPv4 per address and IPv6 per /64, the block a single
// subscriber is usually given; per address, one host could rotate through
// billions of keys.
func rateKey(ip netip.Addr) netip.Prefix {
	if ip.Is6() {
		return netip.PrefixFrom(ip, 64).Masked()
	}
	return netip.PrefixFrom(ip, 32)
}

// coarseKey counts a new client whose shard is full by its /24 or /48. A flood
// of fresh addresses from one network then collapses into a few keys and
// cannot use up every other newcomer's budget.
func coarseKey(ip netip.Addr) netip.Prefix {
	if ip.Is6() {
		return netip.PrefixFrom(ip, 48).Masked()
	}
	return netip.PrefixFrom(ip, 24).Masked()
}

// overflow is the last resort once the coarse keys fill up too (an attacker
// holding tens of thousands of /48s): new clients share one budget rather than
// being turned away.
var overflow = netip.Prefix{}

type rateCounts struct {
	general int
	auth    int
}

type rateShard struct {
	mu     sync.Mutex
	minute int64
	counts map[netip.Prefix]rateCounts
}

// RateLimiter enforces fixed epoch-minute per-IP general and authentication budgets.
type RateLimiter struct {
	shards   [64]rateShard
	capacity [2]int // fine and coarse keys per shard; tests shrink them
	rejected atomic.Uint64
	seed     maphash.Seed
	max      int
	authMax  int
	trusted  []netip.Prefix
	now      func() time.Time
}

// NewRateLimiter constructs a per-process limiter. Trusted prefixes enable
// processing of X-Forwarded-For through trusted proxy hops.
func NewRateLimiter(max, authMax int, trusted []netip.Prefix) *RateLimiter {
	return &RateLimiter{seed: maphash.MakeSeed(), now: time.Now, max: max, authMax: authMax,
		capacity: [2]int{rateShardCapacity, rateCoarseCapacity}, trusted: append([]netip.Prefix(nil), trusted...)}
}

func isAuthRoute(path string) bool {
	return strings.HasPrefix(path, "/v1/auth/") || path == "/v1/users/me/password"
}

func (l *RateLimiter) trustedPeer(ip netip.Addr) bool {
	for _, prefix := range l.trusted {
		if prefix.Contains(ip) {
			return true
		}
	}
	return false
}

func (l *RateLimiter) clientIP(r *http.Request) netip.Addr {
	peer, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}
	}
	ip := peer.Addr().WithZone("").Unmap()
	if !l.trustedPeer(ip) {
		return ip
	}
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(hops) - 1; i >= 0 && l.trustedPeer(ip); i-- {
		next, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			return ip
		}
		ip = next.WithZone("").Unmap()
	}
	return ip
}

func (shard *rateShard) advance(minute int64) {
	if shard.counts == nil || shard.minute < minute {
		shard.minute = minute
		shard.counts = make(map[netip.Prefix]rateCounts)
	}
}

func (l *RateLimiter) hit(ip netip.Addr, auth bool, minute int64) int {
	if status, ok := l.count(rateKey(ip), l.capacity[0], auth, minute); ok {
		return status
	}
	if status, ok := l.count(coarseKey(ip), l.capacity[0]+l.capacity[1], auth, minute); ok {
		return status
	}
	status, _ := l.count(overflow, math.MaxInt, auth, minute)
	return status
}

// count charges key in its shard, unless the key is new and the shard already
// holds capacity keys this minute.
func (l *RateLimiter) count(key netip.Prefix, capacity int, auth bool, minute int64) (status int, counted bool) {
	shard := &l.shards[maphash.Comparable(l.seed, key)%uint64(len(l.shards))]
	shard.mu.Lock()
	defer shard.mu.Unlock()
	shard.advance(minute)
	counts, ok := shard.counts[key]
	if !ok && len(shard.counts) >= capacity {
		return 0, false
	}
	if counts.general >= l.max {
		return http.StatusTooManyRequests, true
	}
	counts.general++
	if auth {
		if counts.auth >= l.authMax {
			shard.counts[key] = counts
			return http.StatusTooManyRequests, true
		}
		counts.auth++
	}
	shard.counts[key] = counts
	return 0, true
}

// Rejections returns the cumulative number of rate-limited requests.
func (l *RateLimiter) Rejections() uint64 { return l.rejected.Load() }

// Sweep periodically discards cold minute windows until the context is canceled.
func (l *RateLimiter) Sweep(ctx context.Context) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case now := <-ticker.C:
			for i := range l.shards {
				shard := &l.shards[i]
				shard.mu.Lock()
				shard.advance(now.Unix() / 60)
				shard.mu.Unlock()
			}
		case <-ctx.Done():
			return
		}
	}
}

// Middleware counts general traffic first, including the password-change route
// in the shared authentication quota, while exempting health probes.
func (l *RateLimiter) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/health/") {
			next.ServeHTTP(w, r)
			return
		}
		now := l.now().Unix()
		switch l.hit(l.clientIP(r), isAuthRoute(r.URL.Path), now/60) {
		case http.StatusTooManyRequests:
			l.rejected.Add(1)
			w.Header().Set("Retry-After", strconv.FormatInt(60-now%60, 10))
			WriteProblem(w, r, http.StatusTooManyRequests, "", "Too many requests, try again later")
		default:
			next.ServeHTTP(w, r)
		}
	})
}
