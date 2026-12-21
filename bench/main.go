// Command bench drives a running server with a fixed number of virtual users
// (closed model) and, optionally, at a fixed arrival rate (open model).
//
//	go run ./bench -base http://localhost:8080 -duration 20s -c 64 -overload 2
//
// The server needs generous rate limits (bench/run.sh sets them).
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
)

const password = "correct-horse-battery"

var (
	base   string
	client *http.Client
)

type tokens struct {
	AccessToken  string `json:"accessToken"`
	RefreshToken string `json:"refreshToken"`
}

// call sends one request and returns its status; out, when set, receives a 2xx body.
func call(method, path, bearer string, body, out any) (int, error) {
	var reader io.Reader
	if body != nil {
		data, _ := json.Marshal(body)
		reader = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(context.Background(), method, base+path, reader)
	if err != nil {
		return 0, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	res, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer res.Body.Close()
	if out != nil && res.StatusCode < 300 {
		err = json.NewDecoder(res.Body).Decode(out)
	}
	_, _ = io.Copy(io.Discard, res.Body) // keep the connection reusable
	return res.StatusCode, err
}

func must(what string) func(int, error) {
	return func(status int, err error) {
		if err != nil || status >= 300 {
			fmt.Fprintf(os.Stderr, "%s: status %d, %v\n", what, status, err)
			os.Exit(1)
		}
	}
}

type result struct {
	elapsed  time.Duration
	ok       []time.Duration // 2xx latencies
	rejected []time.Duration // 429 and 503 latencies
	status   map[int]int     // 0 = transport error
	missed   int             // open model: arrivals dropped because -max-in-flight was reached
}

func (r *result) record(status int, d time.Duration) {
	r.status[status]++
	switch {
	case status >= 200 && status < 300:
		r.ok = append(r.ok, d)
	case status == 429 || status == 503:
		r.rejected = append(r.rejected, d)
	}
}

func (r *result) merge(o *result) {
	r.ok = append(r.ok, o.ok...)
	r.rejected = append(r.rejected, o.rejected...)
	for k, v := range o.status {
		r.status[k] += v
	}
	r.missed += o.missed
}

func (r *result) rate() float64 { return float64(len(r.ok)) / r.elapsed.Seconds() }

func percentile(sorted []time.Duration, q float64) time.Duration {
	if len(sorted) == 0 {
		return 0
	}
	return sorted[int(q*float64(len(sorted)-1))]
}

func latencies(d []time.Duration) string {
	if len(d) == 0 {
		return "none"
	}
	slices.Sort(d)
	ms := func(x time.Duration) string { return fmt.Sprintf("%.2f", float64(x.Microseconds())/1000) }
	return fmt.Sprintf("p50 %s ms, p95 %s ms, p99 %s ms", ms(percentile(d, .50)), ms(percentile(d, .95)), ms(percentile(d, .99)))
}

func statuses(m map[int]int) string {
	var parts []string
	for _, code := range slices.Sorted(maps.Keys(m)) {
		parts = append(parts, fmt.Sprintf("%d×%d", code, m[code]))
	}
	return strings.Join(parts, " ")
}

// closed runs c virtual users back to back for d.
func closed(c int, d time.Duration, do func(vu int) int) *result {
	parts := make([]result, c)
	start := time.Now()
	deadline := start.Add(d)
	var wg sync.WaitGroup
	for vu := range c {
		parts[vu].status = map[int]int{}
		wg.Go(func() {
			for time.Now().Before(deadline) {
				t := time.Now()
				parts[vu].record(do(vu), time.Since(t))
			}
		})
	}
	wg.Wait()
	total := &result{elapsed: time.Since(start), status: map[int]int{}}
	for i := range parts {
		total.merge(&parts[i])
	}
	return total
}

// open starts one request every 1/rate seconds, whether or not earlier ones have answered.
func open(rate, maxInFlight int, d time.Duration, do func(vu int) int) *result {
	total := &result{status: map[int]int{}}
	var mu sync.Mutex
	slots := make(chan struct{}, maxInFlight)
	interval := time.Second / time.Duration(rate)
	start := time.Now()
	var wg sync.WaitGroup
	for i := 0; ; i++ {
		at := start.Add(time.Duration(i) * interval)
		if at.Sub(start) >= d {
			break
		}
		time.Sleep(time.Until(at))
		select {
		case slots <- struct{}{}:
			wg.Go(func() {
				defer func() { <-slots }()
				t := time.Now()
				status := do(i)
				mu.Lock()
				total.record(status, time.Since(t))
				mu.Unlock()
			})
		default:
			total.missed++
		}
	}
	wg.Wait()
	total.elapsed = time.Since(start)
	return total
}

func main() {
	flag.StringVar(&base, "base", "http://localhost:8080", "server URL")
	duration := flag.Duration("duration", 20*time.Second, "measured time per round")
	warmup := flag.Duration("warmup", 5*time.Second, "unmeasured time before each scenario's rounds")
	c := flag.Int("c", 64, "virtual users")
	rounds := flag.Int("rounds", 3, "rounds per scenario")
	only := flag.String("scenarios", "live,me,refresh,login", "comma-separated scenarios")
	overload := flag.Float64("overload", 0, "open-model run on /v1/users/me at this multiple of its measured rate; 0 skips it")
	maxInFlight := flag.Int("max-in-flight", 2048, "open model: outstanding requests before arrivals are dropped")
	flag.Parse()
	base = strings.TrimRight(base, "/")
	client = &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		MaxIdleConns: *maxInFlight, MaxIdleConnsPerHost: *maxInFlight, IdleConnTimeout: time.Minute, DisableCompression: true,
	}}

	// One user per virtual user: refreshes of one user serialise on that user's lock,
	// which is the point of the lock but not what a crowd of different users looks like.
	run := rand.Text()[:12]
	logins := make([]map[string]string, *c)
	chains := make([]string, *c)
	var session tokens
	for vu := range chains { // sequential: registration is Argon2-bound
		logins[vu] = map[string]string{"email": fmt.Sprintf("bench-%s-%d@example.com", run, vu), "password": password}
		must("register")(call("POST", "/v1/auth/register", "", map[string]string{"email": logins[vu]["email"], "password": password, "name": "Bench"}, &session))
		chains[vu] = session.RefreshToken
	}

	scenarios := map[string]func(vu int) int{
		"live": func(int) int { s, _ := call("GET", "/health/live", "", nil, nil); return s },
		"me":   func(int) int { s, _ := call("GET", "/v1/users/me", session.AccessToken, nil, nil); return s },
		"refresh": func(vu int) int {
			var t tokens
			s, err := call("POST", "/v1/auth/refresh", "", map[string]string{"refreshToken": chains[vu]}, &t)
			if err == nil && s == 200 {
				chains[vu] = t.RefreshToken
			} else if s != 503 { // the chain broke (timeout, replay): start a new sign-in
				if _, err := call("POST", "/v1/auth/login", "", logins[vu], &t); err == nil && t.RefreshToken != "" {
					chains[vu] = t.RefreshToken
				}
			}
			return s
		},
		"login": func(vu int) int { s, _ := call("POST", "/v1/auth/login", "", logins[vu%len(logins)], nil); return s },
	}

	fmt.Printf("%s, %d virtual users, %d × %s rounds\n\n", base, *c, *rounds, *duration)
	fmt.Println("| scenario | ok req/s (median, min–max) | latency of ok responses | statuses |")
	fmt.Println("|---|---|---|---|")
	medians := map[string]float64{}
	for _, name := range strings.Split(*only, ",") {
		do, ok := scenarios[name]
		if !ok {
			fmt.Fprintf(os.Stderr, "unknown scenario %q\n", name)
			os.Exit(2)
		}
		closed(*c, *warmup, do)
		all := &result{status: map[int]int{}}
		var rates []float64
		for range *rounds {
			r := closed(*c, *duration, do)
			rates = append(rates, r.rate())
			all.merge(r)
		}
		slices.Sort(rates)
		medians[name] = rates[len(rates)/2]
		fmt.Printf("| %s | %.0f (%.0f–%.0f) | %s | %s |\n", name, rates[len(rates)/2], rates[0], rates[len(rates)-1], latencies(all.ok), statuses(all.status))
	}

	if *overload > 0 && medians["me"] > 0 {
		rate := int(*overload * medians["me"])
		// Open the connections first: a burst of new connections overflows the listen
		// backlog (128 on macOS) and SYN retransmits would dominate the latencies.
		closed(*maxInFlight, 2*time.Second, scenarios["live"])
		r := open(rate, *maxInFlight, *duration, scenarios["me"])
		fmt.Printf("\nOverload: /v1/users/me offered %d req/s (%.1f× its measured rate) for %s\n\n", rate, *overload, *duration)
		fmt.Printf("- served: %.0f ok/s, %s\n- rejected (429/503): %s\n- statuses: %s\n- arrivals the client dropped (more than %d outstanding): %d\n",
			r.rate(), latencies(r.ok), latencies(r.rejected), statuses(r.status), *maxInFlight, r.missed)
	}
}
