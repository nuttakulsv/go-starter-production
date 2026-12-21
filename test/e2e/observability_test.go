package e2e

import (
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/nuttakulsv/go-starter-production/internal/app"
	collector "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	tracepb "go.opentelemetry.io/proto/otlp/trace/v1"
	"google.golang.org/protobuf/proto"
)

func scrape(t *testing.T, management string) string {
	t.Helper()
	r := rawRequest("GET", management, "/actuator/prometheus", nil, nil)
	expect(t, r, 200, "")
	return string(r.body)
}

func requireSeries(t *testing.T, scrape string, series ...string) {
	t.Helper()
	lines := strings.Split(scrape, "\n")
	for _, want := range series {
		found := false
		for _, line := range lines {
			if line == want {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("missing Prometheus series %s", want)
		}
	}
}

func TestObservabilityMetricsAndManagement(t *testing.T) {
	forPublicTargets(t, func(t *testing.T) {
		if testPool == nil {
			t.Skip("requires local management listeners")
		}
		cfg := testConfig
		var ownerAdmin string
		if cfg.Target == app.TargetAPI {
			owner := splitTopology(t).owner
			identityBase, admin, _ := fixtureWithManagement(t, owner)
			ownerAdmin = admin
			cfg.IdentityURL = parseURL(t, identityBase)
		}
		base, admin, _ := fixtureWithManagement(t, cfg)
		if ownerAdmin == "" {
			ownerAdmin = admin
		}
		zeroes := []string{"auth_login_failures_total 0", "auth_refresh_reuse_total 0"}
		requireSeries(t, scrape(t, admin), zeroes...)
		requireSeries(t, scrape(t, ownerAdmin), zeroes...)

		headers := map[string]string{"Content-Type": "application/json"}
		post := func(path, body string) reply {
			return rawRequest("POST", base, path, strings.NewReader(body), headers)
		}
		email := uniqueEmail()
		pair := expectPair(t, post("/v1/auth/register", `{"email":"`+email+`","password":"`+originalPassword+`","name":"User"}`), 201)
		expect(t, post("/v1/auth/login", `{"email":"`+email+`","password":"wrong-password"}`), 401, "AUTH_INVALID_CREDENTIALS")
		body := `{"refreshToken":"` + pair.RefreshToken + `"}`
		expectPair(t, post("/v1/auth/refresh", body), 200)
		expect(t, post("/v1/auth/refresh", body), 401, "AUTH_REFRESH_REUSED")

		const unknown = "/v1/secret-path-for-metric-check"
		expect(t, rawRequest("GET", base, unknown, nil, nil), 401, "AUTH_TOKEN_MISSING")
		for _, path := range []string{"/actuator/prometheus", "/debug/pprof/", "/debug/pprof/goroutine"} {
			expect(t, rawRequest("GET", base, path, nil, nil), 401, "AUTH_TOKEN_MISSING")
			expect(t, rawRequest("GET", base, path, nil, map[string]string{"Authorization": bearer(pair)}), 404, "NOT_FOUND")
		}
		expect(t, rawRequest("GET", admin, "/debug/pprof/", nil, nil), 200, "")
		expect(t, rawRequest("GET", admin, "/actuator/health/liveness", nil, nil), 200, "")
		expect(t, rawRequest("GET", admin, "/actuator/health/readiness", nil, nil), 200, "")

		// Metrics must exclude the authenticated user's ID and credentials.
		me := rawRequest("GET", base, "/v1/users/me", nil, map[string]string{"Authorization": bearer(pair)})
		expect(t, me, 200, "")
		var account struct{ ID string }
		if err := json.Unmarshal(me.body, &account); err != nil || account.ID == "" {
			t.Fatal("profile did not include a user ID")
		}
		changed := rawRequest("POST", base, "/v1/users/me/password",
			strings.NewReader(`{"currentPassword":"`+originalPassword+`","newPassword":"another-password"}`),
			map[string]string{"Content-Type": "application/json", "Authorization": bearer(pair)})
		expectPair(t, changed, 200)

		publicMetrics, ownerMetrics := scrape(t, admin), scrape(t, ownerAdmin)
		requireSeries(t, ownerMetrics, "auth_login_failures_total 1", "auth_refresh_reuse_total 1",
			"argon2_gate_active 0", "argon2_gate_waiting 0", "argon2_gate_rejections_total 0",
			"http_admission_in_flight 0", "http_admission_rejections_total 0")
		requireSeries(t, publicMetrics,
			`http_server_requests_seconds_count{method="POST",route="/v1/auth/login",status="401"} 1`,
			`http_server_requests_seconds_count{method="POST",route="/v1/users/me/password",status="200"} 1`,
			`http_rate_limit_rejections_total 0`)
		for _, name := range []string{"go_goroutines", "process_cpu_seconds_total", "pgx_pool_connections_acquired",
			"pgx_pool_connections_idle", "pgx_pool_connections_total", "pgx_pool_connections_max",
			"pgx_pool_acquire_wait_count", "pgx_pool_acquire_wait_seconds"} {
			if !strings.Contains(publicMetrics, name+" ") {
				t.Errorf("missing metric %s", name)
			}
		}
		if strings.Contains(publicMetrics, unknown) || !strings.Contains(publicMetrics, `route="unmatched"`) {
			t.Fatal("unmatched route labels are not bounded")
		}
		if cfg.Target == app.TargetAPI {
			requireSeries(t, publicMetrics, zeroes...)
			requireSeries(t, ownerMetrics, `http_server_requests_seconds_count{method="POST",route="/internal/v1/users/me/password",status="200"} 1`)
			if strings.Contains(ownerMetrics, account.ID) || strings.Contains(ownerMetrics, pair.AccessToken) || strings.Contains(ownerMetrics, cfg.InternalToken) {
				t.Fatal("private metrics contain a raw ID or credential data")
			}
		}
	})
}

type receivedSpan struct {
	target  string
	service string
	span    *tracepb.Span
}

func TestObservabilityOTLP(t *testing.T) {
	target := splitTopology(t)
	var mu sync.Mutex
	var spans []receivedSpan
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/v1/traces" || r.Header.Get("Content-Type") != "application/x-protobuf" {
			t.Error("unexpected OTLP request")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		body, err := io.ReadAll(r.Body)
		var request collector.ExportTraceServiceRequest
		if err == nil {
			err = proto.Unmarshal(body, &request)
		}
		if err != nil {
			t.Errorf("decode OTLP: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		mu.Lock()
		for _, resource := range request.ResourceSpans {
			var target, service string
			for _, attr := range resource.Resource.GetAttributes() {
				switch attr.Key {
				case "target":
					target = attr.Value.GetStringValue()
				case "service.name":
					service = attr.Value.GetStringValue()
				}
			}
			for _, scope := range resource.ScopeSpans {
				for _, span := range scope.Spans {
					spans = append(spans, receivedSpan{target, service, span})
				}
			}
		}
		mu.Unlock()
		w.Header().Set("Content-Type", "application/x-protobuf")
		// Empty ExportTraceServiceResponse protobuf.
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(receiver.Close)
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", receiver.URL)
	t.Setenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "")
	t.Setenv("OTEL_EXPORTER_OTLP_COMPRESSION", "none")
	t.Setenv("OTEL_EXPORTER_OTLP_TRACES_COMPRESSION", "none")
	t.Setenv("OTEL_TRACES_SAMPLER", "parentbased_traceidratio")
	t.Setenv("OTEL_TRACES_SAMPLER_ARG", "1")
	t.Setenv("OTEL_SERVICE_NAME", "go-starter-production")
	owner := target.owner
	identityBase, stopIdentity := fixture(t, owner)
	api := target.config
	api.IdentityURL = parseURL(t, identityBase)
	base, stopAPI := fixture(t, api)

	r := rawRequest("POST", base, "/v1/auth/logout", strings.NewReader(`{"refreshToken":"unknown-token"}`),
		map[string]string{"Content-Type": "application/json"})
	expect(t, r, 204, "")
	id := r.header.Get("X-Request-Id")
	if len(id) != 32 {
		t.Fatalf("generated request id: %q", id)
	}
	const incomingID = "4bf92f3577b34da6a3ce929d0e0e4736"
	const incomingSpan = "00f067aa0ba902b7"
	r = rawRequest("POST", base, "/v1/auth/logout", strings.NewReader(`{"refreshToken":"unknown-token"}`),
		map[string]string{"Content-Type": "application/json", "Traceparent": "00-" + incomingID + "-" + incomingSpan + "-01", "X-Request-Id": "caller-id"})
	expect(t, r, 204, "")
	if r.header.Get("X-Request-Id") != "caller-id" {
		t.Fatal("safe request id did not take precedence")
	}
	stopAPI()
	stopIdentity()

	mu.Lock()
	defer mu.Unlock()
	find := func(traceID, target, name string) *tracepb.Span {
		t.Helper()
		for _, got := range spans {
			if got.target == target && got.span.Name == name && hex.EncodeToString(got.span.TraceId) == traceID {
				if got.service != "go-starter-production" || got.span.Kind != tracepb.Span_SPAN_KIND_SERVER {
					t.Fatal("incorrect span resource or kind")
				}
				return got.span
			}
		}
		t.Fatalf("no exported %s span %s for trace %s", target, name, traceID)
		return nil
	}
	for _, traceID := range []string{id, incomingID} {
		public := find(traceID, "api", "/v1/auth/logout")
		private := find(traceID, "identity", "/internal/v1/auth/logout")
		if hex.EncodeToString(private.ParentSpanId) != hex.EncodeToString(public.SpanId) {
			t.Fatal("private request did not continue the public server span")
		}
		if traceID == incomingID && hex.EncodeToString(public.ParentSpanId) != incomingSpan {
			t.Fatal("public request did not continue caller's span")
		}
	}
}
