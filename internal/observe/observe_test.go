package observe

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/nuttakulsv/go-starter-production/internal/httpx"
	"go.opentelemetry.io/otel/trace"
)

func TestAccessLogAndBoundedRoutes(t *testing.T) {
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")
	t.Setenv("OTEL_TRACES_SAMPLER", "")
	provider, err := NewTracing(t.Context(), "identity", 1)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := provider.Shutdown(); err != nil {
			t.Error(err)
		}
	}()
	var output bytes.Buffer
	logger := NewLogger(&output, slog.LevelInfo)
	m := NewMetrics()
	mux := http.NewServeMux()
	mux.HandleFunc("POST /internal/v1/users/{id}/password", func(w http.ResponseWriter, r *http.Request) {
		httpx.Logger(r.Context()).WarnContext(r.Context(), "test service warning", "userId", "user-1", "familyId", "family-1")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte("12345"))
	})
	mux.HandleFunc("GET /health/live", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	handler := Instrument(mux, httpx.ProblemMux(mux), provider.Tracer(), m, logger, logger, "identity")
	makeRequest := func(method, path string, headers map[string]string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader("body-secret"))
		for key, value := range headers {
			req.Header.Set(key, value)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}
	rec := makeRequest("POST", "/internal/v1/users/raw-id/password?secret=query-secret", map[string]string{
		"Authorization": "Bearer authorization-secret", "X-User-Authorization": "Bearer user-authorization-secret", "Cookie": "cookie-secret", "X-Request-Id": "unsafe id",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("status=%d", rec.Code)
	}

	id := rec.Header().Get("X-Request-Id")
	traceID, err := trace.TraceIDFromHex(id)
	if err != nil || !traceID.IsValid() {
		t.Fatalf("bad generated id: %s", id)
	}
	lines := strings.Split(strings.TrimSpace(output.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected one correlated service warning and one access log, got %d", len(lines))
	}
	for i, line := range lines {
		var fields map[string]any
		if err := json.Unmarshal([]byte(line), &fields); err != nil {
			t.Fatal(err)
		}
		if fields["requestId"] != id || fields["traceId"] != id || fields["target"] != "identity" {
			t.Fatalf("missing correlation fields: %v", fields)
		}
		spanID, err := trace.SpanIDFromHex(fmt.Sprint(fields["spanId"]))
		if err != nil || !spanID.IsValid() {
			t.Fatal("missing valid span id")
		}
		if i == 0 {
			if fields["userId"] != "user-1" || fields["familyId"] != "family-1" {
				t.Fatal("service warning lost its identifiers")
			}
		} else if fields["route"] != "/internal/v1/users/{id}/password" || fields["method"] != "POST" ||
			fields["status"] != float64(201) || fields["bytes"] != float64(5) || fields["duration_ms"].(float64) < 0 {
			t.Fatalf("incorrect access log: %v", fields)
		}
	}
	for _, secret := range []string{"raw-id", "query-secret", "authorization-secret", "user-authorization-secret", "cookie-secret", "body-secret", "unsafe id"} {
		if strings.Contains(output.String(), secret) {
			t.Fatalf("log exposed %s", secret)
		}
	}

	output.Reset()
	makeRequest("GET", "/health/live", nil)
	if output.Len() != 0 {
		t.Fatal("health generated an access log")
	}
	const unknown = "/secret-user-path"
	const parentID = "4bf92f3577b34da6a3ce929d0e0e4736"
	rec = makeRequest("CUSTOMMETHOD", unknown, map[string]string{
		"Traceparent": "00-" + parentID + "-00f067aa0ba902b7-01", "X-Request-Id": "caller-id",
	})
	if rec.Code != http.StatusNotFound || rec.Header().Get("X-Request-Id") != "caller-id" ||
		!strings.Contains(output.String(), `"traceId":"`+parentID+`"`) ||
		!strings.Contains(output.String(), `"route":"unmatched"`) || strings.Contains(output.String(), unknown) {
		t.Fatalf("incorrect unmatched-route log: %s", output.String())
	}
	metrics := scrapeRecorder(t, m)
	for _, series := range []string{
		`http_server_requests_seconds_count{method="POST",route="/internal/v1/users/{id}/password",status="201"} 1`,
		`http_server_requests_seconds_count{method="OTHER",route="unmatched",status="404"} 1`,
		"auth_login_failures_total 0", "auth_refresh_reuse_total 0",
	} {
		if !strings.Contains(metrics, series+"\n") {
			t.Errorf("missing metric %s", series)
		}
	}
	if strings.Contains(metrics, unknown) || strings.Contains(metrics, "raw-id") {
		t.Fatal("metrics exposed a raw path")
	}

	output.Reset()
	handler = Instrument(mux, httpx.ProblemMux(mux), provider.Tracer(), m, logger, NewLogger(&output, slog.LevelWarn), "identity")
	makeRequest("GET", unknown, nil)
	if output.Len() != 0 {
		t.Fatal("WARN did not suppress INFO access log")
	}
}

func scrapeRecorder(t *testing.T, m *Metrics) string {
	t.Helper()
	w := httptest.NewRecorder()
	m.Handler().ServeHTTP(w, httptest.NewRequest("GET", "/actuator/prometheus", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("scrape status %d: %s", w.Code, w.Body.String())
	}
	return w.Body.String()
}

func TestPrivateRegistriesAndCapacityMetrics(t *testing.T) {
	first, second := NewMetrics(), NewMetrics()
	first.IdentityHooks().LoginFailure()
	first.IdentityHooks().RefreshReuse()
	for _, name := range []string{"auth_login_failures_total", "auth_refresh_reuse_total"} {
		if !strings.Contains(scrapeRecorder(t, first), name+" 1\n") ||
			!strings.Contains(scrapeRecorder(t, second), name+" 0\n") {
			t.Fatalf("counter %s not isolated", name)
		}
	}
	admission := httpx.NewAdmissionGate(0)
	limiter := httpx.NewRateLimiter(1, 1, nil)
	first.RegisterAdmission(admission)
	first.RegisterRateLimiter(limiter)
	handler := limiter.Middleware(admission.Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("request should not be admitted")
	})))
	handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("POST", "/v1/auth/login", nil))
	handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("POST", "/v1/auth/login", nil))
	metrics := scrapeRecorder(t, first)
	for _, sample := range []string{"http_admission_in_flight 0", "http_admission_rejections_total 1", "http_rate_limit_rejections_total 1"} {
		if !strings.Contains(metrics, sample+"\n") {
			t.Errorf("missing %s", sample)
		}
	}
}

func TestSamplerPrecedenceAndParentDecision(t *testing.T) {
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")
	// Only the generic endpoint enables the exporter.
	t.Setenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "http://invalid.example")
	t.Setenv("OTEL_TRACES_SAMPLER", "")
	t.Setenv("OTEL_TRACES_SAMPLER_ARG", "1")
	provider, err := NewTracing(t.Context(), "all", 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = provider.Shutdown() }()
	tracer := provider.Tracer()
	_, root := tracer.Start(t.Context(), "root")
	if !root.SpanContext().IsValid() || root.SpanContext().IsSampled() {
		t.Fatal("argument alone overrode the configured probability")
	}
	root.End()

	parentID, _ := trace.TraceIDFromHex("4bf92f3577b34da6a3ce929d0e0e4736")
	parentSpanID, _ := trace.SpanIDFromHex("00f067aa0ba902b7")
	parent := trace.NewSpanContext(trace.SpanContextConfig{
		TraceID: parentID, SpanID: parentSpanID, TraceFlags: trace.FlagsSampled, Remote: true,
	})
	_, child := tracer.Start(trace.ContextWithRemoteSpanContext(t.Context(), parent), "child")
	if !child.SpanContext().IsSampled() || child.SpanContext().TraceID() != parentID {
		t.Fatal("sampled remote parent decision was lost")
	}
	child.End()

	t.Setenv("OTEL_TRACES_SAMPLER", "parentbased_traceidratio")
	override, err := NewTracing(t.Context(), "api", 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = override.Shutdown() }()
	_, sampled := override.Tracer().Start(t.Context(), "root")
	defer sampled.End()
	if !sampled.SpanContext().IsSampled() {
		t.Fatal("standard OTel sampler did not override probability")
	}
}

func TestPprofIsOptIn(t *testing.T) {
	ok := func(w http.ResponseWriter, _ *http.Request) {}
	for _, enabled := range []bool{false, true} {
		mux := AdminMux(ok, ok, NewMetrics(), enabled)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), "GET", "/debug/pprof/", nil))
		if want := map[bool]int{false: 404, true: 200}[enabled]; rec.Code != want {
			t.Fatalf("pprof enabled=%v: status %d, want %d", enabled, rec.Code, want)
		}
	}
}
