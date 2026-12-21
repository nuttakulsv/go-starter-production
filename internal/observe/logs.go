// Package observe provides per-process logging, tracing and metrics.
package observe

import (
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/nuttakulsv/go-starter-production/internal/httpx"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"
)

// NewLogger creates the application's JSON log handler.
func NewLogger(out io.Writer, level slog.Level) *slog.Logger {
	return slog.New(slog.NewJSONHandler(out, &slog.HandlerOptions{Level: level}))
}

const unmatchedRoute = "unmatched"

// Instrument wraps the entire request chain, including early middleware rejections.
// The mux's method-qualified registrations are safe labels even before routing.
func Instrument(mux *http.ServeMux, next http.Handler, tracer trace.Tracer, metrics *Metrics, logger, access *slog.Logger, target string) http.Handler {
	handler := httpx.Recover(next)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		method, route := requestMethod(r.Method), routePattern(mux, r)
		ctx := propagation.TraceContext{}.Extract(r.Context(), propagation.HeaderCarrier(r.Header))
		var span trace.Span
		if tracer != nil {
			ctx, span = tracer.Start(ctx, route, trace.WithSpanKind(trace.SpanKindServer),
				trace.WithAttributes(attribute.String("http.request.method", method), attribute.String("http.route", route)))
			defer span.End()
		}
		httpx.RequestIDs(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ctx := r.Context()
			sc := trace.SpanContextFromContext(ctx)
			fields := []any{"requestId", httpx.RequestID(ctx), "traceId", sc.TraceID().String(),
				"spanId", sc.SpanID().String(), "target", target}
			ctx = httpx.WithLogger(ctx, logger.With(fields...))
			writer := &responseWriter{ResponseWriter: w, status: http.StatusOK}
			handler.ServeHTTP(writer, r.WithContext(ctx))
			elapsed := time.Since(start)
			if r.Method == http.MethodHead {
				writer.bytes = 0
			}
			metrics.requests.WithLabelValues(method, route, strconv.Itoa(writer.status)).Observe(elapsed.Seconds())
			if span != nil {
				span.SetAttributes(attribute.Int("http.response.status_code", writer.status))
				if writer.status >= http.StatusInternalServerError {
					span.SetStatus(codes.Error, "")
				}
			}
			if !healthRoute(route) && access.Enabled(ctx, slog.LevelInfo) {
				access.With(fields...).InfoContext(ctx, "HTTP request", "method", method, "route", route,
					"status", writer.status, "duration_ms", float64(elapsed)/float64(time.Millisecond), "bytes", writer.bytes)
			}
		})).ServeHTTP(w, r.WithContext(ctx))
	})
}

func routePattern(mux *http.ServeMux, r *http.Request) string {
	_, pattern := mux.Handler(r)
	// ServeMux may return a generated redirect's concrete path instead of a
	// registration. All application routes are registered with a method.
	method, route, ok := strings.Cut(pattern, " ")
	if !ok || requestMethod(method) == "OTHER" {
		return unmatchedRoute
	}
	return route
}

func requestMethod(method string) string {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch,
		http.MethodDelete, http.MethodOptions, http.MethodConnect, http.MethodTrace:
		return method
	default:
		return "OTHER"
	}
}

func healthRoute(route string) bool {
	switch route {
	case "/health/live", "/health/ready", "/actuator/health", "/actuator/health/liveness", "/actuator/health/readiness":
		return true
	default:
		return false
	}
}

type responseWriter struct {
	http.ResponseWriter
	status    int
	bytes     int
	committed bool
}

func (w *responseWriter) WriteHeader(status int) {
	if !w.committed && (status >= 200 || status == http.StatusSwitchingProtocols) {
		w.status = status
		w.committed = true
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *responseWriter) Write(p []byte) (int, error) {
	w.committed = true
	n, err := w.ResponseWriter.Write(p)
	w.bytes += n
	return n, err
}

// Unwrap allows http.ResponseController to reach the server's response writer.
func (w *responseWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
