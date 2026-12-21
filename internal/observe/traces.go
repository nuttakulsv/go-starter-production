package observe

import (
	"context"
	"errors"
	"os"
	"strings"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"
)

const serviceName = "go-starter-production"

// Tracing owns a target's tracer provider and optional exporter.
type Tracing struct {
	provider *sdktrace.TracerProvider
	exporter sdktrace.SpanExporter
}

// NewTracing keeps the provider local to a target, including when all
// targets run in the same development or test process.
func NewTracing(ctx context.Context, target string, probability float64) (*Tracing, error) {
	name := os.Getenv("OTEL_SERVICE_NAME")
	if name == "" {
		name = serviceName
	}
	options := []sdktrace.TracerProviderOption{
		sdktrace.WithResource(resource.NewSchemaless(attribute.String("service.name", name), attribute.String("target", target))),
		// Panic values can contain sensitive data; Recover logs a fixed message.
		sdktrace.WithoutPanicRecording(),
	}
	if strings.TrimSpace(os.Getenv("OTEL_TRACES_SAMPLER")) == "" {
		options = append(options, sdktrace.WithSampler(sdktrace.ParentBased(sdktrace.TraceIDRatioBased(probability))))
	}
	tracing := &Tracing{}
	if os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT") != "" {
		exporter, err := otlptracehttp.New(ctx)
		if err != nil {
			return nil, errors.New("could not initialize OTLP HTTP trace exporter")
		}
		tracing.exporter = exporter
		options = append(options, sdktrace.WithBatcher(exporter))
	}
	tracing.provider = sdktrace.NewTracerProvider(options...)
	return tracing, nil
}

// Tracer returns the server's instrumentation tracer.
func (t *Tracing) Tracer() trace.Tracer {
	return t.provider.Tracer(serviceName + "/http")
}

// Shutdown flushes the batch processor within a fresh deadline, independent
// of application cancellation. Stop outstanding collector requests before the
// deadline so the SDK's batch worker has time to drain and exit even on outage.
func (t *Tracing) Shutdown() error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if t.exporter == nil {
		return t.provider.Shutdown(ctx)
	}
	stopped := make(chan struct{})
	cutoff := time.AfterFunc(4*time.Second, func() {
		defer close(stopped)
		_ = t.exporter.Shutdown(ctx)
	})
	err := t.provider.Shutdown(ctx)
	if !cutoff.Stop() {
		<-stopped
		err = errors.Join(err, errors.New("OTLP trace flush deadline exceeded"))
	}
	return err
}
