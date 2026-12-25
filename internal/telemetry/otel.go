package telemetry

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"runtime"
	"strings"
	"time"

	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetrichttp"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/propagation"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.26.0"
	"go.opentelemetry.io/otel/trace"

	"truster/internal/model"
)

const InstrumentationScope = "truster"

// Config controls OpenTelemetry OTLP export. Standard OTEL_* environment variables
// are automatically respected when explicit flags are left blank.
type Config struct {
	ServiceName string
	Version     string
	Endpoint    string // e.g. "http://otel-collector.example.com:4318" or "otlp.example.com:4318"
	Insecure    bool
}

// Status reports non-secret telemetry configuration for the Settings UI.
type Status struct {
	Enabled     bool   `json:"enabled"`
	ServiceName string `json:"service_name"`
	Endpoint    string `json:"endpoint"`
	Protocol    string `json:"protocol"`
}

// Provider manages OTel tracer/meter lifecycles and custom Truster metrics.
type Provider struct {
	Status       Status
	tracer       trace.Tracer
	shutdownFns  []func(context.Context) error
	EnrollCount  metric.Int64Counter
	ReportCount  metric.Int64Counter
	SignCount    metric.Int64Counter
	AuthCount    metric.Int64Counter
	CertChanges  metric.Int64Counter
}

// Init configures OpenTelemetry global propagators, traces, and metrics.
// If no OTLP endpoint is configured (via flag or OTEL_EXPORTER_OTLP_* env vars),
// it installs lightweight no-op exporters while preserving W3C traceparent propagation.
func Init(ctx context.Context, cfg Config) (*Provider, error) {
	serviceName := strings.TrimSpace(cfg.ServiceName)
	if serviceName == "" {
		serviceName = strings.TrimSpace(os.Getenv("OTEL_SERVICE_NAME"))
	}
	if serviceName == "" {
		serviceName = "truster-server"
	}

	// Always configure W3C TraceContext + Baggage propagation so distributed traces work end-to-end.
	otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator(
		propagation.TraceContext{},
		propagation.Baggage{},
	))

	disabled := strings.EqualFold(strings.TrimSpace(os.Getenv("OTEL_SDK_DISABLED")), "true")
	endpoint := strings.TrimSpace(cfg.Endpoint)
	envEndpoint := firstNonEmpty(
		os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT"),
		os.Getenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT"),
		os.Getenv("OTEL_EXPORTER_OTLP_METRICS_ENDPOINT"),
	)
	effectiveEndpoint := firstNonEmpty(endpoint, envEndpoint)

	p := &Provider{
		Status: Status{
			Enabled:     !disabled && effectiveEndpoint != "",
			ServiceName: serviceName,
			Endpoint:    effectiveEndpoint,
			Protocol:    "otlp/http",
		},
	}

	if !p.Status.Enabled {
		p.tracer = otel.Tracer(InstrumentationScope)
		p.initCounters(otel.Meter(InstrumentationScope))
		return p, nil
	}

	res, err := resource.New(ctx,
		resource.WithFromEnv(),
		resource.WithProcess(),
		resource.WithHost(),
		resource.WithAttributes(
			semconv.ServiceName(serviceName),
			semconv.ServiceVersion(cfg.Version),
			attribute.String("host.arch", runtime.GOARCH),
			attribute.String("os.type", runtime.GOOS),
		),
	)
	if err != nil {
		return nil, fmt.Errorf("create otel resource: %w", err)
	}

	traceOpts := buildTraceHTTPOpts(endpoint, cfg.Insecure)
	traceExp, err := otlptracehttp.New(ctx, traceOpts...)
	if err != nil {
		return nil, fmt.Errorf("create otlp trace exporter: %w", err)
	}
	tp := sdktrace.NewTracerProvider(
		sdktrace.WithResource(res),
		sdktrace.WithBatcher(traceExp),
	)
	otel.SetTracerProvider(tp)
	p.shutdownFns = append(p.shutdownFns, tp.Shutdown)

	metricOpts := buildMetricHTTPOpts(endpoint, cfg.Insecure)
	metricExp, err := otlpmetrichttp.New(ctx, metricOpts...)
	if err != nil {
		_ = tp.Shutdown(ctx)
		return nil, fmt.Errorf("create otlp metric exporter: %w", err)
	}
	mp := sdkmetric.NewMeterProvider(
		sdkmetric.WithResource(res),
		sdkmetric.WithReader(sdkmetric.NewPeriodicReader(metricExp, sdkmetric.WithInterval(30*time.Second))),
	)
	otel.SetMeterProvider(mp)
	p.shutdownFns = append(p.shutdownFns, mp.Shutdown)

	p.tracer = otel.Tracer(InstrumentationScope)
	p.initCounters(otel.Meter(InstrumentationScope))
	return p, nil
}

func (p *Provider) initCounters(m metric.Meter) {
	p.EnrollCount, _ = m.Int64Counter("truster.agent.enrollments",
		metric.WithDescription("Total agent enrollment attempts"))
	p.ReportCount, _ = m.Int64Counter("truster.agent.reports",
		metric.WithDescription("Total agent compliance reports received"))
	p.SignCount, _ = m.Int64Counter("truster.manifest.signatures",
		metric.WithDescription("Total Ed25519 manifest signing operations"))
	p.AuthCount, _ = m.Int64Counter("truster.auth.events",
		metric.WithDescription("Total admin authentication events"))
	p.CertChanges, _ = m.Int64Counter("truster.certificates.changes",
		metric.WithDescription("Total certificate lifecycle changes"))
}

// RegisterFleetGauges attaches live observable gauges backed by Truster's dashboard summary.
func (p *Provider) RegisterFleetGauges(summaryFn func() (*model.DashboardSummary, error)) error {
	m := otel.Meter(InstrumentationScope)
	endpointsGauge, err := m.Int64ObservableGauge("truster.endpoints.count",
		metric.WithDescription("Current number of endpoints grouped by compliance status"))
	if err != nil {
		return err
	}
	certsGauge, err := m.Int64ObservableGauge("truster.certificates.count",
		metric.WithDescription("Current number of certificates grouped by lifecycle state"))
	if err != nil {
		return err
	}
	manifestGauge, err := m.Int64ObservableGauge("truster.manifest.version",
		metric.WithDescription("Current desired-state certificate manifest revision"))
	if err != nil {
		return err
	}

	_, err = m.RegisterCallback(func(_ context.Context, o metric.Observer) error {
		sum, err := summaryFn()
		if err != nil || sum == nil {
			return nil
		}
		o.ObserveInt64(endpointsGauge, int64(sum.SyncedEndpoints), metric.WithAttributes(attribute.String("status", "synced")))
		o.ObserveInt64(endpointsGauge, int64(sum.DriftedEndpoints), metric.WithAttributes(attribute.String("status", "drifted")))
		o.ObserveInt64(endpointsGauge, int64(sum.ErrorEndpoints), metric.WithAttributes(attribute.String("status", "error")))
		o.ObserveInt64(endpointsGauge, int64(sum.OfflineEndpoints), metric.WithAttributes(attribute.String("status", "offline")))
		o.ObserveInt64(endpointsGauge, int64(sum.PendingEndpoints), metric.WithAttributes(attribute.String("status", "pending_enrollment")))

		o.ObserveInt64(certsGauge, int64(sum.ActiveCertificates), metric.WithAttributes(attribute.String("state", "active")))
		o.ObserveInt64(certsGauge, int64(sum.TotalCertificates-sum.ActiveCertificates), metric.WithAttributes(attribute.String("state", "disabled")))
		o.ObserveInt64(certsGauge, int64(sum.ExpiringSoonCerts), metric.WithAttributes(attribute.String("state", "expiring_soon")))
		o.ObserveInt64(certsGauge, int64(sum.ExpiredCertificates), metric.WithAttributes(attribute.String("state", "expired")))

		o.ObserveInt64(manifestGauge, sum.ManifestVersion)
		return nil
	}, endpointsGauge, certsGauge, manifestGauge)
	return err
}

// Tracer returns the package tracer.
func (p *Provider) Tracer() trace.Tracer {
	if p == nil || p.tracer == nil {
		return otel.Tracer(InstrumentationScope)
	}
	return p.tracer
}

// WrapHTTPHandler instruments an HTTP handler with OTel tracing and HTTP metrics.
// Long-lived SSE streams (/api/v1/events) are excluded to avoid skewing latency histograms.
func WrapHTTPHandler(handler http.Handler) http.Handler {
	return otelhttp.NewHandler(handler, "truster-http",
		otelhttp.WithFilter(func(r *http.Request) bool {
			return r.URL.Path != "/api/v1/events"
		}),
		otelhttp.WithSpanNameFormatter(func(_ string, r *http.Request) string {
			return r.Method + " " + r.URL.Path
		}),
	)
}

// WrapHTTPTransport wraps an http.RoundTripper to propagate W3C traceparent headers.
func WrapHTTPTransport(rt http.RoundTripper) http.RoundTripper {
	return otelhttp.NewTransport(rt)
}

// Shutdown flushes pending spans and metrics cleanly.
func (p *Provider) Shutdown(ctx context.Context) error {
	if p == nil {
		return nil
	}
	var firstErr error
	for _, fn := range p.shutdownFns {
		if err := fn(ctx); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func buildTraceHTTPOpts(endpoint string, insecure bool) []otlptracehttp.Option {
	var opts []otlptracehttp.Option
	if endpoint != "" {
		if strings.HasPrefix(endpoint, "http://") || strings.HasPrefix(endpoint, "https://") {
			opts = append(opts, otlptracehttp.WithEndpointURL(endpoint))
		} else {
			opts = append(opts, otlptracehttp.WithEndpoint(endpoint))
		}
	}
	if insecure || strings.HasPrefix(endpoint, "http://") {
		opts = append(opts, otlptracehttp.WithInsecure())
	}
	return opts
}

func buildMetricHTTPOpts(endpoint string, insecure bool) []otlpmetrichttp.Option {
	var opts []otlpmetrichttp.Option
	if endpoint != "" {
		if strings.HasPrefix(endpoint, "http://") || strings.HasPrefix(endpoint, "https://") {
			opts = append(opts, otlpmetrichttp.WithEndpointURL(endpoint))
		} else {
			opts = append(opts, otlpmetrichttp.WithEndpoint(endpoint))
		}
	}
	if insecure || strings.HasPrefix(endpoint, "http://") {
		opts = append(opts, otlpmetrichttp.WithInsecure())
	}
	return opts
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}
