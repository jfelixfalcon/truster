package telemetry

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"go.opentelemetry.io/otel"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"truster/internal/model"
)

func TestInitDisabledAndGauges(t *testing.T) {
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")
	t.Setenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "")
	t.Setenv("OTEL_EXPORTER_OTLP_METRICS_ENDPOINT", "")

	p, err := Init(context.Background(), Config{
		ServiceName: "truster-test",
		Version:     "0.1.0",
	})
	if err != nil {
		t.Fatalf("Init disabled failed: %v", err)
	}
	defer p.Shutdown(context.Background())

	if p.Status.Enabled {
		t.Fatalf("expected OTel disabled when no endpoint configured")
	}
	if p.EnrollCount == nil || p.AuthCount == nil {
		t.Fatalf("expected counters initialized even in no-op mode")
	}
	if err := p.RegisterFleetGauges(func() (*model.DashboardSummary, error) {
		return &model.DashboardSummary{SyncedEndpoints: 3, ActiveCertificates: 2, ManifestVersion: 5}, nil
	}); err != nil {
		t.Fatalf("RegisterFleetGauges: %v", err)
	}
}

func TestWrapHTTPHandlerEmitsSpansAndSkipsSSE(t *testing.T) {
	sr := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(sr))
	prev := otel.GetTracerProvider()
	otel.SetTracerProvider(tp)
	defer func() {
		otel.SetTracerProvider(prev)
		_ = tp.Shutdown(context.Background())
	}()

	h := WrapHTTPHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/health", nil))

	recSSE := httptest.NewRecorder()
	h.ServeHTTP(recSSE, httptest.NewRequest(http.MethodGet, "/api/v1/events", nil))

	spans := sr.Ended()
	if len(spans) != 1 {
		t.Fatalf("expected exactly 1 span (health traced, SSE skipped), got %d", len(spans))
	}
	if spans[0].Name() != "GET /api/v1/health" {
		t.Fatalf("unexpected span name: %s", spans[0].Name())
	}
}
