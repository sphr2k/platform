// Package telemetry sends the logs and metrics of Forge to an OpenTelemetry endpoint.
package telemetry

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"go.opentelemetry.io/contrib/bridges/otelslog"
	"go.opentelemetry.io/contrib/instrumentation/runtime"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlplog/otlploghttp"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetrichttp"
	"go.opentelemetry.io/otel/sdk/log"
	"go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/resource"
)

// outage is how long the SDK repeats the delivery of a batch of logs. Its default of one minute would lose audit
// events in a short outage.
const outage = 15 * time.Minute

// Start reads the endpoint, its headers and the service name from the standard OTEL_* variables. It returns the
// handler for the logs and a function that delivers the rest before the process ends. A failed delivery goes to
// local, which must not write to the returned handler.
func Start(ctx context.Context, version string, local *slog.Logger) (slog.Handler, func(context.Context), error) {
	report := func(err error) { local.Error("telemetry delivery failed", "error", err) }
	otel.SetErrorHandler(otel.ErrorHandlerFunc(report))
	about, err := resource.Merge(resource.Default(), resource.NewSchemaless(attribute.String("service.version", version)))
	if err != nil {
		return nil, nil, err
	}
	logExporter, err := otlploghttp.New(ctx, otlploghttp.WithRetry(otlploghttp.RetryConfig{
		Enabled: true, InitialInterval: time.Second, MaxInterval: time.Minute, MaxElapsedTime: outage,
	}))
	if err != nil {
		return nil, nil, err
	}
	metricExporter, err := otlpmetrichttp.New(ctx)
	if err != nil {
		return nil, nil, err
	}
	logs := log.NewLoggerProvider(log.WithResource(about),
		log.WithProcessor(log.NewBatchProcessor(logExporter, log.WithExportTimeout(outage))))
	metrics := metric.NewMeterProvider(metric.WithResource(about), metric.WithReader(metric.NewPeriodicReader(metricExporter)))
	otel.SetMeterProvider(metrics)
	stop := func(ctx context.Context) {
		if err := errors.Join(logs.Shutdown(ctx), metrics.Shutdown(ctx)); err != nil {
			report(err)
		}
	}
	return otelslog.NewHandler("forge", otelslog.WithLoggerProvider(logs)), stop, runtime.Start()
}
