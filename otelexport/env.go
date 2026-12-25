package main

import (
	"log/slog"
	"strings"
)

// honoured are the OTEL_* variables that have an effect here (docs/core/otel.md). The SDK and the OTLP exporter read
// others which this program overrides or has no use for.
var honoured = map[string]bool{
	"OTEL_EXPORTER_OTLP_ENDPOINT":            true,
	"OTEL_EXPORTER_OTLP_HEADERS":             true,
	"OTEL_EXPORTER_OTLP_TRACES_HEADERS":      true,
	"OTEL_EXPORTER_OTLP_CERTIFICATE":         true,
	"OTEL_EXPORTER_OTLP_COMPRESSION":         true,
	"OTEL_EXPORTER_OTLP_TRACES_COMPRESSION":  true,
	"OTEL_EXPORTER_OTLP_PROTOCOL":            true,
	"OTEL_EXPORTER_OTLP_TRACES_PROTOCOL":     true,
	"OTEL_RESOURCE_ATTRIBUTES":               true,
	"OTEL_ATTRIBUTE_COUNT_LIMIT":             true,
	"OTEL_ATTRIBUTE_VALUE_LENGTH_LIMIT":      true,
	"OTEL_SPAN_ATTRIBUTE_COUNT_LIMIT":        true,
	"OTEL_SPAN_ATTRIBUTE_VALUE_LENGTH_LIMIT": true,
}

// warnIgnored names each OTEL_* variable of environ that is set and has no effect. A value is never logged.
func warnIgnored(log *slog.Logger, environ []string) {
	for _, kv := range environ {
		name, value, _ := strings.Cut(kv, "=")
		if strings.HasPrefix(name, "OTEL_") && strings.TrimSpace(value) != "" && !honoured[name] {
			log.Warn("an OpenTelemetry variable is set and has no effect here", "variable", name)
		}
	}
}
