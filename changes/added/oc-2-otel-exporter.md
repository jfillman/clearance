- **The OpenTelemetry exporter, `clearance-otel` (beta, new public surface).** An optional image, built from its own Go
  module (`otelexport/`) so the core takes no OpenTelemetry SDK or OTLP dependency, that reads clearance-api's record
  stream and sends a span for each runtime decision over OTLP/HTTP, with attributes built from an allowlist (the
  `clearance.*` names and the GenAI conventions' operation, tool and agent names; never `reason`, `intent`,
  `business_ref`, `principal` or arguments). The chart deploys it with `otelExport.enabled` (default `false`), which
  adds its service account to `CLEARANCE_API_RECORD_READERS`: **it can read every evidence record**, which names people and
  what they did, and no clearance token, change or anything else. Names over 256 bytes are cut, and
  a record the receiver refuses with 400 or 413, while it accepts others, is skipped, logged by its seq and counted.
  [docs/core/otel.md](docs/core/otel.md).
