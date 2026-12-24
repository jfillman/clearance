- **Trace and business correlation on runtime records (evidence revision 12, beta).** A decision, native or foreign, now
  records the claimed `trace_id` and `span_id` from the request's W3C `traceparent` header and answers with `trace_id`.
  With `core.correlation.businessKey` (`CLEARANCE_CORRELATION_BUSINESS_KEY`, unset by default) it also records the
  claimed `business_ref` from that one `baggage` key: a SHA-256 of the value, or the value itself when the calling
  provider has `intent_capture: full`. A malformed header is ignored and logged, never an error. No rule, control
  assertion or gate input reads these fields. `GET /v1/evidence?trace=<id>` and `clearance evidence --trace <id>` find
  the records of a trace; a partial index on `trace_id` is built in the background with the others. No new evidence
  field: revision 12 (GW-2, OC-1) already declares all three.
