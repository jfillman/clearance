- `clearance-extauthz` bounds the calls one pod holds at once, over all connections: chart value
  `extauthz.maxCallsInFlight` (`CLEARANCE_EXTAUTHZ_MAX_CALLS`), default 16. A call over the bound is refused with gRPC
  `RESOURCE_EXHAUSTED`, which the gateway takes as a deny, and logged; nothing is recorded. Before this, only each
  connection was bounded (16 streams), so a pod could hold more than 16 calls at once: if the log shows refusals under
  ordinary load, raise the value and the memory limit together.
- `clearance-extauthz` now takes at most 128 connections a pod, and closes a connection after 256 calls refused on it
  with no short `grpc-timeout`. It closes a connection that has not finished its handshake after 10 seconds (was 120),
  and one with no call in flight for 5 minutes (was never). gRPC metadata is limited to 16 KiB (was 16 MiB).
- `clearance-extauthz` denies a tool or model call whose body is not valid UTF-8, with the reason `body-not-utf8`
  (possible only with a gateway that sends `raw_body`).
