- `clearance-extauthz` bounds the calls one pod holds at once, over all connections: chart value
  `extauthz.maxCallsInFlight` (`CLEARANCE_EXTAUTHZ_MAX_CALLS`), default 16. A call over the bound is refused with gRPC
  `RESOURCE_EXHAUSTED`, which the gateway takes as a deny, and logged; nothing is recorded. Before this, only each
  connection was bounded (16 streams), so a pod could hold more than 16 calls at once: if the log shows refusals under
  ordinary load, raise the value and the memory limit together.
- `clearance-extauthz` refuses a call's gRPC metadata over 16 KiB (was 16 MiB), and reads a body that is not valid
  UTF-8 (possible only with a gateway that sends `raw_body`) as one it cannot parse: the core refuses it.
