- The Map (`GET /v1/map`) no longer leaves out a runtime decision at the start of its window. A decision's `ts` is the
  caller's `context.now`, which may be ahead of the core's clock by `CLEARANCE_MAX_CLOCK_SKEW` (default 5 minutes), so
  one written just before the window with a `ts` inside it was not counted.
