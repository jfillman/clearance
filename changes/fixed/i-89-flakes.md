- Test and CI flakes: `tools/fuzz-all.sh` no longer fails a fuzz target whose run ends on `-fuzztime` with only the
  Go fuzzer's own "context deadline exceeded" (a race in the fuzz coordinator at the end of a time-limited run; a
  saved input or any other failure still fails the job); the plugin's outage-at-the-boundary test reads the render's
  deadline and starts the core call at it instead of racing a render against its deadline; the per-event latency bound
  is checked without the race detector, in its own CI step that must pass; and the admission-policy harness waits up
  to 180 s for the API server, starts it once more on failure and prints the tail of its logs.
