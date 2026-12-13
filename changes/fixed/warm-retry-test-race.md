- The test that a failed statement-index warm is retried in the background and the page recovers no longer races the
  background refresh: it breaks the store with the refresh loop paused, so no read already under way can warm the index behind
  it, waits until the broken store has refused a read instead of a fixed 2.5 s sleep, and gives recovery 60 s instead of 12 s.
  Test-only; no behaviour change.
