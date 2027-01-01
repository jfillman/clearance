- `clearance verify` checks that a packet is complete: every record from the first to the last of the window, a coverage statement for
  each observed scope, and `window_verified`. A difference fails (exit 1). The report says how many records the chain has before and
  after those of the period. A packet as `clearance packet` wrote it passes ([what is checked](docs/verify.md#what-it-checks)).
