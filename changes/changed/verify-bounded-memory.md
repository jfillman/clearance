- `clearance verify` and `clearance-verify` no longer hold a packet's records and proofs in memory. They read them one at a
  time. Measured, a record of about 1 KB now takes about 0.2 KB of memory instead of about 6 KB, and a packet of 100,000 such
  records takes 22 MiB. What is checked, the report and the exit codes are unchanged. A file over 1 GiB is still refused, and
  `clearance packet` now prints a warning on stderr when it writes one
  ([docs/verify.md](docs/verify.md#memory-and-file-size)).
