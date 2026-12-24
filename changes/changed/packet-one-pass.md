- `clearance packet` no longer holds the chain in memory. It reads the source once and puts the records from the window's
  start on in a temporary file, so the job needs disk in `$TMPDIR` for about their size (in a pod, an `emptyDir`). The
  packet is written in a hidden directory beside `--out` and renamed when it is whole: a job that fails or is told to end
  leaves nothing, and a hangup (`SIGHUP`) now ends it that way too, unless it is ignored (`nohup`). The packet's bytes,
  the flags and what is refused are unchanged; the wording of a chain error from `--file` differs
  ([docs/packet.md](docs/packet.md#memory-and-disk)).
