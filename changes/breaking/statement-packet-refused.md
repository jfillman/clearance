- **`POST /v1/statements` refuses a packet that the core's own chain does not give** (422, which names the part). It can concern a packet
  that an older release made: make it again with this release, publish it, and issue the statement over that one
  ([the upgrade note](docs/upgrade/notes-by-release.md#statement-packet-from-chain)).
