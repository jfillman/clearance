- **Experimental:** the evidence packet says what a gate's readback checked, value by value: checked, different, present
  only, or not checked and why ([docs/packet.md](docs/packet.md#what-the-readback-checked)). `clearance gate report` and
  `clearance gate run` record it as `deploy.readback`, a new kind of `POST /v1/records` (evidence schema revision 17), with the
  names of the fields and whether each matched, never a value or a digest. `Runner.Readback` in `sdk/gate` does the same for
  a gate of your own. Upgrade the core before the gates, and before you add `deploy.readback` to a provider's `kinds`: an older core
  refuses the record, which the gate reports as a warning, and does not start with a kind it does not know.
