- **Proposer kind `system` (CF-21; additive, a new value in the public contract).** A change a Clearance component
  registers on its own, with no person or agent behind it that Clearance can name, now records `proposerKind: system`
  (`proposer_kind` on the change, in the token's and the attestation's `provenance`, and as the GRC push's `origin`). The
  classifier treats it exactly as `person`: same tier, reasons and decision. The request parser and the change-request
  schema accept it; any other unknown kind is still refused. The Go and Python clients already carry the kind as a plain
  string, so older clients accept it too; code that switches on the kind should treat `system` as `person`
  (`docs/gate.md`, "Proposer kinds"; `docs/consumers.md`). `clearance register` and `clearance terraform` accept it in
  `--proposer-kind`, as they accept every kind the core does.
