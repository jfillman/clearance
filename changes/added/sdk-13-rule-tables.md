- Beta: rule tables in `clearance.kind/v1`. A kind's `rows` are rules written as a table (`when` with `type`, `op`,
  `fieldsUnder`, `attr` and `fact`; a `tier`, or a `raise` with a `floor`), compiled at load to the same CEL rules, so
  they run in the one evaluator. `clearance kinds fmt <pack>` prints a pack's rules back as rows where it can, and
  `clearance kinds explain <pack> --table` prints a kind's item type, op, tier and why (`terraform-plan` prints the
  Terraform baseline as rows). `rows` in `schemas/kind.schema.json` is additive.
- Experimental: mapping presets (`operations`, `diff`) for common dry-run output shapes; `describe.map` in a
  `clearance.gate/v1` config may be a preset (`{preset: operations, ...}`) instead of CEL members (additive in
  `schemas/gate.schema.json`). `clearance gate init --tool <name> --sample <file>` writes a `gate.yaml`, a kind pack
  with a starter table (every item type at tier 2) and one fixture per sample, which pass `kinds lint`, `gate test`
  and `gate hold --dry-run` as written.
