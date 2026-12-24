- The contract documents' `info.version` follows the [version policy](docs/consumers.md#version-policy): an additive
  change bumps the minor revision. `clearance-core.json` is now 1.1.0 (the Python client's `CONTRACT_VERSION` with
  it) and `clearance-api.json` 1.2.0, and CI refuses a contract change that lacks the revision bump it needs.
