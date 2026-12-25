- Golden vectors for the `tree/1` and `plan/1` root functions (beta), in `schemas/vectors/tree-v1.json` and
  `plan-v1.json`. The conformance suite runs them through a gate that declares `rootFns` and serves
  `POST /conformance/v1/root` (assertion `gate.root-vectors`, L1); `gatetest.Options.Roots` does the same from
  `go test`. A gate that declares neither passes as before, unchecked
  ([provider-protocol.md](docs/provider-protocol.md#gate-sdk-4)).
