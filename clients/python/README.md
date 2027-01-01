# clearance-core-client

The Python client of the Clearance core's HTTP API (`contract/clearance-core.json`). Built and deployed: the Autopilot
gateway calls the core through it (R-3). Standard library only (no runtime dependencies), Python 3.11+.

```python
from clearance_client import CoreClient, CoreUnavailable, CoreRequestError, EvaluationRequest

core = CoreClient(
    "http://clearance-core.clearance-system:8080",
    token_file="/var/run/secrets/tokens/clearance",  # re-read on every request (projected SA token)
    provider="autopilot-gateway",
)
try:
    res = core.evaluate(EvaluationRequest.from_dict(request))  # or a plain dict
except CoreUnavailable:
    ...  # the outage policy: fail closed, fast
if res.decision:
    ...  # apply res.context.spend, act, then:
    core.outcome(res.decision_id, {"result": "ok"})
else:
    ...  # a deny: res.context.rule, .message, .hint

core.record("session.open", {"session": "s-1", "task_id": "t-1", "principal": "user:alice",
                             "agent": "coding-agent", "result": "opened"})
```

`AsyncCoreClient(...)` has the same methods as coroutines (each runs in a worker thread, so the event loop never
blocks on the core). Methods: `evaluate`, `outcome`, `record`, `publish_definitions`, `publish_targets`, `register_change`, `register_change_with_token`,
`clear_change`, `deny_change`, `verify_provenance`, `healthz`, `readyz`; property `breaker_state` (`closed`, `open`,
`half-open`). `publish_definitions(pins, rejected)` replaces the core's cluster-pinned agent definitions with the
provider's whole set (`PUT /v1/definitions`, a provider registered with `definitions: true`); a whole set can be
large, so a caller may give it a client with a longer `timeout` than the decision path's.
`publish_targets(source, targets)` replaces the declared targets of one source (the Map's registry,
`PUT /v1/targets/{source}`, a provider registered with `targets` naming it); `[]` withdraws them.

## Errors

A deny is a result (`decision` False), never an exception. Every exception is a `ClearanceClientError`:

| Exception | When | Breaker |
|---|---|---|
| `CoreUnavailable` (`reason`: `breaker_open`, `connection`, `timeout`, `server_error`; `status`, `attempts`) | the breaker is open, the connection failed, an attempt timed out, or a 5xx after the retry | counts |
| `CoreRequestError` (`status`, `message`, `rule`, `hint`) | a 4xx: the request is wrong or not allowed | resets (the core answered) |
| `BadResponse` | an answer that does not fit the contract (a missing required field, a wrong JSON type; with `strict_responses`, an unknown field), an unexpected status, an oversized body | resets |
| `TokenUnavailable` | the token could not be read; nothing was sent | unchanged |

## Outage policy

The defaults are the policy decided on 2026-11-02 (spec R-3); every one is a `CoreClient` argument:

| Argument | Default | Meaning |
|---|---|---|
| `timeout` | `0.25` | seconds per attempt, connect to last byte |
| `retries` | `1` | retries of a retryable failure, at once |
| `breaker_threshold` | `5` | consecutive unavailable calls that open the breaker (`0`: no breaker) |
| `breaker_cooldown` | `5.0` | seconds an open breaker fails calls fast before one probe goes through |
| `max_response_bytes` | 4 MiB | answer body cap |
| `strict_responses` | `False` | refuse an answer with a field this client does not know (`BadResponse`); by default unknown fields are ignored, so a newer core's added fields do not break the client |
| `allow_unknown_fields` | `False` | deprecated and ignored; still accepted so existing code keeps working |

What is retried depends on whether the call is safe to repeat. `evaluate`, `publish_definitions` and `publish_targets` (the same set
again records nothing), `register_change`, `verify_provenance` and the probes: any connection failure, timeout, 502, 503 or 504. `outcome`, `record`,
`clear_change`, `deny_change`: only a failed connect (nothing was sent) or a 503 (the core did not record), so a
record is never written twice and an outcome that did land is not turned into a 409. A 500 is never retried.
`healthz` and `readyz` bypass the breaker. A half-open breaker lets exactly one probe through; its success closes
the breaker, its failure opens it for another cooldown.

## Verifying clearance tokens (optional extra)

`verify_token` checks a clearance token the way `sdk/gate`'s `VerifyToken` does. It needs `cryptography`, an optional
extra; the base install stays dependency-free, and calling `verify_token` or setting a pin without it raises
`VerifyUnavailable` (an `ImportError`) naming the install line:

```sh
pip install "clearance-core-client[verify]"   # or: pip install cryptography
```

```python
core = CoreClient(
    "http://clearance-core.clearance-system:8080",
    trusted_key_file="/etc/clearance/core-key.pem",   # PEM or JWKS; or trusted_thumbprints=["<RFC 7638 thumbprint>"]
    require_token=True,
)
claims = core.verify_token(change_id, token_view, expect={
    "issuer": "https://clearance.example.com", "kind": "manifest-tree", "root": tree_root,   # required
    "commit": sha, "scope": "cluster", "environment": "prod", "app": "web",                 # checked when given
})   # a dict of claims, or TokenVerificationError (.reason)
```

For a pushed merge commit whose manifest tree was cleared on its pull request, leave `commit` out: the token names the
pull request's head.

It checks the DSSE signature (ES256, P-256), the issuer, expiry (30 s of clock leeway), the change id, the nonce the
core served with the token (`token_view.nonce`), and the subject's kind and root (`manifest-tree`: `tree_root`;
`terraform-plan`: `plan_digest`). Every doubt is a `TokenVerificationError` whose `reason` is one of `missing`,
`malformed`, `unknown_key`, `unpinned_key`, `signature`, `expired`, `not_yet_valid`, `issuer`, `replay`, `mismatch`,
`keys`: do not act on the change.

**Pins** (`trusted_key_file`, `trusted_thumbprints`; the same meaning as the gates' `--trusted-key-file` and
`--trusted-key-thumbprint`). Without a pin the keys the core serves at `/v1/keys` are trusted, so a substituted core can
serve its own key and a token signed by it. With a pin, a token verifies only against a pinned key: a key from the file
is used directly, and a key that the core serves is used only when its recomputed RFC 7638 thumbprint is pinned. A token from
any other key is `unpinned_key`. A key of a kind that the client does not know is skipped, in the served set and, with a warning, in the
file. **`require_token`**: a missing token (`None`) is `missing`; without it `verify_token`
returns `None` for no token and the caller proceeds. Off by default (beta): a client with neither option behaves as before.
When `get_clearance` returns no token, compare the answer's `app`, `env`, `cluster` and `repo` with your own target before you
act on `cleared`, and stop if any differs.

The test vectors (a token of each kind, its key as PEM and JWKS, the expected claims and tampered copies, each with the
reason it is refused) are `schemas/vectors/token-v1.json`; `sdk/gate`'s `TestTokenVectors` and
`clients/python/tests/test_verify.py` verify the same file.

## Generated, and versioned with clearance

`src/clearance_client/_models.py` (dataclasses for every schema in the contract, the operation table) and
`_version.py` are generated by `go run ./tools/pyclient` from the module root; never edit them. The Go test
`tools/pyclient` fails when they are stale, so a change to the core's types or routes carries the regenerated
client in the same PR. Answers are decoded tolerantly: a field this client does not know is ignored (`strict_responses=True` makes it
`BadResponse`). A missing required field, a wrong JSON type and data after the JSON value are `BadResponse` in both modes.
The client's tests against a real core construct `CoreClient(strict_responses=True)`, and the corpus tests decode with the strict default, so a field added to the contract without a client update fails CI.

The version is the clearance release: the generator reads the repo's root `VERSION` file (`internal/release`),
which is the version the `vX.Y.Z` tag names (the release workflow checks the two agree). The version bump PR edits
`VERSION` and runs the generator.

## Tests and the release

```sh
cd clients/python && pip install -e '.[test]' && pytest -q   # '.[test]' includes the verify extra
```

The tests run a real core: they `go build ./cmd/clearance` (or use `CLEARANCE_BIN`) and start
`clearance core --memory --insecure-dev-auth` on a free port. CI: the `python-client` job in
`.github/workflows/go.yaml`, which also builds the wheel.

The release workflow (`.github/workflows/release.yaml`) builds this wheel and sdist on each `vX.Y.Z` tag
(`python -m build clients/python`), checks that the wheel is `clearance_core_client-X.Y.Z-py3-none-any.whl`, and
attaches both, with `SHA256SUMS`, to the GitHub Release. It is the only Python the release ships (from v0.30.0; the
`clearance` package before it is gone). Autopilot pins it by the same tag, as a git URL with
`#subdirectory=clients/python`, or
`clearance-core-client @ https://github.com/jfillman/clearance/releases/download/vX.Y.Z/clearance_core_client-X.Y.Z-py3-none-any.whl`.
