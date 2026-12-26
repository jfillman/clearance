# Clearance register (GitHub Action)

Registers what a workflow is about to deploy with Clearance's deployment gate, so the Clearance GitHub App, installed
as a **deployment protection rule** on the environment, can answer the deploy job
([docs/provenance-app.md](../docs/provenance-app.md), phases 2a and 2b).

```yaml
jobs:
  register:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      id-token: write          # Clearance accepts this workflow's OIDC token, for this repository only
    steps:
      - uses: actions/checkout@v4
        with: { fetch-depth: 2 }
      - run: mkdir -p /tmp/before /tmp/after && ./render.sh prod HEAD~1 > /tmp/before/all.yaml && ./render.sh prod HEAD > /tmp/after/all.yaml   # your renderer
      - uses: jfillman/clearance/register@v0.30.0
        with:
          url: https://clearance.example.com
          app: shop
          env: prod
          cluster: prod-eu
          before: /tmp/before
          after: /tmp/after
  deploy:
    needs: register
    environment: prod          # protected by the Clearance App
    runs-on: ubuntu-latest
    steps:
      - run: ./deploy.sh
```

- **Cleared** (tiers 0 and 1, by policy): the deploy job starts.
- **Holding** for people (tiers 2 and 3): `register` succeeds and the deploy job waits on the protection rule until
  they clear or deny the change.
- **Several changes for one commit and environment** (two applications, two clusters): the deploy job starts when all of them are
  cleared, and is rejected when one is denied or expires. Use one GitHub environment for each application to keep them apart.
- **Denied**, or refused (`DG-REPO`: a workflow registers changes for its own repository only): `register` fails.

Clearance must list the workflow as a verifier: its principal is `github:<sub>`, for example
`github:repo:acme/shop:ref:refs/heads/main`, so `CLEARANCE_VERIFIERS` takes `github:repo:acme/*`. The environment
name is matched lowercased, so `env` is the GitHub environment's name.

**How it runs.** The action builds the Go `clearance` binary from its own checkout, at the ref you pin
(`actions/setup-go` with the repo's `go.mod`, then `go build ./cmd/clearance`; a few seconds with the module cache),
puts it on `PATH` and runs `clearance register`. From v0.30.0 there is no Python: v0.29.0 and earlier installed the
Python package with pip. The inputs are unchanged. `args` passes further `clearance register` flags through; the Go
binary refuses `--paths-from-git`, which only the Python command had (paths are the files that differ between
`before` and `after`). Pin a tag: the binary is exactly that tag's code.

**Pinning the core's key** (Beta, off by default). `trusted-key-file` (a PEM public key or JWKS file),
`trusted-key-thumbprint` (RFC 7638 thumbprints, comma separated) and `require-token: true` make `register` check the
clearance token only of a change cleared at registration: signed by the pinned key, for this change and this tree. A token from
another key, or no token, fails the step (a pin implies `require-token`). A held change is decided later by the protection rule,
in the core. See [docs/gate/trust-model.md](../docs/gate/trust-model.md).

**What the change binds to.** `treeDigest` is the manifest-tree digest of `after`
([docs/gate.md](../docs/gate/subjects.md#the-manifest-tree-digest-built)), the same value Glidepath's `clearance-gate-` check
computes for the same render. `before` and `after` are directories; an `after` that is not a directory, or holds no
manifests, is a usage error (exit 2) rather than a change bound to an empty tree.

**GitLab CI.** The same `clearance register` runs from a `.gitlab-ci.yml` job with an `id_tokens` entry named
`CLEARANCE_ID_TOKEN`; Clearance must list the GitLab instance in `ciIssuers`. See
[docs/gate.md](../docs/gate.md#register-from-gitlab-ci) for the configuration and the job.
