---
summary: "How to check the keyless Sigstore signatures on Clearance's images and charts online, offline from release assets, and from a registry mirror."
brief: >-
  Every image and chart in a release is signed keyless by the release workflow at its tag, with the GitHub
  Actions OIDC issuer; no long-lived release key exists. For clusters with no internet route, each release
  attaches a signed manifest of every image and chart by digest, a Sigstore bundle for each image index and the
  Sigstore trusted root. The manifest is signed once, so verifying it proves every digest in it was named by the
  release workflow; each image is then matched to the manifest by digest, which works against a registry or a
  mirror without Sigstore. The page gives the online cosign verify command, the offline procedure and how to
  fill and check a mirror. The live mirror install is still owed.
audience: [operate, audit]
depth: 2
component: trust
---

# Verifying Clearance's images, offline and from a mirror

<figure class="clr-diagram" markdown>
![Trust and signing: four things are signed and each is checked by someone other than its signer](visuals/trust.svg)
<figcaption>Images and charts are signed keyless by the release workflow; this page checks those signatures.</figcaption>
<details class="clr-diagram-text"><summary>The diagram in words</summary>
Four things are signed, each checked by someone other than its signer. Images and charts are signed in the release workflow with Sigstore keyless signing, under the workflow GitHub identity, and you verify them with cosign, or offline with the release trusted_root.json and the signed images manifest by digest. The core signs the token and grant feed, the change attestations, and ledger checkpoints a witness countersigns.
</details>
</figure>

Status: Built (OpenShift and KServe support). The release-side files are produced by the release workflow and are checked
once a release carries them; the live mirror install is owed (see the end).

Every image and chart a release publishes is signed keyless: the signing identity is the release workflow
(`https://github.com/jfillman/clearance/.github/workflows/release.yaml@refs/tags/vX.Y.Z`) and the issuer is
`https://token.actions.githubusercontent.com`. No long-lived release key exists. For a cluster with no route to the public
internet, each release also attaches the material that checks those signatures with no network.

## What a release attaches

| Asset | What it is |
|---|---|
| `clearance-vX.Y.Z-images.json` | Every image and Helm chart of the release by digest (`name`, `repository`, `digest`, `reference`). A mirror is filled from this one file. |
| `clearance-vX.Y.Z-images.json.sigstore.json` | The Sigstore bundle of that file's signature: the certificate, the signature and the transparency-log proof. |
| `<image>-vX.Y.Z.sigstore.json` | The Sigstore bundle cosign wrote when it signed that image's index (one per image). |
| `trusted_root.json` | The Sigstore trusted root the signatures verify against (the certificate authority, log and timestamp keys), as `cosign trusted-root create` writes it. |

The manifest is signed, so verifying it once proves that every digest in it was named by the release workflow; each image
is then matched to the manifest by digest, which is checked wherever the image is (a registry or a mirror) without Sigstore.

## Online

```sh
cosign verify ghcr.io/jfillman/clearance:vX.Y.Z \
  --certificate-identity https://github.com/jfillman/clearance/.github/workflows/release.yaml@refs/tags/vX.Y.Z \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

## Offline

Download the four kinds of asset above on a machine with a network, carry them across, and verify with no network. This
needs no new key and no call to Rekor, Fulcio or the TUF root:

```sh
V=vX.Y.Z
cosign verify-blob \
  --bundle clearance-$V-images.json.sigstore.json \
  --trusted-root trusted_root.json \
  --certificate-identity https://github.com/jfillman/clearance/.github/workflows/release.yaml@refs/tags/$V \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  clearance-$V-images.json
```

`Verified OK` means the file is the one the release workflow signed. The release workflow runs this exact command with the
network namespace switched off before it publishes the Release. Then compare each image's digest on your registry with the
file; a mismatch is a refusal:

```sh
jq -r '.images[] | "\(.name) \(.digest)"' clearance-$V-images.json | while read -r name digest; do
  have=$(skopeo inspect --raw docker://mirror.example:5000/jfillman/$name:$V | sha256sum | cut -d' ' -f1)
  [ "sha256:$have" = "$digest" ] || { echo "MISMATCH $name"; exit 1; }
done
```

(`crane digest` or `docker buildx imagetools inspect` do the same.) The trusted root is a point in time: it carries the
keys in use when the release was cut. A newer release ships a newer root; keep the root that came with the release you verify.

## From a mirror

1. Copy every image of the manifest to your registry by digest, keeping the repository path:
   `skopeo copy --all docker://ghcr.io/jfillman/<name>@<digest> docker://mirror.example:5000/jfillman/<name>:vX.Y.Z`.
   Copy the Helm charts the same way, or pull them with `helm pull oci://...` and push them.
2. Verify the manifest (above) and each digest on the mirror.
3. Install with one registry value. In every chart, `global.imageRegistry` replaces the registry part of every image the chart
   renders, and `global.imagePullSecrets` is added to the chart's `imagePullSecrets`:

```yaml
global:
  imageRegistry: mirror.example:5000
  imagePullSecrets: [{name: mirror-pull}]
```

   An image's own `repository`, when set, is used as written and wins over the global value. The Argo CD agent chart's
   `helm status` notes print the plugin sidecar image and the `CLEARANCE_WAIT_IMAGE` to give Argo CD's repo-server, with the
   registry applied; `waitJob.image` and `waitJob.previousImage`, when set, have their registry replaced too, so the admission
   policy pins the mirror's reference.

   **The plugin sidecar is not part of a chart, so `global.imageRegistry` does not reach it.** The example files for Argo CD, OpenShift
   GitOps and the Argo CD Operator name `ghcr.io` twice: in the sidecar's `image` and in `CLEARANCE_WAIT_IMAGE`. Change both by hand, to the two
   references that the agent chart's notes print (`helm get notes <release>`). `CLEARANCE_WAIT_IMAGE` must be the same reference as
   `waitJob.image`; otherwise the admission policy does not know the wait Job. CloudNativePG's `cnpg.imageName` is a Postgres image, not one of Clearance's: set it
   yourself.

### OpenShift: an ImageDigestMirrorSet

Instead of (or as well as) `global.imageRegistry`, OpenShift can redirect pulls of `ghcr.io/jfillman` to the mirror for the
whole cluster. It works on digest references, which is why the release lists digests:

```yaml
apiVersion: config.openshift.io/v1
kind: ImageDigestMirrorSet
metadata:
  name: clearance
spec:
  imageDigestMirrors:
    - source: ghcr.io/jfillman
      mirrors: [mirror.example:5000/jfillman]
      mirrorSourceRegistryPolicy: NeverContactSource   # the cluster has no egress to ghcr.io
```

Pin the charts' images by digest (`image.digest`, and the `digest` of the other images) so the mirror set applies; tag-only
references need an `ImageTagMirrorSet`. Applying a mirror set restarts nodes' container runtime configuration, which is a
cluster configuration change the gate itself treats as tier 3.

## Licence texts in the images

Every image has a directory `/licenses` with the licence texts of what is in it. Releases up to 0.77.0 do not have it.

| In `/licenses` | What it is |
|---|---|
| `LICENSE`, `NOTICE` | Clearance's own: Apache License 2.0. |
| `modules/<path>@<version>/` | The licence, notice and patent files of each Go module that is linked into the image's programs. |
| `go/<version>/` | The Go standard library's. |
| `clearance/<directory>/` | Other people's code that is kept in Clearance's repository. |
| `web-ui/THIRD-PARTY-LICENSES.txt` | Only in the `clearance` image: the licences of the JavaScript libraries in its web UI, React among them. |

The texts are taken at build time from the module versions the build uses, and the build fails when a module has none. The
`clearance-cmp` image also carries Helm and kustomize: their modules are listed the same way. What an image's base brings
(distroless Debian, or Red Hat UBI 9 for `clearance-cmp`) is not in this directory; the base image states its own terms.

The images have no shell, so copy the directory out:

```sh
id=$(docker create ghcr.io/jfillman/clearance:vX.Y.Z)
docker cp "$id":/licenses ./clearance-licenses
docker rm "$id"
```

The label `org.opencontainers.image.licenses` is `Apache-2.0`: the licence of Clearance's own program, not of everything
in the image. In `clearance-cmp`, `com.redhat.license_terms` names the terms of its base.

## Owed live checks

- A release cut with this workflow: the offline verification output on a machine with networking off.
- An install from a local mirror registry with egress to ghcr.io blocked, on a test cluster, comes up Running.
