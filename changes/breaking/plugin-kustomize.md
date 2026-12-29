- The Argo CD plugin image has kustomize 5.8.3 (before: 5.8.1), the version of Argo CD 3.4.19, 3.5.13 and 3.6.7, and Helm 4.3.3
  (before: 4.2.1), which fixes [seven published Helm vulnerabilities](https://helm.sh/blog/security-release-v4.3.3-v3.22.2/). Two
  rare kinds of Application render differently and need a new clearance:
  - with kustomize, a `secretGenerator` with `behavior: merge` that merges into a Secret with `stringData`: the Secret now keeps
    those keys;
  - with Helm, an object whose last text ends in blank lines (`|+`), when another object follows it in the same template file: the
    text now keeps those blank lines.

  A chart whose `values.schema.json` points to a file or an address outside itself does not render. **Before the upgrade:** look
  for the two cases as the [upgrade note](docs/upgrade/notes-by-release.md#plugin-kustomize) says, and plan the clearance. If you
  did not, the Application's next sync is held for a clearance after the upgrade, and what runs stays as it is.
- The plugin's git uses a bare repository only when a command names it (`safe.bareRepository=explicit`), as Argo CD's own
  git does since these versions. There is nothing to do.
