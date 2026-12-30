#!/usr/bin/env python3
"""Checks, in rendered manifests of Argo CD, that the repo-server pod gives the clearance-cmp sidecar the helm and kustomize
of the Argo CD it runs (docs/install-argocd-plugin/settings.md, "Helm and kustomize from Argo CD"):

  - the init container copy-argocd-tools runs the repo-server's own image, whatever values set that image;
  - it has no rights it does not need, it is the only container that can write to the tools' volume, and it mounts nothing else;
  - the sidecar mounts that volume at the path that CLEARANCE_CMP_TOOLS_DIR names, and read-only wherever it mounts it.

Usage: python3 tools/cmp-tools-check.py RENDERED_FILE [IMAGE]    (IMAGE: the image both must have)
CI runs it on what the argo-cd chart and kustomize make of the documented installs (cmp-ha, cmp-conformance)."""
import sys

import yaml

INIT, SIDECAR, SETTING = "copy-argocd-tools", "clearance-cmp", "CLEARANCE_CMP_TOOLS_DIR"
REPO_SERVER = ("repo-server", "argocd-repo-server")  # the container's name in the chart, and in the plain manifests


def one(items, what):
    if len(items) != 1:
        raise ValueError("%d of %s, want 1" % (len(items), what))
    return items[0]


def need(ok, message):
    if not ok:
        raise ValueError(message)


def check(docs, image=None):
    """Returns the image of both containers; raises ValueError with what is wrong."""
    pod = one([d for d in docs if d and d["kind"] == "Deployment" and d["metadata"]["name"].endswith("repo-server")],
              "the repo-server's Deployment")["spec"]["template"]["spec"]
    inits, containers = pod.get("initContainers") or [], pod["containers"]
    init = one([c for c in inits if c["name"] == INIT], "the init container " + INIT)
    side = one([c for c in containers if c["name"] == SIDECAR], "the container " + SIDECAR)
    server = one([c for c in containers if c["name"] in REPO_SERVER], "the repo-server container")

    need(init["image"] == server["image"], "%s runs %s, the repo-server %s" % (INIT, init["image"], server["image"]))
    need(image is None or init["image"] == image, "%s runs %s, want %s" % (INIT, init["image"], image))
    need(init.get("imagePullPolicy") in (None, server.get("imagePullPolicy")), INIT + " has another imagePullPolicy")

    sc = init.get("securityContext") or {}
    need(sc.get("runAsNonRoot") is True and sc.get("readOnlyRootFilesystem") is True and sc.get("allowPrivilegeEscalation") is False
         and sc.get("capabilities") == {"drop": ["ALL"]} and not sc.get("privileged"), "%s has too many rights: %s" % (INIT, sc))
    resources = init.get("resources") or {}
    need("ephemeral-storage" in resources.get("requests", {}), INIT + " requests no ephemeral-storage")
    for c in inits + containers:  # a limit on one container is a limit for the pod's volumes, the plugin's caches included
        need(c["name"] not in (INIT, SIDECAR) or "ephemeral-storage" not in ((c.get("resources") or {}).get("limits") or {}),
             c["name"] + " limits ephemeral-storage")

    where = one([e for e in side["env"] if e["name"] == SETTING], SETTING)["value"]
    mount = one([m for m in side["volumeMounts"] if m["mountPath"] == where], "the sidecar's mount at " + where)
    for m in side["volumeMounts"]:  # a second mount of the volume, at any path, is a way to write to it too
        need(m["name"] != mount["name"] or m.get("readOnly") is True, "the sidecar can write to the tools at " + m["mountPath"])
    need(init["volumeMounts"] == [{"name": mount["name"], "mountPath": where}], "%s mounts %s" % (INIT, init["volumeMounts"]))
    others = [c["name"] for c in inits + containers if c is not init and c is not side
              for m in c.get("volumeMounts") or [] if m["name"] == mount["name"]]
    need(not others, "the tools' volume is mounted in %s too" % others)
    volume = one([v for v in pod["volumes"] if v["name"] == mount["name"]], "the volume " + mount["name"])
    need("emptyDir" in volume, "the tools' volume is no emptyDir")
    return init["image"]


def main(argv):
    if len(argv) not in (2, 3):
        print(__doc__, file=sys.stderr)
        return 2
    with open(argv[1], encoding="utf-8") as f:
        docs = list(yaml.safe_load_all(f))
    try:
        image = check(docs, argv[2] if len(argv) == 3 else None)
    except (ValueError, KeyError, TypeError) as e:
        print("cmp-tools-check: %s: %s" % (argv[1], e if isinstance(e, ValueError) else repr(e)))
        return 1
    print("ok: %s and the repo-server run %s; the sidecar mounts the tools read-only" % (INIT, image))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
