#!/usr/bin/env python3
"""Compares what Argo CD renders for an ordinary Application with what it gets for the same source from the plugin (both from
`argocd app manifests`), object by object and value by value. tools/cmp-conformance-tools.sh uses it.

Only what is not the render's is taken out first: the plugin's four stamps under the product domain, Argo CD's tracking
annotation, and an annotations map that is then empty. An object without a namespace gets the destination's on both sides,
because the plugin writes it.

Usage: python3 tools/cmp-compare.py ARGO_FILE PLUGIN_FILE DOMAIN NAMESPACE
Exit: 0 the same, 1 a difference (each is printed), 2 a file that cannot be compared."""
import sys

import yaml

STAMPS = ("rendered", "tree", "grant", "release")
TRACKING = "argocd.argoproj.io/tracking-id"


def objects(text, domain, namespace):
    found = {}
    for o in yaml.safe_load_all(text):
        if o is None:
            continue
        md = o["metadata"]
        notes = md.get("annotations")
        if notes is not None:
            for key in [TRACKING] + ["%s/%s" % (domain, s) for s in STAMPS]:
                notes.pop(key, None)
            if not notes:
                del md["annotations"]
        md.setdefault("namespace", namespace)
        group = o["apiVersion"].rpartition("/")[0]  # two groups can have the same kind; the version is not part of the identity
        key = "%s %s/%s" % (o["kind"] + ("." + group if group else ""), md["namespace"], md["name"])
        if key in found:
            raise ValueError("%s is there twice" % key)
        found[key] = o
    if not found:
        raise ValueError("no object")
    return found


def differences(a, b, at=""):
    if isinstance(a, dict) and isinstance(b, dict):
        for k in sorted(set(a) | set(b), key=str):
            here = "%s/%s" % (at, k)
            if k not in b:
                yield "%s: only Argo CD has it: %r" % (here, a[k])
            elif k not in a:
                yield "%s: only the plugin has it: %r" % (here, b[k])
            else:
                yield from differences(a[k], b[k], here)
    elif isinstance(a, list) and isinstance(b, list) and len(a) == len(b):
        for i, (x, y) in enumerate(zip(a, b)):
            yield from differences(x, y, "%s/%d" % (at, i))
    elif type(a) is not type(b) or a != b:
        yield "%s: Argo CD %r, the plugin %r" % (at, a, b)


def main(argv):
    if len(argv) != 5:
        print(__doc__, file=sys.stderr)
        return 2
    sides = []
    for name in argv[1:3]:
        try:
            with open(name, encoding="utf-8") as f:
                sides.append(objects(f.read(), argv[3], argv[4]))
        except (OSError, ValueError, KeyError, TypeError, AttributeError, yaml.YAMLError) as e:
            print("cannot compare %s: %s" % (name, str(e) or repr(e)))
            return 2
    found = list(differences(*sides))
    for d in found:
        print(d)
    if not found:
        print("%d objects, the same" % len(sides[0]))
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
