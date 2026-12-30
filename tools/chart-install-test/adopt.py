#!/usr/bin/env python3
"""The parts of adopt.sh that read JSON. adopt_test.py tests them without a cluster.

  adopt.py watch configmaps|applications    logs every event of a kubectl watch, until it is stopped
  adopt.py seen LOG NAMESPACE               fails, and prints the events, when a ConfigMap was in NAMESPACE at any time, or can have been
  adopt.py rewritten LOG APP                when the agent wrote APP's source, by the API server's clock; fails when it never did
  adopt.py params LOG APP                   every set of plugin parameters that APP was seen with, one per line, in order
  adopt.py held-since APP ENV               stdin: GET /v1/protection. When the core's set that holds the pair last changed
  adopt.py same-source APP:FILE APP:FILE    fails when the two Applications' plugin sources differ in more than the app's name
  adopt.py digests CHANGE CONFIGMAPS        fails unless every ConfigMap of the change is in the cluster with the change's digest
"""
import datetime
import json
import subprocess
import sys
import time

RESOURCES = {"configmaps": "/api/v1/configmaps", "applications": "/apis/argoproj.io/v1alpha1/namespaces/argocd/applications"}
# Kubernetes puts this one into every namespace.
NOT_OURS = {"kube-root-ca.crt"}


def documents(lines):
    """The JSON documents in lines, whether each is on one line or on several."""
    buf = ""
    for line in lines:
        buf += line
        try:
            doc = json.loads(buf)
        except ValueError:
            continue
        buf = ""
        yield doc


def load(path):
    with open(path) as f:
        return json.load(f)


def plugin_source(app):
    spec = app.get("spec", {})
    for s in [spec.get("source")] + (spec.get("sources") or []):
        if s and s.get("plugin"):
            return s
    return None


def source_written(app):
    """When the last write of the Application's source was made, by the API server's clock in whole seconds; None when it does not say."""
    times = [m["time"] for m in app["metadata"].get("managedFields") or []
             if m.get("time") and {"f:source", "f:sources"} & set((m.get("fieldsV1") or {}).get("f:spec") or {})]
    return max((datetime.datetime.fromisoformat(t.replace("Z", "+00:00")).timestamp() for t in times), default=None)


def describe(event):
    """One log line for a watch event: its type, namespace/name, and for an Application the names of its plugin's parameters and when
    its source was written."""
    obj = event["object"]
    md = obj.get("metadata", {})
    line = f"{event['type']} {md.get('namespace', '-')}/{md.get('name', '-')}"
    if obj.get("kind") == "Application":
        src = plugin_source(obj)
        names = [p.get("name", "") for p in (src or {}).get("plugin", {}).get("parameters") or []]
        t = source_written(obj)
        line += " " + (",".join(names) or "-") + " " + ("-" if t is None else f"{t:.3f}")
    return line


def get(path):
    """The JSON documents that the API server answers path with, as they come."""
    p = subprocess.Popen(["kubectl", "get", "--raw", path], stdout=subprocess.PIPE, text=True)
    try:
        yield from documents(p.stdout)
    finally:
        p.stdout.close()
        p.wait()


def follow(path, get, wait):
    """The events of path without end. A watch that ends goes on from the last version it had, so nothing between is missed. When the API
    server no longer has that version, or an answer cannot be used, a GAP comes before the new list: something can have come and gone."""
    version, first = None, True
    while True:
        if version is None:
            answer = next(iter(get(path)), None)
            if not answer or answer.get("kind") == "Status":
                wait()
                continue
            if not first:
                yield {"type": "GAP", "object": {}}
            first = False
            kind = answer["kind"].removesuffix("List")
            for o in answer["items"]:
                yield {"type": "ADDED", "object": {"kind": kind, **o}}
            version = answer["metadata"]["resourceVersion"]
        for event in get(f"{path}?watch=1&allowWatchBookmarks=true&resourceVersion={version}"):
            if event.get("type") not in ("ADDED", "MODIFIED", "DELETED", "BOOKMARK"):
                version = None  # an error, as when the version is too old
                break
            version = event["object"]["metadata"]["resourceVersion"]
            if event["type"] != "BOOKMARK":
                yield event
        wait()


def watch(what):
    for event in follow(RESOURCES[what], get, lambda: time.sleep(1)):
        print(f"{time.time():.3f} " + (describe(event) if event["type"] != "GAP" else "GAP -/-"), flush=True)


def events(path):
    with open(path) as f:
        for line in f:
            parts = line.split()
            if len(parts) >= 3 and line.endswith("\n"):
                yield float(parts[0]), parts[1], parts[2], parts[3:]


def seen(path, namespace):
    return [f"{t:.3f} {kind} {key}" for t, kind, key, _ in events(path)
            if kind == "GAP" or (key.split("/")[0] == namespace and key.split("/")[1] not in NOT_OURS)]


def params(path, app):
    out = []
    for _, _, key, more in events(path):
        if key == "argocd/" + app and (not out or out[-1] != more[0]):
            out.append(more[0])
    return out


def rewritten(path, app):
    for _, _, key, more in events(path):
        if key == "argocd/" + app and "switched" in more[0].split(",") and more[1] != "-":
            return float(more[1])
    return None


def held_since(state, app, env):
    for c in state.get("clusters") or []:
        if any(p["app"] == app and p["env"] == env for p in c.get("pairs") or []):
            return datetime.datetime.fromisoformat(c["changed_at"].replace("Z", "+00:00")).timestamp()
    return None


def normal_source(app_name, app):
    """The shape and the plugin source, with the one value that has to differ (the app's name) taken out. The `sources` text is
    read: the agent keeps it as the adoption form had it, so the keys of an item may stand in another order."""
    src = json.loads(json.dumps(plugin_source(app)))
    for p in src["plugin"]["parameters"]:
        if p["name"] == "app" and p["string"] == app_name:
            p["string"] = "<app>"
        elif p["name"] == "sources":
            p["string"] = json.loads(p["string"])
    marks = {k: v for k, v in (app["metadata"].get("annotations") or {}).items() if k.endswith("/switched")}
    return {"shape": "source" if app["spec"].get("source") else "sources", "source": src, "marks": marks}


def digests(change, configmaps):
    """What is wrong with the ConfigMaps of a change in the cluster; empty when each is there with the change's digest."""
    live = {}
    for o in configmaps["items"]:
        for k, v in (o["metadata"].get("annotations") or {}).items():
            if k.endswith("/rendered"):
                live[o["metadata"]["name"]] = v
    want = {o["name"]: o["digest"] for o in change["objects"] if o["kind"] == "ConfigMap"}
    if not want:
        return ["the change names no ConfigMap"]
    return [f"{n}: the change has {d}, the cluster has {live.get(n)}" for n, d in want.items() if live.get(n) != d]


def main(argv):
    cmd, args = argv[0], argv[1:]
    if cmd == "watch":
        watch(args[0])
    elif cmd == "seen":
        found = seen(*args)
        print("\n".join(found))
        return 1 if found else 0
    elif cmd == "rewritten":
        t = rewritten(*args)
        if t is None:
            return 1
        print(f"{t:.3f}")
    elif cmd == "params":
        for names in params(*args):  # nothing at all for an Application the log does not have
            print(names)
    elif cmd == "held-since":
        t = held_since(json.load(sys.stdin), *args)
        if t is None:
            return 1
        print(f"{t:.3f}")
    elif cmd == "same-source":
        a, b = (normal_source(name, load(path)) for name, path in (x.split(":", 1) for x in args))
        if a != b:
            print(json.dumps(a), json.dumps(b), sep="\n")
            return 1
    elif cmd == "digests":
        wrong = digests(load(args[0]), load(args[1]))
        print("\n".join(wrong))
        return 1 if wrong else 0
    else:
        print(__doc__)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
