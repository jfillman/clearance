#!/usr/bin/env python3
"""G-ARGO-2: the ClearanceGrant CRD and the two admission policies, proven against a real kube-apiserver (envtest
binaries: etcd + kube-apiserver, no cluster, no network). No keys, no tokens: users are impersonated.

    KUBEBUILDER_ASSETS=$(setup-envtest use 1.36.2 -p path) python3 providers/argocd/crd/test_admission.py

Without KUBEBUILDER_ASSETS it prints "skipped" and exits 0 (exits 1 under CI=true). Runs the whole matrix twice: Deny (both fields flipped)
and Warn (the shipped mode: every refusal becomes a warning, nothing is refused, no active grant is allowed). run_additional
(CF-46) does the same for the chart's render with argocd.additionalApplicationControllers (needs helm).
It also fails on any CEL evaluation error and checks the grant name reaches the API server's audit log.
"""
import itertools
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import traceback
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
ARGO = "system:serviceaccount:argocd-apps:argocd-application-controller"
AGENT = "system:serviceaccount:clearance-system:clearance-argocd-agent"
OTHER = "system:serviceaccount:default:somebody-else"
KCM = "system:kube-controller-manager"
HPA = "system:serviceaccount:kube-system:horizontal-pod-autoscaler"
PERSON = "alice@example.com"
# the cluster's own controllers that delete a grant besides the agent (clearance-grant-writer admits their DELETE only)
NSC = "system:serviceaccount:kube-system:namespace-controller"
GC = "system:serviceaccount:kube-system:generic-garbage-collector"
RSC = "system:serviceaccount:kube-system:replicaset-controller"
H1, H2, H3 = "a" * 64, "b" * 64, "c" * 64


def free_ports(n):
    """n distinct free ports. The sockets are held open together, so the kernel cannot hand the same port back twice."""
    socks = []
    try:
        for _ in range(n):
            s = socket.socket()
            s.bind(("127.0.0.1", 0))
            socks.append(s)
        return [s.getsockname()[1] for s in socks]
    finally:
        for s in socks:
            s.close()


def free_port():
    """One free port (other harnesses import it)."""
    return free_ports(1)[0]


def log_tail(path, lines=40):
    try:
        return "\n".join(Path(path).read_text(errors="replace").splitlines()[-lines:])
    except OSError as e:
        return f"(unreadable: {e})"


class Apiserver:
    def __init__(self, assets):
        self.assets = Path(assets)
        self.dir = Path(tempfile.mkdtemp(prefix="clearance-vap-"))
        self.procs = []
        self.audit = self.dir / "audit.log"

    # A cold runner can take well over a minute to start etcd and the API server (the first start also generates the
    # serving certificates); a start that still fails (a port taken between choosing and binding it, a process that
    # exited early) is retried once from scratch before the run fails, and the failure prints the logs' tails.
    READY_TIMEOUT = 180  # seconds per attempt
    START_ATTEMPTS = 2

    def __enter__(self):
        d = self.dir
        subprocess.run(["openssl", "genrsa", "-out", d / "sa.key", "2048"], check=True, capture_output=True)
        subprocess.run(["openssl", "rsa", "-in", d / "sa.key", "-pubout", "-out", d / "sa.pub"], check=True, capture_output=True)
        (d / "tokens.csv").write_text("admintoken,admin,admin,system:masters\n")
        (d / "audit-policy.yaml").write_text(
            "apiVersion: audit.k8s.io/v1\nkind: Policy\nrules:\n- level: Metadata\n  resources: [{group: '', resources: [configmaps]}]\n")
        why = ""
        for attempt in range(1, self.START_ATTEMPTS + 1):
            why = self._start(attempt)
            if not why:
                return self
            print(f"kube-apiserver start {attempt}/{self.START_ATTEMPTS} failed: {why}", file=sys.stderr)
            for name in ("apiserver.log", "etcd.log"):
                print(f"--- last lines of {d}/{name} (attempt {attempt}) ---\n{log_tail(d / name)}", file=sys.stderr)
            self._stop()
        self._stop()
        raise RuntimeError(f"kube-apiserver did not become ready after {self.START_ATTEMPTS} starts ({why}); see {d}/apiserver.log")

    def _start(self, attempt):
        """Starts etcd and the API server on fresh ports and a fresh data directory; returns "" once /readyz answers,
        or why it did not."""
        d = self.dir
        shutil.rmtree(d / "etcd", ignore_errors=True)
        shutil.rmtree(d / "certs", ignore_errors=True)
        ec, ep, ap = free_ports(3)
        log = open(d / "etcd.log", "w")
        self.procs.append(subprocess.Popen([self.assets / "etcd", "--data-dir", d / "etcd",
                                            "--listen-client-urls", f"http://127.0.0.1:{ec}",
                                            "--advertise-client-urls", f"http://127.0.0.1:{ec}",
                                            "--listen-peer-urls", f"http://127.0.0.1:{ep}"], stdout=log, stderr=log))
        log = open(d / "apiserver.log", "w")
        self.procs.append(subprocess.Popen([self.assets / "kube-apiserver", "--etcd-servers", f"http://127.0.0.1:{ec}",
                                            "--cert-dir", d / "certs", "--secure-port", str(ap), "--bind-address", "127.0.0.1",
                                            "--service-account-issuer", "https://clearance-vap.test",
                                            "--service-account-key-file", d / "sa.pub",
                                            "--service-account-signing-key-file", d / "sa.key",
                                            "--token-auth-file", d / "tokens.csv", "--authorization-mode", "RBAC",
                                            "--allow-privileged=true", "--audit-policy-file", d / "audit-policy.yaml", "--audit-log-path", self.audit,
                                            "--service-cluster-ip-range", "10.0.0.0/24"], stdout=log, stderr=log))
        (d / "kubeconfig").write_text(yaml.safe_dump({
            "apiVersion": "v1", "kind": "Config", "current-context": "t",
            "clusters": [{"name": "t", "cluster": {"server": f"https://127.0.0.1:{ap}", "insecure-skip-tls-verify": True}}],
            "users": [{"name": "admin", "user": {"token": "admintoken"}}],
            "contexts": [{"name": "t", "context": {"cluster": "t", "user": "admin"}}]}))
        self.kubeconfig = str(d / "kubeconfig")
        deadline = time.monotonic() + self.READY_TIMEOUT
        last = ""
        while time.monotonic() < deadline:
            ok, last = self.kubectl(["get", "--raw", "/readyz"])
            if ok:
                return ""
            for p in self.procs:
                if p.poll() is not None:  # waiting longer cannot help
                    return f"{Path(p.args[0]).name} exited with status {p.returncode}"
            time.sleep(1)
        return f"/readyz did not answer ok within {self.READY_TIMEOUT}s (last: {last[-300:]})"

    def _stop(self):
        for p in reversed(self.procs):
            p.terminate()
            try:
                p.wait(10)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()
        self.procs = []

    def __exit__(self, *exc):
        self._stop()
        shutil.rmtree(self.dir, ignore_errors=True)

    def kubectl(self, args, doc=None, as_user=None):
        # A cache of this API server's own. kubectl keys its default discovery cache (~/.kube/cache) by host and port for
        # hours, so a server given an earlier one's port would resolve "clearancegrant" to that one's API group (a later step
        # of the same CI job, say, after test_domain.py's CRDs in another domain).
        cmd = [shutil.which("kubectl") or "kubectl", "--kubeconfig", self.kubeconfig, "--cache-dir", str(self.dir / "kube-cache")]
        if as_user:
            cmd += ["--as", as_user, "--as-group", "system:serviceaccounts", "--as-group", "system:authenticated"]
        r = subprocess.run(cmd + args, input=json.dumps(doc) if doc is not None else None, capture_output=True, text=True)
        return r.returncode == 0, (r.stdout + r.stderr).strip()


def cm(name, rendered=None, ns="prot", **extra):
    md = {"name": name, "namespace": ns}
    md.update(extra)
    if rendered:
        md["annotations"] = {"clearance.hangar.io/rendered": rendered}
    return {"apiVersion": "v1", "kind": "ConfigMap", "metadata": md, "data": {"k": "v"}}


def deploy(name, rendered, ns="prot"):
    return {"apiVersion": "apps/v1", "kind": "Deployment",
            "metadata": {"name": name, "namespace": ns, "annotations": {"clearance.hangar.io/rendered": rendered}},
            "spec": {"selector": {"matchLabels": {"a": "b"}},
                     "template": {"metadata": {"labels": {"a": "b"}}, "spec": {"containers": [{"name": "c", "image": "busybox"}]}}}}


def endpoints(name, ns="prot"):
    return {"apiVersion": "v1", "kind": "Endpoints", "metadata": {"name": name, "namespace": ns},
            "subsets": [{"addresses": [{"ip": "10.1.2.3"}], "ports": [{"port": 80}]}]}


def endpointslice(name, ns="prot"):
    return {"apiVersion": "discovery.k8s.io/v1", "kind": "EndpointSlice", "metadata": {"name": name, "namespace": ns},
            "addressType": "IPv4", "endpoints": [{"addresses": ["10.1.2.3"]}], "ports": [{"port": 80}]}


WAIT_IMAGE = "registry.invalid/clearance-wait@sha256:" + "0" * 64
CORE_URL = "http://clearance-core.invalid:8080"
# The one-release previous wait image and core URL and the CA ConfigMap that admission.yaml pins (placeholders, like the two above).
PREV_IMAGE = "registry.invalid/clearance-wait@sha256:" + "1" * 64
PREV_URL = "http://clearance-core-previous.invalid:8080"
CA_CONFIGMAP = "ca-bundle.invalid"
# What a plugin with a trusted key adds to the wait Job's arguments (cmp/job.go, waitJobFor).
FOUR = ["--change", "ch-1", "--timeout", "1h0m0s"]
TRUST = ["--tree", "c" * 64, "--app", "web", "--env", "prod", "--cluster", "prod-1", "--repo", "example/gitops.web",
         "--issuer", "https://clearance.example.test/core", "--trusted-key-thumbprints", "A" * 43 + "," + "-" * 43]


def wait_job(name, image=WAIT_IMAGE, label="wait", hook="PreSync", ns="prot", extra_volume=False, token="clearance",
             host=None, privileged=False, command=None, args=None, env=None, env_from=False, aliases=False, init=False,
             pod=None, ctr=None, job=None, automount=False, ca=None, mutate=None):
    ctr_extra = ctr
    """The Job exactly as providers/argocd/cmp/job.go builds it, with one deviation per call. ca: the ConfigMap the CMP mounts as
    its CA (CLEARANCE_WAIT_CA_CONFIGMAP; cmp/job.go WaitCAVolume), after the token's. mutate(spec): one change to the pod spec."""
    md = {"name": name, "namespace": ns, "annotations": {"argocd.argoproj.io/hook": hook, "argocd.argoproj.io/sync-wave": "-1000000000"}}
    if label:
        md["labels"] = {"clearance.hangar.io/injected": label}
    ctr = {"name": "wait", "image": image,
           "args": args if args is not None else ["--change", "ch-1", "--timeout", "1h0m0s"],
           "env": env if env is not None else [{"name": "CLEARANCE_URL", "value": CORE_URL},
                                               {"name": "CLEARANCE_TOKEN_FILE", "value": "/var/run/secrets/tokens/clearance"}],
           "volumeMounts": [{"name": "clearance-token", "mountPath": "/var/run/secrets/tokens", "readOnly": True}]}
    if privileged:
        ctr["securityContext"] = {"privileged": True}
    if command:
        ctr["command"] = command
    if env_from:
        ctr["envFrom"] = [{"secretRef": {"name": "anything"}}]
    ctr.update({"imagePullPolicy": "IfNotPresent", "terminationMessagePolicy": "FallbackToLogsOnError",
                "resources": {"requests": {"cpu": "5m", "memory": "16Mi"}, "limits": {"memory": "64Mi"}}})
    ctr.setdefault("securityContext", {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True,
                                       "capabilities": {"drop": ["ALL"]}})
    ctr.update(ctr_extra or {})
    spec = {"restartPolicy": "Never", "containers": [ctr],
            "securityContext": {"runAsNonRoot": True, "runAsUser": 65532, "runAsGroup": 65532,
                                "seccompProfile": {"type": "RuntimeDefault"}},
            "volumes": [{"name": "clearance-token", "projected": {"sources": [
                {"serviceAccountToken": {"audience": token, "expirationSeconds": 3600, "path": "clearance"}}]}}]}
    if extra_volume:
        spec["volumes"].append({"name": "v", "emptyDir": {}})
    if host:
        spec[host] = True
    if aliases:
        spec["hostAliases"] = [{"ip": "10.9.9.9", "hostnames": ["clearance-core.invalid"]}]
    if init:
        spec["initContainers"] = [{"name": "i", "image": image}]
    if automount is not None:
        spec["automountServiceAccountToken"] = automount
    spec.update(pod or {})
    if ca:
        spec["containers"][0]["volumeMounts"].append({"name": "clearance-ca", "mountPath": "/etc/clearance-ca", "readOnly": True})
        spec["volumes"].append({"name": "clearance-ca", "configMap": {"name": ca, "items": [{"key": "ca.crt", "path": "ca.crt"}]}})
    if mutate:
        mutate(spec)
    jspec = {"backoffLimit": 0, "activeDeadlineSeconds": 3900, "template": {"metadata": {"labels": md.get("labels", {})}, "spec": spec}}
    jspec.update(job or {})
    return {"apiVersion": "batch/v1", "kind": "Job", "metadata": md, "spec": jspec}


WAIT_DATA = "clearance-awaiting-approval-sync-dddddddddd"


def from_data(name, key, cm=WAIT_DATA, **ref):
    return {"name": name, "valueFrom": {"configMapKeyRef": dict({"name": cm, "key": key}, **ref)}}


def wait_data(name=WAIT_DATA, ann=None, labels=None, kind="ConfigMap", data=None, **top):
    """The ConfigMap that sync_job reads, exactly as providers/argocd/cmp/syncjob.go builds it, with one deviation per call."""
    a = {"argocd.argoproj.io/sync-wave": "-1000000001", "argocd.argoproj.io/compare-options": "IgnoreExtraneous", "argocd.argoproj.io/ignore-healthcheck": "true"}
    a.update(ann or {})
    doc = {"apiVersion": "v1", "kind": kind, "metadata": {"name": name, "namespace": "prot", "annotations": {k: v for k, v in a.items() if v is not None},
                                                          "labels": {"clearance.hangar.io/injected": "wait"} if labels is None else labels}}
    doc.update(top)
    if data != {}:
        doc["stringData" if kind == "Secret" else "data"] = data or {"change": "ch-1", "tree": "c" * 64}
    return doc


def sync_job(suffix, ann=None, name=None, **kw):
    """The plugin's other wait Job, the one that is no hook: another name (suffix: 10 hex characters), no hook annotation, and its change and
    tree from the ConfigMap of wait_data. ann changes its annotations, None takes one off. then(ctr) is one change to the finished container."""
    then = kw.pop("then", None)
    doc = wait_job(name or "clearance-awaiting-approval-sync-" + suffix, **kw)
    ctr = doc["spec"]["template"]["spec"]["containers"][0]
    # A deviation in kw stays as it is: only the right change and the right tree become variables.
    ctr["args"] = ["$(CLEARANCE_WAIT_CHANGE)" if i == 1 and a == "ch-1" else "$(CLEARANCE_WAIT_TREE)" if i == 5 and a == "c" * 64 else a
                   for i, a in enumerate(ctr["args"])]
    ctr["env"] = ctr["env"][:2] + [from_data("CLEARANCE_WAIT_CHANGE", "change"), from_data("CLEARANCE_WAIT_TREE", "tree")] + ctr["env"][2:]
    if then:
        then(ctr)
    a = {"argocd.argoproj.io/sync-wave": "-1000000000", "argocd.argoproj.io/sync-options": "Force=true,Replace=true",
         "argocd.argoproj.io/compare-options": "IgnoreExtraneous", "argocd.argoproj.io/ignore-healthcheck": "true"}
    a.update(ann or {})
    doc["metadata"]["annotations"] = {k: v for k, v in a.items() if v is not None}
    return doc


# The pod securityContext of the wait Job when the plugin runs with CLEARANCE_POD_IDS=platform: no runAsUser, runAsGroup or fsGroup.
PLATFORM_SC = {"runAsNonRoot": True, "seccompProfile": {"type": "RuntimeDefault"}}


def grant(name, objects, active=True, ns="prot"):
    return {"apiVersion": "clearance.hangar.io/v1", "kind": "ClearanceGrant",
            "metadata": {"name": name, "namespace": ns, "labels": {"clearance.hangar.io/active": "true"} if active else {}},
            "spec": {"subject": {"commit": "1" * 40, "tree": "d" * 64}, "expiresAt": "2099-01-01T00:00:00Z",
                     "clearance": {"id": "ch-1", "tier": 2, "policy": {"name": "deploy", "version": "1"}},
                     "signature": "dGVzdA==",
                     "objects": {k: {"rendered": v, "changed": True} for k, v in objects.items()}}}


def set_not_found(binding, deny):
    """parameterNotFoundAction as the chart renders it. The Namespace's binding keeps Allow in Deny too: the API server looks for
    the grant before it asks who writes, so Deny would refuse an administrator's change as well."""
    ref = binding["spec"]["paramRef"]
    if binding["metadata"]["name"].startswith("clearance-protected-namespace"):
        assert ref["parameterNotFoundAction"] == "Allow", ref
        return
    ref["parameterNotFoundAction"] = "Deny" if deny else "Allow"


def load_policies(deny, create_clock=False):
    docs = list(yaml.safe_load_all((HERE / "admission.yaml").read_text()))
    for d in docs:
        if d["kind"] == "ValidatingAdmissionPolicy" and d["metadata"]["name"] == "clearance-protected-writes":
            v = [x for x in d["spec"]["variables"] if x["name"] == "createclock"]
            assert len(v) == 1 and v[0]["expression"] == "false", "the CREATE-only clock ships off"
            if create_clock:
                v[0]["expression"] = "true"
        if d["kind"] == "ValidatingAdmissionPolicyBinding":
            d["spec"]["validationActions"] = ["Deny", "Audit"] if deny else ["Warn", "Audit"]
            if "paramRef" in d["spec"]:
                set_not_found(d, deny)
    return docs


def judging_dry_runs(docs):
    """docs without the match condition that lets a dry run through, and otherwise as they ship. For a test that asks many questions
    with --dry-run=server, so that nothing is stored; as shipped, the policies on Argo CD's writes would let every one of them through."""
    left = {"clearance-protected-writes": 0, "clearance-argocd-limits": 0}
    for d in docs:
        conds = d["spec"].get("matchConditions", [])
        kept = [c for c in conds if c["name"] != "not-a-dry-run"]
        for name in left:
            if d["kind"] == "ValidatingAdmissionPolicy" and d["metadata"]["name"].startswith(name):
                assert len(kept) == len(conds) - 1, d["metadata"]["name"]
                left[name] += 1
        if conds:
            d["spec"]["matchConditions"] = kept
    assert all(left.values()), left
    return docs


def platform_policies(deny, *sets):
    """The two policies and bindings as the chart renders them with podSecurity.ids=platform (the file in this directory is the
    fixed render), in Deny or Warn."""
    root = HERE.parent.parent.parent
    out = subprocess.run(["helm", "template", "t", str(root / "charts/clearance-argocd-agent"), "-n", "clearance-system",
                          "-f", str(root / "internal/tools/charttest/testdata/admission-example-values.yaml"),
                          # the grants this test makes are in the legacy group: the install names its existing domain
                          "-f", str(root / "internal/tools/charttest/testdata/legacy-domain-values.yaml"),
                          "--show-only", "templates/admission.yaml", *(sets or ("--set", "podSecurity.ids=platform"))],
                         capture_output=True, text=True, check=True).stdout
    docs = [d for d in yaml.safe_load_all(out) if d]
    for d in docs:
        if d["kind"] == "ValidatingAdmissionPolicyBinding":
            d["spec"]["validationActions"] = ["Deny", "Audit"] if deny else ["Warn", "Audit"]
            if "paramRef" in d["spec"]:
                set_not_found(d, deny)
    assert len(docs) == 8, len(docs)
    return docs


STATUS_URL = "http://clearance-core-status.invalid:8080"


def with_status(url):
    """mutate(spec): the CMP's third wait Job variable, CLEARANCE_STATUS_URL (cmp/job.go, CLEARANCE_STATUS_URL)."""
    return lambda spec: spec["containers"][0]["env"].append({"name": "CLEARANCE_STATUS_URL", "value": url})


def run_status(deny):
    """CF-13: with waitJob.statusURL set, the wait Job may carry CLEARANCE_STATUS_URL with exactly that value and is still admitted
    without it; a Job with any other status URL, the variable in another position or a fourth variable is refused."""
    mode = "Deny" if deny else "Warn"
    results = []
    with Apiserver(os.environ["KUBEBUILDER_ASSETS"]) as k:
        def sh(args, doc=None, who=None):
            return k.kubectl(args, doc, who)

        def check(name, want, got, expect_text=None):
            ok, out = got
            warn = False
            if not deny and want is False:  # Warn: a refusal is an admit that carries a warning
                want, warn = True, True
            warned = "Warning: Validation failed" in out
            good = ok == want and (not expect_text or expect_text in out) and (warned == warn if want else True)
            results.append(good)
            print(("PASS " if good else "FAIL ") + f"[{mode}/status] {name}" + ("" if good else f"\n     ok={ok} warned={warned} out={out[:400]}"))

        def need(args, doc=None, who=None):
            ok, out = sh(args, doc, who)
            if not ok:
                raise RuntimeError(f"setup failed: {args}: {out}")

        need(["apply", "-f", str(HERE / "clearancegrant-crd.yaml")])
        need(["wait", "--for=condition=Established", "crd/clearancegrants.clearance.hangar.io", "--timeout=60s"])
        for who in (ARGO, AGENT, OTHER):
            need(["create", "clusterrolebinding", "t-" + who.split(":")[-1], "--clusterrole=cluster-admin", "--user=" + who])
        need(["create", "-f", "-"], {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "prot", "labels": {"clearance.hangar.io/protected": "true"}}})
        need(["apply", "-f", "-"], {"apiVersion": "v1", "kind": "List", "items": platform_policies(deny, "--set", "waitJob.statusURL=" + STATUS_URL)})
        for _ in range(60):  # the policy controller needs a moment
            ok, out = k.kubectl(["create", "-f", "-"], grant("probe", {}), OTHER)
            if (not ok and "only the Clearance grant-sync agent" in out) or (ok and "Warning:" in out):
                k.kubectl(["delete", "clearancegrant", "probe", "-n", "prot"], as_user=AGENT)
                break
            if ok:
                k.kubectl(["delete", "clearancegrant", "probe", "-n", "prot"], as_user=AGENT)
            time.sleep(1)
        time.sleep(2)
        need(["create", "-f", "-"], grant("g1", {"/ConfigMap/app-cm": H1}), AGENT)
        need(["patch", "clearancegrant", "g1", "-n", "prot", "--subresource=status", "--type=merge", "-p",
              '{"status":{"valid":true,"reason":"verified"}}'], who=AGENT)

        print(f"-- the injected PreSync wait Job with waitJob.statusURL set ({mode})")
        check("admit: the Job with the pinned CLEARANCE_STATUS_URL", True,
              sh(["create", "-f", "-"], wait_job("wait-status", mutate=with_status(STATUS_URL)), ARGO))
        check("admit: the Job without a status URL (a manifest from before it was set)", True,
              sh(["create", "-f", "-"], wait_job("wait-nostatus"), ARGO))
        check("admit: the Job that is no hook, with it", True,
              sh(["create", "-f", "-"], sync_job("aaaaaaaaa5", mutate=with_status(STATUS_URL)), ARGO))
        check("admit: the Job that is no hook, without it", True, sh(["create", "-f", "-"], sync_job("aaaaaaaaa6"), ARGO))
        check("refuse: the Job that is no hook, with another one", False,
              sh(["create", "-f", "-"], sync_job("aaaaaaaaa7", mutate=with_status("http://elsewhere.invalid:8080")), ARGO),
              "no clearance.hangar.io/rendered annotation")
        for i, (what, kw) in enumerate([
                ("another status URL", dict(mutate=with_status("http://elsewhere.invalid:8080"))),
                ("an empty status URL", dict(mutate=with_status(""))),
                ("the pinned URL with a path", dict(mutate=with_status(STATUS_URL + "/x"))),
                ("a status variable of another name", dict(mutate=lambda s: s["containers"][0]["env"].append(
                    {"name": "CLEARANCE_STATUS", "value": STATUS_URL}))),
                ("a fourth variable", dict(mutate=lambda s: (with_status(STATUS_URL)(s), s["containers"][0]["env"].append(
                    {"name": "X", "value": "y"})))),
                ("the status URL before the token file", dict(env=[{"name": "CLEARANCE_URL", "value": CORE_URL},
                                                                   {"name": "CLEARANCE_STATUS_URL", "value": STATUS_URL},
                                                                   {"name": "CLEARANCE_TOKEN_FILE", "value": "/var/run/secrets/tokens/clearance"}])),
        ]):
            check("refuse: the labelled Job with " + what, False, sh(["create", "-f", "-"], wait_job(f"wait-sbad{i}", **kw), ARGO),
                  # the policy's own refusal, in both modes: a CEL error or any other denial carries a different message
                  "no clearance.hangar.io/rendered annotation")
    return results


def run_previous_image(deny):
    """waitJob.previousImage: the exemption accepts exactly waitJob.image and waitJob.previousImage. With no previous image the old
    image is refused, and a previous image without waitJob.image opens no exemption. One API server, the three renders in turn."""
    mode = "Deny" if deny else "Warn"
    results = []
    with Apiserver(os.environ["KUBEBUILDER_ASSETS"]) as k:
        def need(args, doc=None, who=None):
            ok, out = k.kubectl(args, doc, who)
            if not ok:
                raise RuntimeError(f"setup failed: {args}: {out}")

        def exempt(**kw):
            """(whether Argo's create of the Job passes the policy, output): True admitted without a warning, False refused by the
            policy's own message (a warning in Warn), None anything else. A server-side dry run on policies that judge one."""
            ok, out = k.kubectl(["create", "--dry-run=server", "-f", "-"], wait_job("wait-img", **kw), ARGO)
            if ok and "Warning: Validation failed" not in out:
                return True, out
            if ok != deny and "no clearance.hangar.io/rendered annotation" in out:
                return False, out
            return None, out

        def check(name, want, **kw):
            got, out = exempt(**kw)
            results.append(got is want)
            print(("PASS " if got is want else "FAIL ") + f"[{mode}/previous-image] {name}" + ("" if got is want else f"\n     exempt={got} out={out[:400]}"))

        def render(what, marker, *sets):
            """Applies a render and waits until the API server uses it: marker is (image, the answer that only this render gives)."""
            print(f"-- the wait Job's image with {what} ({mode})")
            need(["apply", "-f", "-"], {"apiVersion": "v1", "kind": "List", "items": judging_dry_runs(platform_policies(deny, *sets))})
            for _ in range(60):
                if exempt(image=marker[0])[0] is marker[1]:
                    break
                time.sleep(1)
            time.sleep(2)

        need(["apply", "-f", str(HERE / "clearancegrant-crd.yaml")])
        need(["wait", "--for=condition=Established", "crd/clearancegrants.clearance.hangar.io", "--timeout=60s"])
        for who in (ARGO, AGENT):
            need(["create", "clusterrolebinding", "t-" + who.split(":")[-1], "--clusterrole=cluster-admin", "--user=" + who])
        need(["create", "-f", "-"], {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "prot", "labels": {"clearance.hangar.io/protected": "true"}}})
        need(["create", "-f", "-"], grant("g1", {"/ConfigMap/app-cm": H1}), AGENT)
        need(["patch", "clearancegrant", "g1", "-n", "prot", "--subresource=status", "--type=merge", "-p",
              '{"status":{"valid":true,"reason":"verified"}}'], who=AGENT)

        third = "registry.invalid/clearance-wait@sha256:" + "2" * 64
        render("waitJob.previousImage set", (third, False), "--set", "waitJob.previousImage=" + PREV_IMAGE)
        check("admit: the current image", True)
        check("admit: the previous image", True, image=PREV_IMAGE)
        check("admit: the previous image on the previous core URL", True, image=PREV_IMAGE, env=[
            {"name": "CLEARANCE_URL", "value": PREV_URL}, {"name": "CLEARANCE_TOKEN_FILE", "value": "/var/run/secrets/tokens/clearance"}])
        for what, kw in [("a third image", dict(image=third)),
                         ("the previous image's repository by tag", dict(image="registry.invalid/clearance-wait:v1")),
                         ("the previous image cut short", dict(image=PREV_IMAGE[:-1])),
                         ("the previous image's digest on another registry", dict(image=PREV_IMAGE.replace("registry.invalid", "other.invalid"))),
                         ("the previous image and a command", dict(image=PREV_IMAGE, command=["sh"])),
                         ("the previous image and another core URL", dict(image=PREV_IMAGE, env=[
                             {"name": "CLEARANCE_URL", "value": "http://elsewhere.invalid"},
                             {"name": "CLEARANCE_TOKEN_FILE", "value": "/var/run/secrets/tokens/clearance"}])),
                         ("the previous image and no label", dict(image=PREV_IMAGE, label=None))]:
            check("refuse: " + what, False, **kw)

        render("waitJob.previousImage empty", (PREV_IMAGE, False), "--set", "waitJob.previousImage=")
        check("admit: the current image", True)
        check("refuse: the old image", False, image=PREV_IMAGE)

        render("waitJob.image empty and waitJob.previousImage set", (WAIT_IMAGE, False),
               "--set", "waitJob.image=", "--set", "waitJob.previousImage=" + PREV_IMAGE)
        check("refuse: the current image", False)
        check("refuse: the previous image", False, image=PREV_IMAGE)
    return results


def run_previous_url(deny):
    """waitJob.previousURL: the exemption accepts CLEARANCE_URL equal to waitJob.url or, while it is set, waitJob.previousURL. Once it
    is unset or empty the previous URL is refused (Deny) or warned (Warn) and the pinned URL is still admitted. One API server, the
    renders in turn: set, then empty."""
    mode = "Deny" if deny else "Warn"
    results = []
    with Apiserver(os.environ["KUBEBUILDER_ASSETS"]) as k:
        def need(args, doc=None, who=None):
            ok, out = k.kubectl(args, doc, who)
            if not ok:
                raise RuntimeError(f"setup failed: {args}: {out}")

        def env(url):
            return [{"name": "CLEARANCE_URL", "value": url}, {"name": "CLEARANCE_TOKEN_FILE", "value": "/var/run/secrets/tokens/clearance"}]

        def exempt(url):
            """(whether Argo's create of the Job on that core URL passes the policy, output): True admitted without a warning, False
            refused by the policy's own message (a warning in Warn), None anything else. A server-side dry run on policies that
            judge one."""
            ok, out = k.kubectl(["create", "--dry-run=server", "-f", "-"], wait_job("wait-url", env=env(url)), ARGO)
            if ok and "Warning: Validation failed" not in out:
                return True, out
            if ok != deny and "no clearance.hangar.io/rendered annotation" in out:
                return False, out
            return None, out

        def check(name, want, url):
            got, out = exempt(url)
            results.append(got is want)
            print(("PASS " if got is want else "FAIL ") + f"[{mode}/previous-url] {name}" + ("" if got is want else f"\n     exempt={got} out={out[:400]}"))

        def render(what, marker, *sets):
            """Applies a render and waits until the API server uses it: marker is (URL, the answer that only this render gives)."""
            print(f"-- the wait Job's core URL with {what} ({mode})")
            need(["apply", "-f", "-"], {"apiVersion": "v1", "kind": "List", "items": judging_dry_runs(platform_policies(deny, *sets))})
            for _ in range(60):
                if exempt(marker[0])[0] is marker[1]:
                    break
                time.sleep(1)
            time.sleep(2)

        need(["apply", "-f", str(HERE / "clearancegrant-crd.yaml")])
        need(["wait", "--for=condition=Established", "crd/clearancegrants.clearance.hangar.io", "--timeout=60s"])
        for who in (ARGO, AGENT):
            need(["create", "clusterrolebinding", "t-" + who.split(":")[-1], "--clusterrole=cluster-admin", "--user=" + who])
        need(["create", "-f", "-"], {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "prot", "labels": {"clearance.hangar.io/protected": "true"}}})
        need(["create", "-f", "-"], grant("g1", {"/ConfigMap/app-cm": H1}), AGENT)
        need(["patch", "clearancegrant", "g1", "-n", "prot", "--subresource=status", "--type=merge", "-p",
              '{"status":{"valid":true,"reason":"verified"}}'], who=AGENT)

        third = "http://clearance-core-third.invalid:8080"
        render("waitJob.previousURL set", (third, False), "--set", "waitJob.previousURL=" + PREV_URL)
        check("admit: the pinned URL", True, CORE_URL)
        check("admit: the previous URL", True, PREV_URL)
        check("refuse: a third URL", False, third)

        # the previous URL is admitted by the set render, so the first answer that only this render gives is its refusal
        render("waitJob.previousURL empty", (PREV_URL, False), "--set", "waitJob.previousURL=")
        check("admit: the pinned URL", True, CORE_URL)
        check("refuse: the previous URL once unset", False, PREV_URL)
        check("refuse: a third URL", False, third)
    return results


def run_platform(deny):
    """podSecurity.ids=platform: the wait Job without runAsUser, runAsGroup or fsGroup is admitted with no stamp and no grant
    entry; one that sets a fixed ID (65532 included) is refused; the rest of the allowlist still holds."""
    mode = "Deny" if deny else "Warn"
    results = []
    with Apiserver(os.environ["KUBEBUILDER_ASSETS"]) as k:
        def sh(args, doc=None, who=None):
            return k.kubectl(args, doc, who)

        def check(name, want, got, expect_text=None):
            ok, out = got
            warn = False
            if not deny and want is False:  # Warn: a refusal is an admit that carries a warning
                want, warn = True, True
            warned = "Warning: Validation failed" in out
            good = ok == want and (not expect_text or expect_text in out) and (warned == warn if want else True)
            results.append(good)
            print(("PASS " if good else "FAIL ") + f"[{mode}/platform] {name}" + ("" if good else f"\n     ok={ok} warned={warned} out={out[:400]}"))

        def need(args, doc=None, who=None):
            ok, out = sh(args, doc, who)
            if not ok:
                raise RuntimeError(f"setup failed: {args}: {out}")

        need(["apply", "-f", str(HERE / "clearancegrant-crd.yaml")])
        need(["wait", "--for=condition=Established", "crd/clearancegrants.clearance.hangar.io", "--timeout=60s"])
        for who in (ARGO, AGENT, OTHER):
            need(["create", "clusterrolebinding", "t-" + who.split(":")[-1], "--clusterrole=cluster-admin", "--user=" + who])
        need(["create", "-f", "-"], {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "prot", "labels": {"clearance.hangar.io/protected": "true"}}})
        need(["apply", "-f", "-"], {"apiVersion": "v1", "kind": "List", "items": platform_policies(deny)})
        for _ in range(60):  # the policy controller needs a moment
            ok, out = k.kubectl(["create", "-f", "-"], grant("probe", {}), OTHER)
            if (not ok and "only the Clearance grant-sync agent" in out) or (ok and "Warning:" in out):
                k.kubectl(["delete", "clearancegrant", "probe", "-n", "prot"], as_user=AGENT)
                break
            if ok:
                k.kubectl(["delete", "clearancegrant", "probe", "-n", "prot"], as_user=AGENT)
            time.sleep(1)
        time.sleep(2)
        need(["create", "-f", "-"], grant("g1", {"/ConfigMap/app-cm": H1}), AGENT)
        need(["patch", "clearancegrant", "g1", "-n", "prot", "--subresource=status", "--type=merge", "-p",
              '{"status":{"valid":true,"reason":"verified"}}'], who=AGENT)

        def sc(**extra):
            return dict(pod={"securityContext": dict(PLATFORM_SC, **extra)})

        print(f"-- the injected PreSync wait Job under podSecurity.ids=platform ({mode})")
        check("admit: the platform-form Job (no runAsUser, runAsGroup or fsGroup), no stamp, no grant entry", True,
              sh(["create", "-f", "-"], wait_job("wait-platform", **sc()), ARGO))
        check("admit: the platform-form Job with the CA volume", True,
              sh(["create", "-f", "-"], wait_job("wait-platform-ca", ca=CA_CONFIGMAP, **sc()), ARGO))
        for i, (what, kw) in enumerate([
                ("the fixed form (runAsUser and runAsGroup 65532)", dict()),
                ("runAsUser 65532 only", sc(runAsUser=65532)),
                ("runAsGroup 65532 only", sc(runAsGroup=65532)),
                ("another runAsUser", sc(runAsUser=1000)),
                ("fsGroup 65532", sc(fsGroup=65532)),
                ("runAsNonRoot false", dict(pod={"securityContext": {"runAsNonRoot": False, "seccompProfile": {"type": "RuntimeDefault"}}})),
                ("seccomp Unconfined", dict(pod={"securityContext": {"runAsNonRoot": True, "seccompProfile": {"type": "Unconfined"}}})),
                ("a writable root filesystem", dict(ctr={"securityContext": {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": False,
                                                                          "capabilities": {"drop": ["ALL"]}}}, **sc())),
                ("another image", dict(image="busybox", **sc())),
                ("no label", dict(label=None, **sc())),
        ]):
            check("refuse: the labelled Job with " + what, False, sh(["create", "-f", "-"], wait_job(f"wait-bad{i}", **kw), ARGO),
                  "clearance-protected-writes" if deny else None)
        check("not matched: the platform-form Job with another image by another writer", True,
              sh(["create", "-f", "-"], wait_job("wait-other", image="busybox", **sc()), OTHER))
    return results


def is_cel_error(out):
    low = out.lower()
    return "evaluation error" in low or "compilation failed" in low or "cel" in low and "error" in low


def run(deny):
    mode = "Deny" if deny else "Warn"
    results = []
    cel_errors = []

    with Apiserver(os.environ["KUBEBUILDER_ASSETS"]) as k:
        def sh(args, doc=None, who=None):
            ok, out = k.kubectl(args, doc, who)
            if is_cel_error(out):
                cel_errors.append(out)
            return ok, out

        def check(name, want, got, expect_text=None, warn=None):
            """want: True = admitted, False = refused. In Warn mode a refusal is an admit that carries a warning."""
            ok, out = got
            if not deny and want is False:
                want = True
                warn = True if warn is None else warn
            if warn is None:
                warn = False
            warned = "Warning: Validation failed" in out
            good = ok == want and (not expect_text or expect_text in out) and (warned == warn if want else True)
            results.append(good)
            print(("PASS " if good else "FAIL ") + f"[{mode}] {name}" + ("" if good else f"\n     ok={ok} warned={warned} out={out[:400]}"))

        def need(args, doc=None, who=None):
            ok, out = sh(args, doc, who)
            if not ok:
                raise RuntimeError(f"setup failed: {args}: {out}")

        need(["apply", "-f", str(HERE / "clearancegrant-crd.yaml")])
        need(["wait", "--for=condition=Established", "crd/clearancegrants.clearance.hangar.io", "--timeout=60s"])
        for who in (ARGO, AGENT, OTHER, NSC, GC, RSC):  # RBAC allows all of them everything; the policies are what is under test
            need(["create", "clusterrolebinding", "t-" + who.split(":")[-1], "--clusterrole=cluster-admin", "--user=" + who])
        for name, labels in (("prot", {"clearance.hangar.io/protected": "true"}), ("open", {})):
            need(["create", "-f", "-"], {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": name, "labels": labels}})
        need(["apply", "-f", "-"], {"apiVersion": "v1", "kind": "List", "items": load_policies(deny)})

        def settle():
            # The policy controller needs a moment: wait until the grant-writer policy refuses (Deny) or warns (Warn).
            for _ in range(60):
                ok, out = k.kubectl(["create", "-f", "-"], grant("probe", {}), OTHER)
                if (not ok and "only the Clearance grant-sync agent" in out) or (ok and "Warning:" in out):
                    k.kubectl(["delete", "clearancegrant", "probe", "-n", "prot"], as_user=AGENT)
                    return
                if ok:
                    k.kubectl(["delete", "clearancegrant", "probe", "-n", "prot"], as_user=AGENT)
                time.sleep(1)
            raise RuntimeError("policies never took effect: " + out)
        settle()
        time.sleep(2)

        print(f"-- ClearanceGrant: who writes it ({mode})")
        g = grant("g1", {"/ConfigMap/app-cm": H1, "apps/Deployment/web": H2, "/ConfigMap/later": H1})
        check("another user cannot create a grant", False, sh(["create", "-f", "-"], g, OTHER), "only the Clearance grant-sync agent")
        sh(["delete", "clearancegrant", "g1", "-n", "prot", "--ignore-not-found"], who=AGENT)
        check("an admin cannot create a grant either", False, sh(["create", "-f", "-"], g), "only the Clearance grant-sync agent")
        sh(["delete", "clearancegrant", "g1", "-n", "prot", "--ignore-not-found"], who=AGENT)
        check("the agent creates the grant", True, sh(["create", "-f", "-"], g, AGENT))
        check("the agent writes status.valid", True, sh(["patch", "clearancegrant", "g1", "-n", "prot", "--subresource=status",
              "--type=merge", "-p", '{"status":{"valid":true,"reason":"verified"}}'], who=AGENT))
        check("another user cannot write status.valid", False, sh(["patch", "clearancegrant", "g1", "-n", "prot",
              "--subresource=status", "--type=merge", "-p", '{"status":{"valid":true}}'], who=OTHER), "only the Clearance grant-sync agent")
        if deny:
            check("the CRD refuses a grant whose objects entry has no hash", False,
                  sh(["create", "-f", "-"], dict(grant("bad", {}), spec={"subject": {"tree": "d" * 64}, "expiresAt": "2099-01-01T00:00:00Z",
                     "objects": {"/ConfigMap/x": {"changed": True}}}), AGENT), "rendered")
        check("another user cannot delete a grant", False,
              sh(["delete", "clearancegrant", "g1", "-n", "prot", "--dry-run=server"], who=OTHER), "only the Clearance grant-sync agent")
        check("an admin cannot delete a grant either", False,
              sh(["delete", "clearancegrant", "g1", "-n", "prot", "--dry-run=server"]), "only the Clearance grant-sync agent")
        check("the namespace controller deletes a grant", True,
              sh(["delete", "clearancegrant", "g1", "-n", "prot", "--dry-run=server"], who=NSC))
        check("the garbage collector deletes a grant", True,
              sh(["delete", "clearancegrant", "g1", "-n", "prot", "--dry-run=server"], who=GC))
        check("the namespace controller cannot create a grant (its allowance is DELETE only)", False,
              sh(["create", "--dry-run=server", "-f", "-"], grant("by-nsc", {}), NSC), "only the Clearance grant-sync agent")
        check("the agent creates a grant that then expires", True, sh(["create", "-f", "-"], grant("old", {}, active=False), AGENT))
        sh(["patch", "clearancegrant", "old", "-n", "prot", "--subresource=status", "--type=merge", "-p",
            '{"status":{"valid":false,"reason":"expired"}}'], who=AGENT)
        check("the agent deletes the expired grant", True, sh(["delete", "clearancegrant", "old", "-n", "prot"], who=AGENT))

        print(f"-- protected writes: Argo's application-controller ({mode})")
        check("admit: a listed ConfigMap at its hash", True, sh(["create", "-f", "-"], cm("app-cm", H1), ARGO))
        check("admit: a listed Deployment (apps group) at its hash", True, sh(["create", "-f", "-"], deploy("web", H2), ARGO))
        check("admit: an update of a listed object", True,
              sh(["patch", "configmap", "app-cm", "-n", "prot", "--type=merge", "-p", '{"data":{"k":"v2"}}'], who=ARGO))
        check("refuse: an object the grant does not list", False, sh(["create", "-f", "-"], cm("unlisted", H1), ARGO),
              "does not list /ConfigMap/unlisted")
        check("refuse: a listed name, not created yet, at another hash (create)", False,
              sh(["create", "-f", "-"], cm("later", H3), ARGO), "does not list /ConfigMap/later at " + H3)
        check("refuse: a listed name with the wrong hash (update)", False,
              sh(["patch", "configmap", "app-cm", "-n", "prot", "--type=merge", "-p",
                  '{"metadata":{"annotations":{"clearance.hangar.io/rendered":"' + H3 + '"}}}'], who=ARGO), "at " + H3)
        sh(["patch", "configmap", "app-cm", "-n", "prot", "--type=merge", "-p",  # Warn lets the refused write land: undo it
           '{"metadata":{"annotations":{"clearance.hangar.io/rendered":"' + H1 + '"}}}'])
        check("refuse: no rendered annotation (has() guard on annotations)", False, sh(["create", "-f", "-"], cm("bare"), ARGO),
              "no clearance.hangar.io/rendered annotation")
        check("refuse: generateName, no name (has() guard on name)", False,
              sh(["create", "-f", "-"], {"apiVersion": "v1", "kind": "ConfigMap",
                 "metadata": {"generateName": "gen-", "namespace": "prot", "annotations": {"clearance.hangar.io/rendered": H1}}}, ARGO),
              "does not list /ConfigMap/")
        check("not matched: a protected namespace, another writer (admin)", True, sh(["create", "-f", "-"], cm("by-admin"), None))
        check("not matched: a protected namespace, another service account", True, sh(["create", "-f", "-"], cm("by-other"), OTHER))
        check("not matched: Argo in an unprotected namespace", True, sh(["create", "-f", "-"], cm("anything", None, ns="open"), ARGO))
        check("not matched: a cluster-scoped Namespace labelled protected (scope: Namespaced)", True,
              sh(["create", "-f", "-"], {"apiVersion": "v1", "kind": "Namespace",
                 "metadata": {"name": "prot2", "labels": {"clearance.hangar.io/protected": "true"}}}, ARGO))
        check("refuse: the scale subresource as Argo (clearance-argocd-limits)", False,
              sh(["patch", "deployment", "web", "-n", "prot", "--subresource=scale", "--type=merge", "-p", '{"spec":{"replicas":2}}'], who=ARGO),
              "subresource in a protected namespace")

        print(f"-- the injected PreSync wait Job, exactly as the CMP builds it ({mode})")
        check("admit: the Job exactly as the CMP builds it, no stamp, no grant entry", True,
              sh(["create", "-f", "-"], wait_job("wait-ok"), ARGO))
        check("admit: the Job of a plugin with trusted keys", True,
              sh(["create", "-f", "-"], wait_job("wait-trust", args=FOUR + TRUST), ARGO))
        doc = wait_job("wait-nowave")
        del doc["metadata"]["annotations"]["argocd.argoproj.io/sync-wave"]
        check("admit: the Job of an older plugin, without a sync wave", True, sh(["create", "-f", "-"], doc, ARGO))
        cases = [
            ("another image", dict(image="busybox")),
            ("an extra --url style flag in args", dict(args=["--change", "ch-1", "--timeout", "1h", "--url", "http://evil"])),
            ("some of the trust arguments", dict(args=FOUR + TRUST[:12])),
            ("the trust arguments in another order", dict(args=FOUR + TRUST[2:4] + TRUST[:2] + TRUST[4:])),
            ("another flag among the trust arguments", dict(args=FOUR + TRUST[:8] + ["--url", "http://evil"] + TRUST[10:])),
            ("a variable in a trust argument", dict(args=FOUR + TRUST[:11] + ["$(CLEARANCE_URL)"] + TRUST[12:])),
            ("no thumbprint", dict(args=FOUR + TRUST[:13] + [""])),
            ("more after the trust arguments", dict(args=FOUR + TRUST + ["--x"])),
            ("a different args shape", dict(args=["--url", "http://evil", "--timeout", "1h", "--change", "ch-1"])),
            ("CLEARANCE_URL pointed elsewhere (the token would leak)",
             dict(env=[{"name": "CLEARANCE_URL", "value": "http://evil.example"},
                       {"name": "CLEARANCE_TOKEN_FILE", "value": "/var/run/secrets/tokens/clearance"}])),
            ("an extra env var", dict(env=[{"name": "CLEARANCE_URL", "value": CORE_URL},
                                          {"name": "CLEARANCE_TOKEN_FILE", "value": "/var/run/secrets/tokens/clearance"},
                                          {"name": "X", "value": "y"}])),
            ("envFrom", dict(env_from=True)),
            ("a command override", dict(command=["/bin/sh"])),
            ("hostNetwork", dict(host="hostNetwork")),
            ("hostPID", dict(host="hostPID")),
            ("hostIPC", dict(host="hostIPC")),
            ("a privileged container", dict(privileged=True)),
            ("an extra volume", dict(extra_volume=True)),
            ("a token volume for another audience", dict(token="kubernetes.default")),
            ("hostAliases (the pin is none)", dict(aliases=True)),
            ("an init container", dict(init=True)),
            ("a livenessProbe", dict(ctr={"livenessProbe": {"exec": {"command": ["true"]}}})),
            ("a readinessProbe", dict(ctr={"readinessProbe": {"exec": {"command": ["true"]}}})),
            ("a startupProbe", dict(ctr={"startupProbe": {"exec": {"command": ["true"]}}})),
            ("a lifecycle hook", dict(ctr={"lifecycle": {"preStop": {"exec": {"command": ["true"]}}}})),
            ("a serviceAccountName", dict(pod={"serviceAccountName": "default"})),
            ("the deprecated serviceAccount field", dict(pod={"serviceAccount": "default"})),
            ("a dnsPolicy other than the default", dict(pod={"dnsPolicy": "Default"})),
            ("another schedulerName", dict(pod={"schedulerName": "evil"})),
            ("parallelism 5", dict(job={"parallelism": 5, "completions": 5})),
            ("a dnsConfig", dict(pod={"dnsConfig": {"nameservers": ["10.9.9.9"]}})),
            ("automountServiceAccountToken true", dict(automount=True)),
            ("automountServiceAccountToken unset", dict(automount=None)),
            ("a nodeName", dict(pod={"nodeName": "somewhere"})),
            ("tolerations", dict(pod={"tolerations": [{"operator": "Exists"}]})),
            ("a container workingDir", dict(ctr={"workingDir": "/"})),
            ("container ports", dict(ctr={"ports": [{"containerPort": 80}]})),
            ("an added capability", dict(ctr={"securityContext": {"capabilities": {"add": ["NET_ADMIN"]}}})),
            ("allowPrivilegeEscalation true", dict(ctr={"securityContext": {"allowPrivilegeEscalation": True}})),
            ("a subPath on the token mount", dict(ctr={"volumeMounts": [{"name": "clearance-token", "mountPath": "/var/run/secrets/tokens", "subPath": "x"}]})),
            ("a mount of the token elsewhere", dict(ctr={"volumeMounts": [{"name": "clearance-token", "mountPath": "/etc", "readOnly": True}]})),
            ("runAsUser 0", dict(pod={"securityContext": {"runAsNonRoot": False, "runAsUser": 0, "runAsGroup": 65532,
                                                          "seccompProfile": {"type": "RuntimeDefault"}}})),
            ("runAsNonRoot false", dict(pod={"securityContext": {"runAsNonRoot": False, "runAsUser": 65532, "runAsGroup": 65532,
                                                                "seccompProfile": {"type": "RuntimeDefault"}}})),
            ("another runAsUser", dict(pod={"securityContext": {"runAsNonRoot": True, "runAsUser": 1000, "runAsGroup": 65532,
                                                               "seccompProfile": {"type": "RuntimeDefault"}}})),
            ("seccomp Unconfined", dict(pod={"securityContext": {"runAsNonRoot": True, "runAsUser": 65532, "runAsGroup": 65532,
                                                                "seccompProfile": {"type": "Unconfined"}}})),
            ("no pod securityContext values", dict(pod={"securityContext": {}})),
            ("the platform form (podSecurity.ids=platform: no runAsUser or runAsGroup) under the fixed policy", dict(pod={"securityContext": PLATFORM_SC})),
            ("a writable root filesystem", dict(ctr={"securityContext": {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": False,
                                                                      "capabilities": {"drop": ["ALL"]}}})),
            ("capabilities not dropped", dict(ctr={"securityContext": {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True,
                                                                    "capabilities": {"drop": ["NET_RAW"]}}})),
            ("no container securityContext", dict(ctr={"securityContext": {}})),
            ("allowPrivilegeEscalation unset", dict(ctr={"securityContext": {"readOnlyRootFilesystem": True,
                                                                          "capabilities": {"drop": ["ALL"]}}})),
            ("a pod sysctl", dict(pod={"securityContext": {"sysctls": [{"name": "net.ipv4.ip_forward", "value": "1"}]}})),
            ("an extra Job field (ttlSecondsAfterFinished)", dict(job={"ttlSecondsAfterFinished": 1})),
            ("the label with another value", dict(label="x")),
            ("no label", dict(label=None)),
            ("no PreSync hook annotation", dict(hook="Sync")),
            # Both the token mount and its volume are required: a Job with neither is not the CMP's.
            ("neither the token mount nor its volume", dict(mutate=lambda s: (s["containers"][0].pop("volumeMounts"), s.pop("volumes")))),
            ("the token volume but no mount", dict(mutate=lambda s: s["containers"][0].pop("volumeMounts"))),
            # The previous core URL (one release): exactly that URL, nothing near it.
            ("a third CLEARANCE_URL", dict(env=[{"name": "CLEARANCE_URL", "value": "http://clearance-core.invalid:9090"},
                                                {"name": "CLEARANCE_TOKEN_FILE", "value": "/var/run/secrets/tokens/clearance"}])),
            ("the previous URL with a path", dict(env=[{"name": "CLEARANCE_URL", "value": PREV_URL + "/x"},
                                                       {"name": "CLEARANCE_TOKEN_FILE", "value": "/var/run/secrets/tokens/clearance"}])),
            # The optional CA volume (I-43): exactly the pinned ConfigMap's ca.crt, read-only at /etc/clearance-ca, after the token's.
            ("the CA from another ConfigMap", dict(ca="other-ca")),
            ("the CA volume but no CA mount", dict(ca=CA_CONFIGMAP, mutate=lambda s: s["containers"][0]["volumeMounts"].pop())),
            ("a writable CA mount", dict(ca=CA_CONFIGMAP, mutate=lambda s: s["containers"][0]["volumeMounts"][1].update(readOnly=False))),
            ("the CA mounted elsewhere", dict(ca=CA_CONFIGMAP, mutate=lambda s: s["containers"][0]["volumeMounts"][1].update(mountPath="/etc/ssl/certs"))),
            ("a subPath on the CA mount", dict(ca=CA_CONFIGMAP, mutate=lambda s: s["containers"][0]["volumeMounts"][1].update(subPath="ca.crt"))),
            ("another CA item key", dict(ca=CA_CONFIGMAP, mutate=lambda s: s["volumes"][1]["configMap"].update(items=[{"key": "tls.key", "path": "ca.crt"}]))),
            ("another CA item path", dict(ca=CA_CONFIGMAP, mutate=lambda s: s["volumes"][1]["configMap"].update(items=[{"key": "ca.crt", "path": "x"}]))),
            ("a second CA item", dict(ca=CA_CONFIGMAP, mutate=lambda s: s["volumes"][1]["configMap"]["items"].append({"key": "b", "path": "b"}))),
            ("the CA ConfigMap whole (no items)", dict(ca=CA_CONFIGMAP, mutate=lambda s: s["volumes"][1]["configMap"].pop("items"))),
            ("a CA defaultMode 0777", dict(ca=CA_CONFIGMAP, mutate=lambda s: s["volumes"][1]["configMap"].update(defaultMode=511))),
            ("an optional CA ConfigMap", dict(ca=CA_CONFIGMAP, mutate=lambda s: s["volumes"][1]["configMap"].update(optional=True))),
            ("a Secret named clearance-ca", dict(ca=CA_CONFIGMAP, mutate=lambda s: s["volumes"].__setitem__(1, {"name": "clearance-ca", "secret": {"secretName": "x"}}))),
            ("the volumes in the other order", dict(ca=CA_CONFIGMAP, mutate=lambda s: s["volumes"].reverse())),
            ("a third volume after the CA", dict(ca=CA_CONFIGMAP, mutate=lambda s: (s["volumes"].append({"name": "v", "emptyDir": {}}),
                                                                                    s["containers"][0]["volumeMounts"].append({"name": "v", "mountPath": "/v"})))),
        ]
        for i, (what, kw) in enumerate(cases):
            check("refuse: the labelled Job with " + what, False, sh(["create", "-f", "-"], wait_job(f"wait-bad{i}", **kw), ARGO),
                  "clearance-protected-writes" if deny else None)
            if what != "no PreSync hook annotation":  # the other form has none: its own cases are below
                check("refuse: the ordinary Job with " + what, False, sh(["create", "-f", "-"], sync_job(f"{i:010x}", **kw), ARGO),
                      "clearance-protected-writes" if deny else None)
        check("admit: the wait Job that is no hook", True, sh(["create", "-f", "-"], sync_job("aaaaaaaaa0"), ARGO))
        check("admit: the same of a plugin with trusted keys", True, sh(["create", "-f", "-"], sync_job("aaaaaaaaa1", args=FOUR + TRUST), ARGO))
        for i, (what, kw) in enumerate([
                ("no sync wave", dict(ann={"argocd.argoproj.io/sync-wave": None})),
                ("another sync wave", dict(ann={"argocd.argoproj.io/sync-wave": "0"})),
                ("a Sync hook annotation", dict(ann={"argocd.argoproj.io/hook": "Sync"})),
                ("a Helm hook annotation", dict(ann={"helm.sh/hook": "pre-install"})),
                ("the hook's name", dict(name="clearance-awaiting-approval-aaaaaaaaa2")),
                ("a longer name", dict(name="clearance-awaiting-approval-sync-aaaaaaaaa22")),
                ("its change written out", dict(then=lambda c: c["args"].__setitem__(1, "ch-1"))),
                ("its tree written out", dict(args=FOUR + TRUST, then=lambda c: c["args"].__setitem__(5, "c" * 64))),
                ("its change as its tree", dict(args=FOUR + TRUST, then=lambda c: c["args"].__setitem__(5, "$(CLEARANCE_WAIT_CHANGE)"))),
                ("a variable as its timeout", dict(then=lambda c: c["args"].__setitem__(3, "$(CLEARANCE_WAIT_CHANGE)"))),
                ("neither variable", dict(then=lambda c: c.update(env=c["env"][:2]))),
                ("no variable for its tree", dict(then=lambda c: c.update(env=c["env"][:3]))),
                ("the two variables in the other order", dict(then=lambda c: c.update(env=c["env"][:2] + c["env"][:1:-1]))),
                ("a written change in the variable", dict(then=lambda c: c["env"].__setitem__(2, {"name": "CLEARANCE_WAIT_CHANGE", "value": "ch-1"}))),
                ("another variable from the ConfigMap", dict(then=lambda c: c["env"].__setitem__(2, from_data("CLEARANCE_CA_FILE", "change")))),
                ("the core URL from the ConfigMap", dict(then=lambda c: c["env"].__setitem__(0, from_data("CLEARANCE_URL", "change")))),
                ("an optional reference", dict(then=lambda c: c["env"].__setitem__(2, from_data("CLEARANCE_WAIT_CHANGE", "change", optional=True)))),
                ("another key", dict(then=lambda c: c["env"].__setitem__(3, from_data("CLEARANCE_WAIT_TREE", "change")))),
                ("another ConfigMap", dict(then=lambda c: c.update(env=c["env"][:2] + [from_data("CLEARANCE_WAIT_CHANGE", "change", "mine"),
                                                                                       from_data("CLEARANCE_WAIT_TREE", "tree", "mine")]))),
                ("two ConfigMaps", dict(then=lambda c: c["env"].__setitem__(3, from_data("CLEARANCE_WAIT_TREE", "tree", WAIT_DATA[:-1] + "0")))),
                ("a value from a Secret", dict(then=lambda c: c["env"].__setitem__(2, {"name": "CLEARANCE_WAIT_CHANGE", "valueFrom": {
                    "secretKeyRef": {"name": WAIT_DATA, "key": "change"}}}))),
                ("a fifth variable", dict(then=lambda c: c["env"].append({"name": "X", "value": "y"})))]):
            check("refuse: the ordinary Job with " + what, False, sh(["create", "-f", "-"], sync_job(f"bbbbbbbb{i:02x}", **kw), ARGO),
                  "no clearance.hangar.io/rendered annotation")
        for what, then in (("a variable as its change", lambda c: c["args"].__setitem__(1, "$(CLEARANCE_WAIT_CHANGE)")),
                           ("both variables", lambda c: (c["args"].__setitem__(1, "$(CLEARANCE_WAIT_CHANGE)"), c["env"].extend(
                               [from_data("CLEARANCE_WAIT_CHANGE", "change"), from_data("CLEARANCE_WAIT_TREE", "tree")])))):
            check("refuse: the hook with " + what, False, sh(["create", "-f", "-"], wait_job(
                "wait-reads", mutate=lambda s: then(s["containers"][0])), ARGO), "no clearance.hangar.io/rendered annotation")
            sh(["delete", "job", "wait-reads", "-n", "prot", "--ignore-not-found"])  # Warn lets it land
        check("admit: the ConfigMap that it reads", True, sh(["create", "-f", "-"], wait_data(), ARGO))
        check("admit: the next change in it", True, sh(["apply", "--server-side", "--force-conflicts", "-f", "-"], wait_data(data={"change": "ch-2", "tree": "d" * 64}), ARGO))
        check("admit: the same with immutable false", True, sh(["create", "-f", "-"], wait_data("clearance-awaiting-approval-sync-eeeeeeeeee", immutable=False), ARGO))
        for i, (what, kw) in enumerate([
                ("immutable", dict(immutable=True)),
                ("binaryData", dict(binaryData={"x": "eA=="})),
                ("no data", dict(data={})),
                ("a third key", dict(data={"change": "ch-1", "tree": "c" * 64, "x": "y"})),
                ("no tree", dict(data={"change": "ch-1"})),
                ("another key for its tree", dict(data={"change": "ch-1", "root": "c" * 64})),
                ("an empty change", dict(data={"change": "", "tree": "c" * 64})),
                ("a variable as its change", dict(data={"change": "$(CLEARANCE_URL)", "tree": "c" * 64})),
                ("a second line in its change", dict(data={"change": "ch-1\nch-2", "tree": "c" * 64})),
                ("a tree that is no hash", dict(data={"change": "ch-1", "tree": "sha256:" + "c" * 57})),
                ("the Job's wave", dict(ann={"argocd.argoproj.io/sync-wave": "-1000000000"})),
                ("no wave", dict(ann={"argocd.argoproj.io/sync-wave": None})),
                ("a PreSync hook annotation", dict(ann={"argocd.argoproj.io/hook": "PreSync"})),
                ("a Helm hook annotation", dict(ann={"helm.sh/hook": "pre-install"})),
                ("no label", dict(labels={})),
                ("another label value", dict(labels={"clearance.hangar.io/injected": "yes"})),
                ("another name", dict(name="app-config")),
                ("the hook's name", dict(name="clearance-awaiting-approval-dddddddddd")),
                ("another kind, a Secret", dict(kind="Secret"))]):
            check("refuse: the wait's ConfigMap with " + what, False, sh(["create", "-f", "-"], wait_data(
                **dict({"name": f"clearance-awaiting-approval-sync-ffffffff{i:02x}"}, **kw)), ARGO), "no clearance.hangar.io/rendered annotation")
        check("refuse: an UPDATE that gives the admitted ConfigMap a third key", False,
              sh(["patch", "configmap", WAIT_DATA, "-n", "prot", "--type=merge", "-p", '{"data":{"x":"y"}}'], who=ARGO), "no clearance.hangar.io/rendered annotation")
        check("another writer may change it: the wait is no control, the grant is", True,
              sh(["patch", "configmap", WAIT_DATA, "-n", "prot", "--type=merge", "-p", '{"data":{"change":"ch-3"}}'], who=OTHER))
        check("admit: the Job with the CMP's CA volume and mount", True, sh(["create", "-f", "-"], wait_job("wait-ca", ca=CA_CONFIGMAP), ARGO))
        check("admit: the CA volume with the API server's defaultMode 420", True, sh(["create", "-f", "-"], wait_job(
            "wait-ca420", ca=CA_CONFIGMAP, mutate=lambda s: s["volumes"][1]["configMap"].update(defaultMode=420)), ARGO))
        check("admit: the Job on the previous core URL (one release)", True, sh(["create", "-f", "-"], wait_job(
            "wait-prev", env=[{"name": "CLEARANCE_URL", "value": PREV_URL},
                              {"name": "CLEARANCE_TOKEN_FILE", "value": "/var/run/secrets/tokens/clearance"}]), ARGO))
        check("admit: the Job on the previous wait image (one release)", True,
              sh(["create", "-f", "-"], wait_job("wait-previmg", image=PREV_IMAGE), ARGO))
        check("admit: the previous URL with the CA", True, sh(["create", "-f", "-"], wait_job(
            "wait-prev-ca", ca=CA_CONFIGMAP, env=[{"name": "CLEARANCE_URL", "value": PREV_URL},
                                                   {"name": "CLEARANCE_TOKEN_FILE", "value": "/var/run/secrets/tokens/clearance"}]), ARGO))
        check("not matched: the same Job with another image by another writer", True,
              sh(["create", "-f", "-"], wait_job("wait-other", image="busybox"), OTHER))

        print(f"-- expiry is the agent's: status.valid ({mode})")
        check("the agent marks the grant expired", True, sh(["patch", "clearancegrant", "g1", "-n", "prot", "--subresource=status",
              "--type=merge", "-p", '{"status":{"valid":false,"reason":"expired"}}'], who=AGENT))
        check("refuse: a listed object under an expired (invalid) grant", False,
              sh(["patch", "configmap", "app-cm", "-n", "prot", "--type=merge", "-p", '{"data":{"k":"v3"}}'], who=ARGO),
              "is not valid")
        check("the agent clears status altogether (never verified)", True, sh(["patch", "clearancegrant", "g1", "-n", "prot",
              "--subresource=status", "--type=json", "-p", '[{"op":"remove","path":"/status/valid"}]'], who=AGENT))
        check("refuse: a grant with no status.valid (has() guard on status)", False,
              sh(["patch", "configmap", "app-cm", "-n", "prot", "--type=merge", "-p", '{"data":{"k":"v4"}}'], who=ARGO), "is not valid")
        sh(["patch", "clearancegrant", "g1", "-n", "prot", "--subresource=status", "--type=merge", "-p", '{"status":{"valid":true}}'], who=AGENT)

        print(f"-- the running tree beside the active grant: carried trees ({mode})")
        # g1 is the active grant (the newest cleared change, not merged yet): its own objects are the NEW tree, at H1.
        # The tree still running is stamped H3 (app-cm) and is carried by g1 from its own, still live, clearance.
        def stamp(h):
            return sh(["patch", "configmap", "app-cm", "-n", "prot", "--type=merge", "-p",
                       '{"metadata":{"annotations":{"clearance.hangar.io/rendered":"' + h + '"}}}'], who=ARGO)
        def carry(doc):
            return sh(["patch", "clearancegrant", "g1", "-n", "prot", "--type=merge", "-p", json.dumps({"spec": {"carried": doc}})], who=AGENT)
        carried = [{"change": "ch-old", "tree": "e" * 64, "expiresAt": "2099-01-01T00:00:00Z",
                    "objects": {"/ConfigMap/app-cm": {"rendered": H3}, "/ConfigMap/old-only": {"rendered": H3}}}]
        check("refuse: the running tree's hash while no grant carries it (the gap this closes)", False, stamp(H3), "at " + H3)
        check("the agent writes a carried tree onto the active grant", True, carry(carried))
        check("admit: self-heal re-applies the running tree (its hash, carried) while a newer change is active", True, stamp(H3))
        check("admit: the new tree syncs (the active grant's own hash)", True, stamp(H1))
        check("admit: a rollback to the live cleared tree (carried hash again)", True, stamp(H3))
        check("admit: a carried object the active grant does not list at all", True, sh(["create", "-f", "-"], cm("old-only", H3), ARGO))
        check("refuse: a hash neither the grant nor a carried tree lists", False, stamp(H2), "at " + H2)
        check("refuse: a carried hash does not admit another object (keyed per object)", False,
              sh(["create", "-f", "-"], cm("old-other", H3), ARGO), "does not list /ConfigMap/old-other")
        check("refuse: the carried object at the active grant's hash for ANOTHER object (no cross-key)", False,
              sh(["create", "-f", "-"], cm("old-only-2", H1), ARGO), "does not list")
        check("the agent drops the carried tree when its clearance expires", True, carry(None))
        check("refuse: the running tree once its clearance is gone (expired)", False, stamp(H3), "at " + H3)
        check("admit: the new tree still syncs after the carried tree is gone", True, stamp(H1))
        check("an empty carried list is accepted", True, carry([]))
        if deny:  # the CRD's schema is the same in both modes
            check("the CRD refuses a carried entry with no hash", False,
                  carry([{"change": "ch-x", "expiresAt": "2099-01-01T00:00:00Z", "objects": {"/ConfigMap/x": {"changed": True}}}]), "rendered")
        sh(["delete", "configmap", "old-only", "-n", "prot", "--ignore-not-found"])
        sh(["delete", "configmap", "old-other", "-n", "prot", "--ignore-not-found"])
        sh(["delete", "configmap", "old-only-2", "-n", "prot", "--ignore-not-found"])

        print(f"-- one active grant per namespace; no active grant ({mode})")
        sh(["create", "-f", "-"], grant("g2", {"/ConfigMap/other": H1}), AGENT)
        sh(["patch", "clearancegrant", "g2", "-n", "prot", "--subresource=status", "--type=merge", "-p", '{"status":{"valid":true}}'], who=AGENT)
        check("refuse: two active grants, each must pass (the object is in one only)", False,
              sh(["patch", "configmap", "app-cm", "-n", "prot", "--type=merge", "-p", '{"data":{"k":"v5"}}'], who=ARGO), "does not list")
        sh(["label", "clearancegrant", "g2", "-n", "prot", "clearance.hangar.io/active-"], who=AGENT)
        check("admit again once the agent leaves one active grant", True,
              sh(["patch", "configmap", "app-cm", "-n", "prot", "--type=merge", "-p", '{"data":{"k":"v6"}}'], who=ARGO))
        # What a lapsed clearance costs a running application (issue 691): the pod its ReplicaSet makes, after a node is lost.
        need(["create", "-f", "-"], {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": "default", "namespace": "prot"}})
        def replica_pod(name):
            return sh(["create", "-f", "-"], {"apiVersion": "v1", "kind": "Pod",
                "metadata": {"name": name, "namespace": "prot", "ownerReferences": [
                    {"apiVersion": "apps/v1", "kind": "ReplicaSet", "name": "web", "uid": "0-0", "controller": True}]},
                "spec": {"containers": [{"name": "c", "image": "busybox"}]}}, RSC)
        check("admit: a ReplicaSet's pod while the namespace has its active grant", True, replica_pod("web-abc12"))
        sh(["label", "clearancegrant", "g1", "-n", "prot", "clearance.hangar.io/active-"], who=AGENT)
        r = replica_pod("web-def34")
        good = r[0] == (not deny) and (not deny or "clearance-protected-writes" in r[1])
        results.append(good)
        print(("PASS " if good else "FAIL ") + f"[{mode}] no active grant: a ReplicaSet's pod is {'refused' if deny else 'admitted'}"
              + ("" if good else "\n     " + r[1][:300]))
        # Deny: a missing param is a binding error and refuses; Warn: parameterNotFoundAction Allow admits, silently.
        r = sh(["create", "-f", "-"], cm("no-grant", H3), ARGO)
        results.append(r[0] == (not deny))
        print(("PASS " if r[0] == (not deny) else "FAIL ") +
              f"[{mode}] no active grant: {'refused (parameterNotFoundAction Deny)' if deny else 'admitted (parameterNotFoundAction Allow)'}"
              + ("" if r[0] == (not deny) else "\n     " + r[1][:300]))

        # So a dry run is no exception there: the param is looked for before the condition that lets one through is read.
        r = sh(["create", "--dry-run=server", "-f", "-"], cm("no-grant-dry", H3), ARGO)
        results.append(r[0] == (not deny))
        print(("PASS " if r[0] == (not deny) else "FAIL ") +
              f"[{mode}] no active grant: a dry run by Argo is {'refused too (the param resolves before matchConditions)' if deny else 'admitted'}"
              + ("" if r[0] == (not deny) else "\n     " + r[1][:300]))
        # The wait Jobs need the grant too: the missing param refuses before the exemption is read. So a held first sync into a protected
        # namespace that has no grant yet is refused as a whole, and does not wait.
        for what, doc in (("the PreSync wait Job", wait_job("wait-no-grant")), ("the wait Job that is no hook", sync_job("ccccccccc0")),
                          ("its ConfigMap", wait_data("clearance-awaiting-approval-sync-ccccccccc1"))):
            r = sh(["create", "-f", "-"], doc, ARGO)
            good = r[0] == (not deny) and (not deny or "clearance-protected-writes" in r[1])
            results.append(good)
            print(("PASS " if good else "FAIL ") + f"[{mode}] no active grant: {what} is {'refused' if deny else 'admitted'}"
                  + ("" if good else "\n     " + r[1][:300]))

        r = sh(["create", "-f", "-"], cm("by-other-2"), OTHER)
        results.append(r[0] == (not deny))
        print(("PASS " if r[0] == (not deny) else "FAIL ") +
              f"[{mode}] no active grant, another writer: {'refused too (the param resolves before matchConditions)' if deny else 'admitted'}")
        r = sh(["create", "-f", "-"], grant("g3", {}), AGENT)
        results.append(r[0])
        print(("PASS " if r[0] else "FAIL ") + f"[{mode}] no active grant: the agent can still create a grant (excluded from the policy)")
        sh(["delete", "clearancegrant", "g3", "-n", "prot"], who=AGENT)

        print(f"-- the wait Job in a namespace that is labelled before it ever had a grant (issue 799) ({mode})")
        # The first sync of a new application in a namespace that already has the label: Argo CD creates the wait Job first, and no
        # change was cleared yet, so there is no grant. The Job's exemption is a rule inside the policy, and with Deny a missing
        # param refuses the write before any rule is read. This shows what the policy does today, not what it should do.
        need(["create", "-f", "-"], {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "fresh", "labels": {"clearance.hangar.io/protected": "true"}}})
        def first_wait():
            return sh(["create", "--dry-run=server", "-f", "-"], wait_job("wait-first", ns="fresh"), ARGO)
        def admitted(r):
            return r[0] and "Warning: Validation failed" not in r[1]
        r = first_wait()
        good = (not r[0] and "clearance-protected-writes" in r[1] and "no params found" in r[1]) if deny else admitted(r)
        results.append(good)
        print(("PASS " if good else "FAIL ") + f"[{mode}] no grant yet: our wait Job is {'refused (parameterNotFoundAction Deny)' if deny else 'admitted'}"
              + ("" if good else "\n     " + r[1][:300]))
        # The control: the same Job passes once the namespace has an active grant, so only the missing grant refused it.
        need(["create", "-f", "-"], grant("g-first", {"/ConfigMap/other": H1}, ns="fresh"), AGENT)
        need(["patch", "clearancegrant", "g-first", "-n", "fresh", "--subresource=status", "--type=merge", "-p", '{"status":{"valid":true}}'], who=AGENT)
        for _ in range(30):  # the API server's copy of the grants needs a moment
            r = first_wait()
            if admitted(r):
                break
            time.sleep(1)
        good = admitted(r)
        results.append(good)
        print(("PASS " if good else "FAIL ") + f"[{mode}] the same wait Job is admitted once the namespace has an active grant"
              + ("" if good else "\n     " + r[1][:300]))

        print(f"-- the merged grant of a namespace two Applications share (G-ARGO-10c) ({mode})")
        # The agent builds ONE grant per namespace, named clearance-merged, from the cleared trees of every protected
        # Application that targets it, and labels the namespace only after the grant is active and valid.
        def mcm(name, h, ns="shared"):
            return cm(name, h, ns=ns)
        def mgrant(objects, carried=None):
            g = grant("clearance-merged", objects, ns="shared")
            g["metadata"]["labels"]["clearance.hangar.io/merged"] = "true"
            g["metadata"]["labels"]["app.kubernetes.io/managed-by"] = "clearance-argocd-agent"
            g["spec"]["clearance"] = {"id": "merged", "tier": 1}
            for key, o in g["spec"]["objects"].items():  # the owner of each object (display; admission does not read it)
                o["app"] = "argocd/" + key.split("/")[-1]
                o["expiresAt"] = "2099-01-01T00:00:00Z"  # the agent drops the object at this time; admission has no clock
            if carried:
                g["spec"]["carried"] = carried
            return g
        need(["create", "-f", "-"], {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "shared"}})
        check("the agent writes the merged grant while the namespace is not labelled", True,
              sh(["create", "-f", "-"], mgrant({"/ConfigMap/web-cfg": H1, "apps/Deployment/web": H2, "apps/Deployment/api": H3},
                 [{"change": "ch-web-old", "tree": "e" * 64, "expiresAt": "2099-01-01T00:00:00Z",
                   "objects": {"/ConfigMap/web-cfg": {"rendered": H3}}}]), AGENT))
        check("the agent marks it valid before it labels the namespace", True,
              sh(["patch", "clearancegrant", "clearance-merged", "-n", "shared", "--subresource=status", "--type=merge",
                  "-p", '{"status":{"valid":true,"reason":"verified"}}'], who=AGENT))
        check("not matched yet: Argo writes anything in the unlabelled namespace", True, sh(["create", "-f", "-"], mcm("anything", H3), ARGO))
        sh(["delete", "configmap", "anything", "-n", "shared", "--ignore-not-found"])
        need(["label", "namespace", "shared", "clearance.hangar.io/protected=true", "clearance.hangar.io/protected-by=optin"])
        check("admit: the first Application's ConfigMap at its hash", True, sh(["create", "-f", "-"], mcm("web-cfg", H1), ARGO))
        check("admit: the first Application's Deployment", True, sh(["create", "-f", "-"], deploy("web", H2, ns="shared"), ARGO))
        check("admit: the second Application's Deployment, same grant", True, sh(["create", "-f", "-"], deploy("api", H3, ns="shared"), ARGO))
        check("admit: the first Application's older cleared tree (carried)", True,
              sh(["patch", "configmap", "web-cfg", "-n", "shared", "--type=merge", "-p",
                  '{"metadata":{"annotations":{"clearance.hangar.io/rendered":"' + H3 + '"}}}'], who=ARGO))
        check("refuse: an object no protected Application's clearance lists", False, sh(["create", "-f", "-"], mcm("stranger", H1), ARGO),
              "does not list /ConfigMap/stranger")
        check("refuse: a listed Deployment at a hash nobody cleared for it", False,
              sh(["patch", "deployment", "web", "-n", "shared", "--type=merge", "-p",
                  '{"metadata":{"annotations":{"clearance.hangar.io/rendered":"' + H1 + '"}}}'], who=ARGO), "at " + H1)
        sh(["delete", "configmap", "web-cfg", "-n", "shared", "--ignore-not-found"])
        sh(["delete", "deployment", "web", "api", "-n", "shared", "--ignore-not-found"])
        # The order the agent keeps on removal: the label comes off first, then the grant goes. The state it never makes
        # (labelled, no grant) refuses everything Argo writes there under Deny, which is why the label goes first.
        sh(["delete", "clearancegrant", "clearance-merged", "-n", "shared"], who=AGENT)
        r = sh(["create", "-f", "-"], mcm("no-grant-here", H1), ARGO)
        results.append(r[0] == (not deny))
        print(("PASS " if r[0] == (not deny) else "FAIL ") +
              f"[{mode}] labelled with no merged grant: {'refused: the agent never leaves a namespace here' if deny else 'admitted (Warn)'}")
        sh(["delete", "configmap", "no-grant-here", "-n", "shared", "--ignore-not-found"])
        need(["label", "namespace", "shared", "clearance.hangar.io/protected-", "clearance.hangar.io/protected-by-"])
        check("after the label is off, Argo writes in the namespace freely again", True, sh(["create", "-f", "-"], mcm("free", H1), ARGO))
        sh(["delete", "configmap", "free", "-n", "shared", "--ignore-not-found"])

        print(f"-- I-44: an expired grant still marked valid; the CREATE-only clock (option 2') ({mode})")
        # The defect: the agent stopped, so a grant past spec.expiresAt is still valid and active. As shipped (the clock off)
        # the policy admits; with the clock on it refuses a CREATE, and still admits an UPDATE (no clock there: the webhook's).
        sh(["label", "clearancegrant", "g1", "-n", "prot", "clearance.hangar.io/active=true", "--overwrite"], who=AGENT)
        sh(["patch", "clearancegrant", "g1", "-n", "prot", "--type=merge", "-p",
            '{"spec":{"expiresAt":"2020-01-01T00:00:00Z","objects":{"/ConfigMap/fresh":{"rendered":"' + H1 + '","changed":true}}}}'], who=AGENT)
        sh(["patch", "clearancegrant", "g1", "-n", "prot", "--subresource=status", "--type=merge", "-p", '{"status":{"valid":true}}'], who=AGENT)
        def fresh(**extra):
            """Argo creates the ConfigMap `fresh`. A real write, so the one before it is deleted first."""
            need(["delete", "configmap", "fresh", "-n", "prot", "--ignore-not-found"])
            return sh(["create", "-f", "-"], cm("fresh", H1, **extra), ARGO)
        check("the clock off (as shipped): a CREATE under an expired, still-valid grant is admitted (I-44)", True, fresh())
        need(["apply", "-f", "-"], {"apiVersion": "v1", "kind": "List", "items": load_policies(deny, create_clock=True)})
        def clock_on():
            for _ in range(60):
                ok, out = fresh()
                if "the CREATE-only clock" in out:
                    return
                time.sleep(1)
            raise RuntimeError("the CREATE-only clock never took effect: " + out)
        clock_on()
        check("the clock on: a CREATE after the grant's expiresAt is refused", False, fresh(), "expired before this create")
        check("the clock on: an UPDATE is not checked by it (creationTimestamp is the original)", True,
              sh(["patch", "configmap", "app-cm", "-n", "prot", "--type=merge", "-p", '{"data":{"k":"v-clock"}}'], who=ARGO))
        check("the clock on: the wait Job (exempt) is still admitted", True,
              sh(["create", "-f", "-"], wait_job("wait-clock"), ARGO))
        sh(["patch", "clearancegrant", "g1", "-n", "prot", "--type=merge", "-p", '{"spec":{"expiresAt":"2099-01-01T00:00:00Z"}}'], who=AGENT)
        check("the clock on: a CREATE before the grant's expiresAt is admitted", True, fresh())
        check("the clock on: a client-sent creationTimestamp in the past changes nothing (the API server overwrites it)", True,
              fresh(creationTimestamp="2019-01-01T00:00:00Z"))
        sh(["patch", "clearancegrant", "g1", "-n", "prot", "--type=merge", "-p", '{"spec":{"expiresAt":"2020-01-01T00:00:00Z"}}'], who=AGENT)
        time.sleep(1)
        check("the clock on: a client-sent creationTimestamp in the future does not rescue an expired grant", False,
              fresh(creationTimestamp="2099-06-01T00:00:00Z"), "expired before this create")
        sh(["patch", "clearancegrant", "g1", "-n", "prot", "--type=merge", "-p", '{"spec":{"expiresAt":"2099-01-01T00:00:00Z"}}'], who=AGENT)
        need(["apply", "-f", "-"], {"apiVersion": "v1", "kind": "List", "items": load_policies(deny)})
        time.sleep(2)

        print(f"-- a protected namespace with grants in it is deleted ({mode})")
        # No kube-controller-manager runs here, so this test does what its namespace controller does, as that controller:
        # a DeleteCollection of each resource in the namespace, then the finalize subresource drops the "kubernetes"
        # finalizer, and the namespace is gone.
        need(["create", "-f", "-"], {"apiVersion": "v1", "kind": "Namespace",
                                     "metadata": {"name": "doomed", "labels": {"clearance.hangar.io/protected": "true"}}})
        need(["create", "-f", "-"], grant("d1", {"/ConfigMap/d-cm": H1}, ns="doomed"), AGENT)
        need(["create", "-f", "-"], grant("d2", {}, active=False, ns="doomed"), AGENT)
        need(["create", "-f", "-"], cm("d-cm", H1, ns="doomed"))
        need(["delete", "namespace", "doomed", "--wait=false"])
        ok, out = sh(["get", "namespace", "doomed", "-o", "jsonpath={.status.phase}"])
        results.append(ok and out == "Terminating")
        print(("PASS " if ok and out == "Terminating" else "FAIL ") + f"[{mode}] the deleted namespace is Terminating: {out[:200]}")
        check("the namespace controller deletes every grant in the namespace (DeleteCollection)", True,
              sh(["delete", "--raw", "/apis/clearance.hangar.io/v1/namespaces/doomed/clearancegrants"], who=NSC))
        check("the namespace controller deletes the namespace's ConfigMaps (DeleteCollection)", True,
              sh(["delete", "--raw", "/api/v1/namespaces/doomed/configmaps"], who=NSC))
        ok, out = sh(["get", "clearancegrants,configmaps", "-n", "doomed", "-o", "name"])
        results.append(ok and out == "")
        print(("PASS " if ok and out == "" else "FAIL ") + f"[{mode}] the namespace is empty: {out[:200]}")
        ok, out = sh(["get", "namespace", "doomed", "-o", "json"])
        ns = json.loads(out) if ok else {"spec": {}}
        ns["spec"]["finalizers"] = []
        check("the namespace controller finalizes the namespace", True,
              sh(["replace", "--raw", "/api/v1/namespaces/doomed/finalize", "-f", "-"], ns, NSC))
        gone = False
        for _ in range(30):
            ok, out = k.kubectl(["get", "namespace", "doomed"])
            if not ok and "NotFound" in out:
                gone = True
                break
            time.sleep(1)
        results.append(gone)
        print(("PASS " if gone else "FAIL ") + f"[{mode}] the namespace leaves Terminating (it is gone)")

        print(f"-- audit annotation names the grant checked ({mode})")
        sh(["label", "clearancegrant", "g1", "-n", "prot", "clearance.hangar.io/active=true"], who=AGENT)
        sh(["patch", "configmap", "app-cm", "-n", "prot", "--type=merge", "-p", '{"data":{"k":"v7"}}'], who=ARGO)
        time.sleep(1)
        found = False
        if k.audit.exists():
            for line in k.audit.read_text().splitlines():
                if '"clearance-protected-writes' in line and "/grant" in line:
                    ev = json.loads(line)
                    found = found or any(v == "g1" for kk, v in ev.get("annotations", {}).items() if kk.endswith("/grant"))
        results.append(found)
        print(("PASS " if found else "FAIL ") + f"[{mode}] audit annotation grant=g1 in the audit log")

    results.append(not cel_errors)
    print(("PASS " if not cel_errors else "FAIL ") + f"[{mode}] no CEL evaluation error in any response" + ("" if not cel_errors else "\n" + cel_errors[0]))
    return results


def run_bypass(deny):
    """X5/D1: the known ways around the protected-writes policy, each asserted as the policy really answers (refused in Deny,
    admitted with a warning in Warn), or admitted where the design lets it through. A case that lets something through the
    docs would not expect is printed with "GAP:" and passes on current behaviour, so it shows in the log and in the PR."""
    mode = "Deny" if deny else "Warn"
    results = []
    gaps = []
    cel_errors = []
    stamp_key = "clearance.hangar.io/rendered"
    with Apiserver(os.environ["KUBEBUILDER_ASSETS"]) as k:
        def sh(args, doc=None, who=None):
            ok, out = k.kubectl(args, doc, who)
            if is_cel_error(out):  # a CEL evaluation error is not a policy refusal: fail the run on it, in both modes
                cel_errors.append(out)
            return ok, out

        def check(name, want, got, expect_text=None, gap=None):
            """want: True = admitted, False = refused (an admit with a warning in Warn). gap: a one-line note, printed as GAP:."""
            ok, out = got
            warn = False
            if not deny and want is False:
                want, warn = True, True
            warned = "Warning: Validation failed" in out
            good = ok == want and (not expect_text or expect_text in out) and (warned == warn if want else True)
            results.append(good)
            print(("PASS " if good else "FAIL ") + f"[{mode}/bypass] {name}" + ("" if good else f"\n     ok={ok} warned={warned} out={out[:400]}"))
            if gap and good:
                gaps.append(name)
                print(f"     GAP: {gap}")

        def need(args, doc=None, who=None):
            ok, out = sh(args, doc, who)
            if not ok:
                raise RuntimeError(f"setup failed: {args}: {out}")

        def patch_cm(name, patch, who=ARGO, ns="prot", ptype="merge", dry=False):
            return sh(["patch", "configmap", name, "-n", ns, "--type=" + ptype, "-p", json.dumps(patch)] + (["--dry-run=server"] if dry else []), who=who)

        def restamp(name):  # Warn lets a refused write land: put the object back at its listed hash
            sh(["apply", "-f", "-"], cm(name, H1))

        need(["apply", "-f", str(HERE / "clearancegrant-crd.yaml")])
        need(["wait", "--for=condition=Established", "crd/clearancegrants.clearance.hangar.io", "--timeout=60s"])
        other_ns_argo = "system:serviceaccount:other-ns:argocd-application-controller"
        same_ns_sa = "system:serviceaccount:argocd-apps:some-other-sa"
        other_ns_agent = "system:serviceaccount:other-ns:clearance-argocd-agent"
        for who in (ARGO, AGENT, OTHER, other_ns_argo, same_ns_sa, other_ns_agent, KCM, HPA, PERSON):
            need(["create", "clusterrolebinding", "t-" + who.replace(":", "-"), "--clusterrole=cluster-admin", "--user=" + who])
        need(["create", "-f", "-"], {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "prot", "labels": {"clearance.hangar.io/protected": "true"}}})
        need(["create", "-f", "-"], {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "open"}})
        # no controller-manager runs here: the pod below needs the default service account its admission looks up
        need(["create", "-f", "-"], {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": "default", "namespace": "prot"}})
        need(["apply", "-f", "-"], {"apiVersion": "v1", "kind": "List", "items": load_policies(deny)})
        for _ in range(60):
            ok, out = k.kubectl(["create", "-f", "-"], grant("probe", {}), OTHER)
            if (not ok and "only the Clearance grant-sync agent" in out) or (ok and "Warning:" in out):
                k.kubectl(["delete", "clearancegrant", "probe", "-n", "prot"], as_user=AGENT)
                break
            if ok:
                k.kubectl(["delete", "clearancegrant", "probe", "-n", "prot"], as_user=AGENT)
            time.sleep(1)
        time.sleep(2)
        need(["create", "-f", "-"], grant("g1", {"/ConfigMap/app-cm": H1, "apps/Deployment/web": H2, "/ConfigMap/ok": H1}), AGENT)
        need(["patch", "clearancegrant", "g1", "-n", "prot", "--subresource=status", "--type=merge", "-p",
              '{"status":{"valid":true,"reason":"verified"}}'], who=AGENT)
        need(["create", "-f", "-"], cm("app-cm", H1), ARGO)
        need(["create", "-f", "-"], deploy("web", H2), ARGO)
        need(["create", "-f", "-"], deploy("free-web", H2, ns="open"), ARGO)
        # clearance-argocd-limits has no param: wait until it answers (an Endpoints write as Argo is refused or warned about)
        for i in range(60):
            ok, out = k.kubectl(["create", "-f", "-"], endpoints(f"limits-probe-{i}"), ARGO)
            if "clearance-argocd-limits" in out:  # refused (Deny) or warned about (Warn)
                break
            time.sleep(1)
        else:
            raise RuntimeError("clearance-argocd-limits never took effect: " + out)

        print(f"-- who is matched: other identities, the same names in another namespace ({mode})")
        check("not matched: a service account in Argo's namespace with another name writes an unstamped object", True,
              sh(["create", "-f", "-"], cm("by-same-ns-sa"), same_ns_sa))
        check("not matched: the controller's name in ANOTHER namespace writes an unstamped object", True,
              sh(["create", "-f", "-"], cm("by-other-ns-argo"), other_ns_argo))
        check("not matched: the agent's service account writes an unstamped object in a protected namespace", True,
              sh(["create", "-f", "-"], cm("by-agent"), AGENT))
        check("refuse: the agent's name in another namespace cannot create a grant", False,
              sh(["create", "-f", "-"], grant("evil", {"/ConfigMap/x": H1}), other_ns_agent), "only the Clearance grant-sync agent")
        sh(["delete", "clearancegrant", "evil", "-n", "prot", "--ignore-not-found"], who=AGENT)
        check("refuse: Argo's controller cannot create its own grant (the grant is excluded from the protected-writes policy only)", False,
              sh(["create", "-f", "-"], grant("by-argo", {"/ConfigMap/x": H1}), ARGO), "only the Clearance grant-sync agent")
        sh(["delete", "clearancegrant", "by-argo", "-n", "prot", "--ignore-not-found"], who=AGENT)
        check("refuse: Argo's controller cannot write status.valid on the grant", False,
              sh(["patch", "clearancegrant", "g1", "-n", "prot", "--subresource=status", "--type=merge", "-p",
                  '{"status":{"valid":true}}'], who=ARGO),
              # refused by clearance-grant-writer and by clearance-argocd-limits (a subresource); Deny shows whichever answers first
              "ValidatingAdmissionPolicy 'clearance-")
        check("refuse: Argo's controller cannot edit the grant's objects (add a key it wants admitted)", False,
              sh(["patch", "clearancegrant", "g1", "-n", "prot", "--type=merge", "-p",
                  json.dumps({"spec": {"objects": {"/ConfigMap/sneak": {"rendered": H3, "changed": True}}}})], who=ARGO),
              "only the Clearance grant-sync agent")
        check("refuse: Argo's controller cannot relabel a second grant active", False,
              sh(["label", "clearancegrant", "g1", "-n", "prot", "x=y"], who=ARGO), "only the Clearance grant-sync agent")
        # Warn lets the refused edits above land: the agent puts the grant back
        sh(["patch", "clearancegrant", "g1", "-n", "prot", "--type=json", "-p",
            '[{"op":"remove","path":"/spec/objects/~1ConfigMap~1sneak"}]'], who=AGENT)
        sh(["label", "clearancegrant", "g1", "-n", "prot", "x-"], who=AGENT)
        sh(["patch", "clearancegrant", "g1", "-n", "prot", "--subresource=status", "--type=merge", "-p", '{"status":{"valid":true}}'], who=AGENT)

        print(f"-- the stamp and its binding to the object ({mode})")
        # The key is <group>/<kind>/<name>: a listed name under another kind or group is another key.
        check("refuse: a Secret named like a listed ConfigMap, at the listed hash (kind is part of the key)", False,
              sh(["create", "-f", "-"], {"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "app-cm", "namespace": "prot",
                 "annotations": {stamp_key: H1}}, "stringData": {"k": "v"}}, ARGO), "does not list /Secret/app-cm")
        check("refuse: a Deployment named like a listed ConfigMap, at the listed hash", False,
              sh(["create", "-f", "-"], deploy("app-cm", H1), ARGO), "does not list apps/Deployment/app-cm")
        check("refuse: a ConfigMap named like the listed Deployment, at that Deployment's hash (no cross-kind)", False,
              sh(["create", "-f", "-"], cm("web", H2), ARGO), "does not list /ConfigMap/web")
        for what, val in (("an uppercase hash", H1.upper()), ("a hash with a trailing space", H1 + " "), ("a truncated hash", H1[:63]),
                          ("an empty stamp", "")):
            doc = cm("ok", None)
            doc["metadata"]["annotations"] = {stamp_key: val}
            check(f"refuse: the listed name with {what}", False, sh(["create", "-f", "-"], doc, ARGO),
                  "no clearance.hangar.io/rendered annotation" if val == "" else "does not list /ConfigMap/ok")
            sh(["delete", "configmap", "ok", "-n", "prot", "--ignore-not-found"])  # Warn lets the write land
        sh(["delete", "configmap", "ok", "-n", "prot", "--ignore-not-found"])
        doc = cm("ok", None)
        doc["metadata"]["annotations"] = {"clearance.hangar.io/Rendered": H1, "example.com/rendered": H1}
        check("refuse: a lookalike annotation key (case, another domain) is not the stamp", False, sh(["create", "-f", "-"], doc, ARGO),
              "no clearance.hangar.io/rendered annotation")
        sh(["delete", "configmap", "ok", "-n", "prot", "--ignore-not-found"])
        doc = cm("ok", None, labels={"clearance.hangar.io/rendered": H1[:63]})
        check("refuse: the stamp as a label instead of an annotation", False, sh(["create", "-f", "-"], doc, ARGO),
              "no clearance.hangar.io/rendered annotation")
        sh(["delete", "configmap", "ok", "-n", "prot", "--ignore-not-found"])
        check("refuse: an update that drops the stamp (JSON patch remove)", False,
              patch_cm("app-cm", [{"op": "remove", "path": "/metadata/annotations/clearance.hangar.io~1rendered"}], ptype="json"),
              "no clearance.hangar.io/rendered annotation")
        restamp("app-cm")
        check("refuse: an update that blanks the stamp (merge patch to empty)", False,
              patch_cm("app-cm", {"metadata": {"annotations": {stamp_key: ""}}}), "no clearance.hangar.io/rendered annotation")
        restamp("app-cm")
        check("refuse: an update that nulls the stamp (merge patch null deletes it)", False,
              patch_cm("app-cm", {"metadata": {"annotations": {stamp_key: None}}}), "no clearance.hangar.io/rendered annotation")
        restamp("app-cm")
        check("refuse: a full replace (PUT) with no annotations at all", False,
              sh(["replace", "-f", "-"], cm("app-cm"), ARGO), "no clearance.hangar.io/rendered annotation")
        restamp("app-cm")
        check("refuse: a replace that keeps the stamp of another listed object (the hash is per key)", False,
              sh(["replace", "-f", "-"], cm("app-cm", H2), ARGO), "at " + H2)
        restamp("app-cm")
        check("admit: the listed object at its hash with other content (the policy does not bind the content)", True,
              sh(["apply", "-f", "-"], dict(cm("app-cm", H1), data={"k": "changed-by-argo", "extra": "x"}), ARGO),
              gap="the stamp's content is not checked (docs/gate.md, Not checked by the policy): anyone running as Argo's controller "
                  "can write any content under a listed key at its listed hash; the CMP's digest and the agent's drift scan are the check "
                  "(tracked by the architect (M-88))")
        sh(["apply", "-f", "-"], cm("app-cm", H1))
        check("a label edit on the object does not matter: the listed object keeps admitting with extra labels", True,
              patch_cm("app-cm", {"metadata": {"labels": {"x": "y"}}}))
        check("refuse: the wait Job's label and hook on a ConfigMap, nothing else (a marker alone exempts nothing)", False,
              sh(["create", "-f", "-"], cm("fake-wait", None, labels={"clearance.hangar.io/injected": "wait"}), ARGO),
              "no clearance.hangar.io/rendered annotation")

        print(f"-- the wait Job exemption abused ({mode})")
        marker = {"clearance.hangar.io/injected": "wait"}
        hook = {"argocd.argoproj.io/hook": "PreSync"}
        check("refuse: a ConfigMap with the Job's label and hook annotation", False,
              sh(["create", "-f", "-"], cm("fake-wait2", None, labels=marker, annotations=hook), ARGO), "no clearance.hangar.io/rendered annotation")
        check("refuse: a Deployment with the Job's label and hook annotation", False,
              sh(["create", "-f", "-"], dict(deploy("fake-dep", H3), metadata={"name": "fake-dep", "namespace": "prot", "labels": marker,
                                                                              "annotations": dict(hook, **{stamp_key: H3})}), ARGO),
              "does not list apps/Deployment/fake-dep")
        cron = wait_job("fake-cron")
        cron.update(kind="CronJob", apiVersion="batch/v1", spec={"schedule": "* * * * *", "jobTemplate": {"spec": cron["spec"]}})
        check("refuse: a CronJob that wraps the exact wait Job (kind is not Job)", False, sh(["create", "-f", "-"], cron, ARGO),
              "no clearance.hangar.io/rendered annotation")
        pod = {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "fake-pod", "namespace": "prot", "labels": marker, "annotations": hook},
               "spec": wait_job("x")["spec"]["template"]["spec"]}
        check("refuse: a bare Pod with the wait Job's pod spec, label and hook", False, sh(["create", "-f", "-"], pod, ARGO),
              "no clearance.hangar.io/rendered annotation")
        need(["create", "-f", "-"], wait_job("wait-ok"), ARGO)
        check("admit: the label and hook annotation are still there on an annotation-only update of the admitted Job", True,
              sh(["annotate", "job", "wait-ok", "-n", "prot", "note=1"], who=ARGO))
        # The API server copies the pod template's labels onto a Job that has none, so the label only comes off while another stays.
        sh(["label", "job", "wait-ok", "-n", "prot", "x=y"])
        check("refuse: an UPDATE of the admitted Job that removes the injected label (no stamp, no longer exempt)", False,
              sh(["label", "job", "wait-ok", "-n", "prot", "clearance.hangar.io/injected-"], who=ARGO), "no clearance.hangar.io/rendered annotation")
        check("refuse: an UPDATE of the admitted Job that sets the injected label to another value", False,
              sh(["label", "job", "wait-ok", "-n", "prot", "clearance.hangar.io/injected=other", "--overwrite"], who=ARGO),
              "no clearance.hangar.io/rendered annotation")
        sh(["label", "job", "wait-ok", "-n", "prot", "clearance.hangar.io/injected=wait", "--overwrite"])
        check("refuse: an UPDATE of the admitted Job that changes the hook annotation", False,
              sh(["annotate", "job", "wait-ok", "-n", "prot", "argocd.argoproj.io/hook=Sync", "--overwrite"], who=ARGO),
              "no clearance.hangar.io/rendered annotation")
        sh(["annotate", "job", "wait-ok", "-n", "prot", "argocd.argoproj.io/hook=PreSync", "--overwrite"])
        check("refuse: the wait Job with manualSelector true and its own selector", False,
              sh(["create", "-f", "-"], wait_job("wait-selector", job={"manualSelector": True, "selector": {"matchLabels": marker},
                 "template": {"metadata": {"labels": marker}, "spec": wait_job("x")["spec"]["template"]["spec"]}}), ARGO),
              "clearance-protected-writes" if deny else None)
        check("admit: the wait Job with labels and annotations on its pod template", True,
              sh(["create", "-f", "-"], wait_job("wait-tmpl-meta", job={"template": {"metadata": {"labels": marker, "annotations": {"x": "y"}},
                 "spec": wait_job("x")["spec"]["template"]["spec"]}}), ARGO),
              gap="the exemption allowlists Job spec, pod spec and container fields but not metadata: extra annotations or labels on the "
                  "pod template are admitted (tracked by the architect (M-88))")
        doc = wait_job("wait-extra-ann")
        doc["metadata"]["annotations"]["example.com/extra"] = "1"
        doc["metadata"]["labels"]["example.com/extra"] = "1"
        check("admit: the wait Job with an extra Job annotation and label", True, sh(["create", "-f", "-"], doc, ARGO),
              gap="Job metadata (annotations, labels, ownerReferences, finalizers) is outside the exemption's allowlist; only the spec is held. "
                  "The U4 notes claim an unexpected annotation is refused under Deny: it is not (tracked by the architect (M-88))")
        doc = wait_job("wait-hook-list")
        doc["metadata"]["annotations"]["argocd.argoproj.io/hook"] = "PreSync,PostSync"
        check("refuse: the hook annotation PreSync,PostSync (must be exactly PreSync)", False, sh(["create", "-f", "-"], doc, ARGO),
              "no clearance.hangar.io/rendered annotation")
        check("refuse: a stamped Job at a hash the grant does not list, with a spec that is not the CMP's", False,
              sh(["create", "-f", "-"], dict(wait_job("wait-stamped-bad", image="busybox"), metadata={
                  "name": "wait-stamped-bad", "namespace": "prot", "labels": marker,
                  "annotations": dict(hook, **{stamp_key: H3})}), ARGO), "does not list batch/Job/wait-stamped-bad")

        print(f"-- the previous core URL exemption ({mode})")
        tf = {"name": "CLEARANCE_TOKEN_FILE", "value": "/var/run/secrets/tokens/clearance"}
        for i, (what, url) in enumerate([("a trailing slash", PREV_URL + "/"), ("https for the same host", PREV_URL.replace("http:", "https:")),
                                        ("another port", PREV_URL.replace("8080", "8081")), ("a userinfo prefix", "http://user@" + PREV_URL[7:]),
                                        ("upper case host", PREV_URL.replace("clearance-core-previous", "Clearance-Core-Previous")),
                                        ("the pinned URL with a trailing slash", CORE_URL + "/"), ("an empty URL", "")]):
            check("refuse: CLEARANCE_URL is " + what, False,
                  sh(["create", "-f", "-"], wait_job(f"wait-purl{i}", env=[{"name": "CLEARANCE_URL", "value": url}, tf]), ARGO),
                  "clearance-protected-writes" if deny else None)
        check("refuse: the previous URL in the token-file slot and the pinned URL second (order is fixed)", False,
              sh(["create", "-f", "-"], wait_job("wait-purl-order", env=[tf, {"name": "CLEARANCE_URL", "value": PREV_URL}]), ARGO),
              "clearance-protected-writes" if deny else None)
        check("refuse: the previous URL under another variable name", False,
              sh(["create", "-f", "-"], wait_job("wait-purl-name", env=[{"name": "CLEARANCE_URL2", "value": PREV_URL}, tf]), ARGO),
              "clearance-protected-writes" if deny else None)
        check("refuse: the previous URL, a CLEARANCE_STATUS_URL not pinned in this render (3 variables)", False,
              sh(["create", "-f", "-"], wait_job("wait-purl-status", env=[{"name": "CLEARANCE_URL", "value": PREV_URL}, tf,
                                                                          {"name": "CLEARANCE_STATUS_URL", "value": PREV_URL}]), ARGO),
              "clearance-protected-writes" if deny else None)

        print(f"-- subresources and dry-run ({mode})")
        # clearance-argocd-limits: any subresource write by Argo's controller in a protected namespace is refused.
        check("refuse: the status subresource of a Deployment as Argo", False,
              sh(["patch", "deployment", "web", "-n", "prot", "--subresource=status", "--type=merge", "-p",
                  '{"status":{"observedGeneration":1}}'], who=ARGO), "deployments/status subresource in a protected namespace")
        check("refuse: the scale subresource cannot change spec.replicas of a listed Deployment as Argo", False,
              sh(["patch", "deployment", "web", "-n", "prot", "--subresource=scale", "--type=merge", "-p", '{"spec":{"replicas":3}}'], who=ARGO),
              "deployments/scale subresource in a protected namespace")
        check("admit: an HPA's scale write (the horizontal-pod-autoscaler controller is not Argo)", True,
              sh(["patch", "deployment", "web", "-n", "prot", "--subresource=scale", "--type=merge", "-p", '{"spec":{"replicas":2}}'], who=HPA))
        check("not matched: Argo's scale write in an unprotected namespace", True,
              sh(["patch", "deployment", "free-web", "-n", "open", "--subresource=scale", "--type=merge", "-p", '{"spec":{"replicas":2}}'], who=ARGO))
        # Argo CD compares with a dry run when it uses server-side diff. It stores nothing, so the policies on Argo's writes let it
        # through with no warning, and the same write without the dry run is refused.
        need(["create", "-f", "-"], {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "dry-ns", "labels": {"clearance.hangar.io/protected": "true"}}})
        def stored():
            ok, out = sh(["get", "configmaps,deployments,jobs,endpoints,endpointslices", "-n", "prot", "-o",
                          "jsonpath={range .items[*]}{.kind}/{.metadata.name}@{.metadata.resourceVersion} {end}"])
            ok2, out2 = sh(["get", "namespace", "dry-ns", "-o", "jsonpath={.metadata.resourceVersion} {.metadata.deletionTimestamp}"])
            if not (ok and ok2 and "ConfigMap/app-cm@" in out):
                raise RuntimeError(f"cannot read what is stored: {out} {out2}")
            return out + out2
        wrong = {"metadata": {"annotations": {stamp_key: H3}}}
        protected_off = ["label", "namespace", "dry-ns", "clearance.hangar.io/protected-"]
        scaled = ["patch", "deployment", "web", "-n", "prot", "--subresource=scale", "--type=merge", "-p", '{"spec":{"replicas":4}}']
        writes = [
            # what, the write (args, document), what refuses the real one, how to undo that one in Warn
            ("a create of an unlisted object", ["create", "-f", "-"], cm("dry-unlisted", H1), "does not list /ConfigMap/dry-unlisted",
             ["delete", "configmap", "dry-unlisted", "-n", "prot"]),
            ("a create of an object with no stamp", ["create", "-f", "-"], cm("dry-bare"), "no clearance.hangar.io/rendered annotation",
             ["delete", "configmap", "dry-bare", "-n", "prot"]),
            ("a listed object at another hash", ["patch", "configmap", "app-cm", "-n", "prot", "--type=merge", "-p", json.dumps(wrong)], None, "at " + H3, None),
            ("a server-side apply of a listed object at another hash, as Argo CD compares",
             ["apply", "--server-side", "--force-conflicts", "--field-manager=argocd-controller", "-f", "-"], cm("app-cm", H3), "at " + H3, None),
            ("the wait Job with another image", ["create", "-f", "-"], wait_job("wait-dry2", image="busybox"), "no clearance.hangar.io/rendered annotation",
             ["delete", "job", "wait-dry2", "-n", "prot"]),
            ("a write to scale", scaled, None, "deployments/scale subresource in a protected namespace", None),
            ("a create of Endpoints", ["create", "-f", "-"], endpoints("dry-ep"), "may not write endpoints in a protected namespace",
             ["delete", "endpoints", "dry-ep", "-n", "prot"]),
            ("a create of an EndpointSlice", ["create", "-f", "-"], endpointslice("dry-es"), "may not write endpointslices in a protected namespace",
             ["delete", "endpointslice", "dry-es", "-n", "prot"]),
            ("the protected label taken off a Namespace", protected_off, None, "may not remove clearance.hangar.io/protected=true",
             ["label", "namespace", "dry-ns", "clearance.hangar.io/protected=true"]),
            ("the delete of a protected Namespace", ["delete", "namespace", "dry-ns", "--wait=false"], None, "or delete a namespace that carries it", None),
        ]
        for what, args, doc, why, undo in writes:
            before = stored()
            check(f"dry-run: {what} is let through", True, sh(args[:1] + ["--dry-run=server"] + args[1:], doc, ARGO))
            same = stored() == before
            results.append(same)
            print(("PASS " if same else "FAIL ") + f"[{mode}/bypass] dry-run: {what}: nothing is stored" + ("" if same else f"\n     {before}\n     {stored()}"))
            check(f"refuse: {what}, not a dry run", False, sh(args, doc, ARGO), why)
            if not deny:  # Warn lets the refused write land
                if "app-cm" in args or doc and doc["metadata"]["name"] == "app-cm":
                    restamp("app-cm")
                elif undo:
                    need(undo)
        check("dry-run: a listed object at its hash is admitted", True, patch_cm("app-cm", {"data": {"k": "dry"}}, dry=True))
        check("dry-run: the exact wait Job is admitted", True, sh(["create", "--dry-run=server", "-f", "-"], wait_job("wait-dry"), ARGO))
        check("dry-run: another writer is not matched", True, sh(["create", "--dry-run=server", "-f", "-"], cm("dry-other"), OTHER))
        # A grant is what lets a write through, so who asks for one is judged in a dry run too.
        for who, name in ((ARGO, "Argo"), (OTHER, "another writer")):
            check(f"dry-run: a grant created by {name} is refused like a real one", False,
                  sh(["create", "--dry-run=server", "-f", "-"], grant("dry-grant", {"/ConfigMap/x": H1}), who), "only the Clearance grant-sync agent")
        check("dry-run: the agent's grant is admitted", True, sh(["create", "--dry-run=server", "-f", "-"], grant("dry-grant", {}, active=False), AGENT))

        print(f"-- excluded resources and namespaces ({mode})")
        check("excluded: an Event in the protected namespace written by Argo without a stamp", True,
              sh(["create", "-f", "-"], {"apiVersion": "v1", "kind": "Event", "metadata": {"name": "ev1", "namespace": "prot"},
                 "involvedObject": {"kind": "ConfigMap", "name": "app-cm", "namespace": "prot"}, "reason": "x", "message": "m",
                 "type": "Normal"}, ARGO))
        # Endpoints and EndpointSlices are excluded from the protected-writes policy for the control plane; clearance-argocd-limits
        # refuses them to Argo's controller (an Endpoints object can steer a selector-less Service).
        check("refuse: an Endpoints object in the protected namespace written by Argo", False,
              sh(["create", "-f", "-"], endpoints("ep1"), ARGO), "may not write endpoints in a protected namespace")
        check("refuse: an EndpointSlice in the protected namespace written by Argo", False,
              sh(["create", "-f", "-"], endpointslice("es1"), ARGO), "may not write endpointslices in a protected namespace")
        need(["apply", "-f", "-"], endpoints("ep-kcm"), KCM)
        need(["apply", "-f", "-"], endpointslice("es-kcm"), KCM)
        need(["apply", "-f", "-"], endpointslice("es-kcm3"), KCM)
        check("refuse: an update of an Endpoints object by Argo", False,
              sh(["label", "endpoints", "ep-kcm", "-n", "prot", "x=y", "--overwrite"], who=ARGO), "may not write endpoints")
        check("refuse: a delete of an EndpointSlice by Argo", False,
              sh(["delete", "endpointslice", "es-kcm3", "-n", "prot"], who=ARGO), "may not write endpointslices")
        check("admit: the kube-controller-manager creates Endpoints in the protected namespace", True,
              sh(["create", "-f", "-"], endpoints("ep-kcm2"), KCM))
        check("admit: the kube-controller-manager updates Endpoints in the protected namespace", True,
              sh(["apply", "-f", "-"], dict(endpoints("ep-kcm"), subsets=[{"addresses": [{"ip": "10.1.2.4"}], "ports": [{"port": 80}]}]), KCM))
        check("admit: the kube-controller-manager creates an EndpointSlice in the protected namespace", True,
              sh(["create", "-f", "-"], endpointslice("es-kcm2"), KCM))
        check("admit: the kube-controller-manager updates an EndpointSlice in the protected namespace", True,
              sh(["label", "endpointslice", "es-kcm", "-n", "prot", "x=y", "--overwrite"], who=KCM))
        check("admit: the kube-controller-manager deletes an EndpointSlice in the protected namespace", True,
              sh(["delete", "endpointslice", "es-kcm2", "-n", "prot"], who=KCM))
        check("not matched: Argo writes Endpoints in an unprotected namespace", True, sh(["create", "-f", "-"], endpoints("ep-open", ns="open"), ARGO))
        check("excluded: a Lease in the protected namespace written by Argo without a stamp", True,
              sh(["create", "-f", "-"], {"apiVersion": "coordination.k8s.io/v1", "kind": "Lease", "metadata": {"name": "l1", "namespace": "prot"},
                 "spec": {"holderIdentity": "x"}}, ARGO))
        check("refuse: an unlisted ConfigMap in the protected namespace (the exclusions are narrow)", False,
              sh(["create", "-f", "-"], cm("not-excluded", H1), ARGO), "does not list /ConfigMap/not-excluded")
        check("not matched: Argo writes an unstamped object in an unlabelled namespace", True, sh(["create", "-f", "-"], cm("free", None, ns="open"), ARGO))
        check("not matched: the namespace label with another value (protected=false)", True,
              sh(["label", "namespace", "open", "clearance.hangar.io/protected=false"]))
        check("not matched: Argo writes an unstamped object in a namespace labelled protected=false", True,
              sh(["create", "-f", "-"], cm("free2", None, ns="open"), ARGO))
        # clearance-argocd-limits: Argo's controller cannot take the label off (it is the gate's namespace selector).
        check("refuse: Argo (cluster-admin) removes the protected label from its namespace", False,
              sh(["label", "namespace", "prot", "clearance.hangar.io/protected-"], who=ARGO), "may not remove clearance.hangar.io/protected=true")
        sh(["label", "namespace", "prot", "clearance.hangar.io/protected=true", "--overwrite"])  # Warn lets it land: put it back
        check("refuse: Argo sets the protected label to another value", False,
              sh(["label", "namespace", "prot", "clearance.hangar.io/protected=false", "--overwrite"], who=ARGO),
              "may not remove clearance.hangar.io/protected=true")
        sh(["label", "namespace", "prot", "clearance.hangar.io/protected=true", "--overwrite"])
        check("refuse: Argo replaces the Namespace with no labels at all", False,
              sh(["replace", "-f", "-"], {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "prot"}}, ARGO),
              "may not remove clearance.hangar.io/protected=true")
        sh(["label", "namespace", "prot", "clearance.hangar.io/protected=true", "--overwrite"])
        for sub in ("status", "finalize"):  # a PUT to either subresource carries the labels too
            ns = json.loads(sh(["get", "namespace", "prot", "-o", "json"])[1])
            ns["metadata"]["labels"].pop("clearance.hangar.io/protected", None)
            check(f"refuse: Argo drops the protected label through namespaces/{sub}", False,
                  sh(["replace", "--subresource=" + sub, "-f", "-"], ns, ARGO), "may not remove clearance.hangar.io/protected=true")
            sh(["label", "namespace", "prot", "clearance.hangar.io/protected=true", "--overwrite"])
        check("admit: Argo updates the protected Namespace and keeps the label", True,
              sh(["label", "namespace", "prot", "example.com/team=a", "--overwrite"], who=ARGO))
        check("admit: a person with RBAC on Namespaces removes the protected label by hand", True,
              sh(["label", "namespace", "prot", "clearance.hangar.io/protected-"], who=PERSON))
        check("admit: after that, Argo's write of the same Namespace without the label", True,
              sh(["replace", "-f", "-"], {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "prot", "labels": {"example.com/team": "a"}}}, ARGO))
        # admission reads namespace labels from an informer cache: wait until a create is admitted with no warning
        deadline = time.time() + 30
        for i in itertools.count():
            ok, out = sh(["create", "-f", "-"], cm(f"unlabel-probe-{i}", None), ARGO)
            if ok and "Warning: Validation failed" not in out:
                break
            if time.time() > deadline:
                raise RuntimeError("admission never observed the namespace label removal: " + out)
            time.sleep(0.5)
        check("not matched: with the label gone Argo writes an unstamped object into the formerly protected namespace", True,
              sh(["create", "-f", "-"], cm("after-unlabel", None), ARGO))
        sh(["label", "namespace", "prot", "clearance.hangar.io/protected=true", "--overwrite"])
        time.sleep(2)
        check("refuse: once the label is back the gate holds again", False, sh(["create", "-f", "-"], cm("after-relabel", H3), ARGO),
              "does not list /ConfigMap/after-relabel")
        # The same rule on DELETE: deleted and created again without the label, the namespace would be out of the gate. Each case
        # has its own namespace, because an admitted delete leaves it Terminating (no namespace controller runs here). The phase
        # is read back, so an admitted delete is one that landed and a refused one is one that did not.
        def retire(name, want, ns, labels, who, unlabel_first=False):
            need(["create", "-f", "-"], {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": ns, "labels": labels}})
            if unlabel_first:
                if deny:  # in Warn the delete would land (the first case shows that)
                    check(f"refuse: Argo deletes the Namespace {ns} while it still has the label", False,
                          sh(["delete", "namespace", ns, "--wait=false"], who=ARGO), "or delete a namespace that carries it")
                check(f"admit: a person removes the protected label of {ns}", True,
                      sh(["label", "namespace", ns, "clearance.hangar.io/protected-"], who=PERSON))
            check(name, want, sh(["delete", "namespace", ns, "--wait=false"], who=who), None if want else "or delete a namespace that carries it")
            phase = "Active" if deny and not want else "Terminating"  # Warn lets a refused delete land
            ok, out = sh(["get", "namespace", ns, "-o", "jsonpath={.status.phase}"])
            results.append(ok and out == phase)
            print(("PASS " if ok and out == phase else "FAIL ") + f"[{mode}/bypass] the Namespace {ns} is then {phase}: {out[:200]}")

        protected = {"clearance.hangar.io/protected": "true"}
        retire("refuse: Argo (cluster-admin) deletes a protected Namespace", False, "del-argo", protected, ARGO)
        retire("admit: Argo deletes an unprotected Namespace", True, "del-open", {}, ARGO)
        retire("admit: Argo deletes a Namespace labelled protected=false", True, "del-false", {"clearance.hangar.io/protected": "false"}, ARGO)
        retire("admit: a person deletes a protected Namespace", True, "del-person", protected, PERSON)
        retire("admit: Argo deletes the Namespace once a person has removed the label", True, "del-retired", protected, ARGO, unlabel_first=True)

        print(f"-- the grant itself: expired, unlabelled, deleted, a different stamp ({mode})")
        sh(["patch", "clearancegrant", "g1", "-n", "prot", "--subresource=status", "--type=merge", "-p",
            '{"status":{"valid":false,"reason":"expired"}}'], who=AGENT)
        check("refuse: a listed object at its hash under a grant the agent marked expired", False,
              patch_cm("app-cm", {"data": {"k": "after-expiry"}}), "is not valid")
        check("admit: the exact wait Job under an expired grant (the exemption reads no grant)", True,
              sh(["create", "-f", "-"], wait_job("wait-expired"), ARGO))
        check("refuse: a listed object created fresh at its hash under the expired grant", False,
              sh(["create", "-f", "-"], cm("ok", H1), ARGO), "is not valid")
        sh(["delete", "configmap", "ok", "-n", "prot", "--ignore-not-found"])
        sh(["patch", "clearancegrant", "g1", "-n", "prot", "--subresource=status", "--type=merge", "-p", '{"status":{"valid":true}}'], who=AGENT)
        check("admit again once the agent marks it valid", True, patch_cm("app-cm", {"data": {"k": "after-valid"}}))
        sh(["label", "clearancegrant", "g1", "-n", "prot", "clearance.hangar.io/active-"], who=AGENT)
        r = sh(["patch", "configmap", "app-cm", "-n", "prot", "--type=merge", "-p", '{"data":{"k":"unlabelled"}}'], who=ARGO)
        results.append(r[0] == (not deny))
        print(("PASS " if r[0] == (not deny) else "FAIL ") + f"[{mode}/bypass] a valid grant that is not labelled active admits nothing: "
              + ("refused (no active grant, parameterNotFoundAction Deny)" if deny else "admitted (Warn, parameterNotFoundAction Allow)"))
        sh(["label", "clearancegrant", "g1", "-n", "prot", "clearance.hangar.io/active=true"], who=AGENT)
        check("refuse: another user deletes the active grant (grant-writer matches DELETE)", False,
              sh(["delete", "clearancegrant", "g1", "-n", "prot"], who=OTHER), "only the Clearance grant-sync agent")
        if not deny:  # Warn lets the delete land, with a warning: the agent puts the grant back as it would
            sh(["create", "-f", "-"], grant("g1", {"/ConfigMap/app-cm": H1, "apps/Deployment/web": H2, "/ConfigMap/ok": H1}), AGENT)
            sh(["patch", "clearancegrant", "g1", "-n", "prot", "--subresource=status", "--type=merge", "-p", '{"status":{"valid":true}}'], who=AGENT)
        check("refuse: the agent's name in another namespace cannot delete the grant", False,
              sh(["delete", "clearancegrant", "g1", "-n", "prot", "--dry-run=server"], who=other_ns_agent), "only the Clearance grant-sync agent")
        check("refuse: Argo's controller cannot delete the grant", False,
              sh(["delete", "clearancegrant", "g1", "-n", "prot", "--dry-run=server"], who=ARGO), "only the Clearance grant-sync agent")
        check("the agent deletes the active grant", True, sh(["delete", "clearancegrant", "g1", "-n", "prot"], who=AGENT))
        r = sh(["patch", "configmap", "app-cm", "-n", "prot", "--type=merge", "-p", '{"data":{"k":"no-grant"}}'], who=ARGO)
        results.append(r[0] == (not deny))
        print(("PASS " if r[0] == (not deny) else "FAIL ") + f"[{mode}/bypass] with the active grant deleted: "
              + ("refused, fail closed" if deny else "admitted (Warn)"))
        check("the agent recreates the grant", True, sh(["create", "-f", "-"], grant("g1", {"/ConfigMap/app-cm": H3}), AGENT))
        sh(["patch", "clearancegrant", "g1", "-n", "prot", "--subresource=status", "--type=merge", "-p", '{"status":{"valid":true}}'], who=AGENT)
        check("refuse: the old hash after the grant moved on to a new stamp", False,
              patch_cm("app-cm", {"metadata": {"annotations": {stamp_key: H1}}}), "at " + H1)
        check("admit: the new hash of the recreated grant", True, patch_cm("app-cm", {"metadata": {"annotations": {stamp_key: H3}}}))
        check("refuse: a key the recreated grant no longer lists (the old grant's objects do not linger)", False,
              sh(["create", "-f", "-"], cm("ok", H1), ARGO), "does not list /ConfigMap/ok")
    results.append(not cel_errors)
    print(("PASS " if not cel_errors else "FAIL ") + f"[{mode}/bypass] no CEL evaluation error in any response" + ("" if not cel_errors else "\n" + cel_errors[0]))
    print(f"[{mode}/bypass] GAPs documented: {len(gaps)}")
    for g in gaps:
        print(f"     GAP: {g}")
    return results


# CF-46: two further Argo CD controllers of the cluster, as argocd.additionalApplicationControllers lists them, and one it does not.
LIMITED = "system:serviceaccount:platform-argocd:argocd-application-controller"
GRANTED = "system:serviceaccount:second-argocd:argocd-application-controller"
UNLISTED = "system:serviceaccount:third-argocd:argocd-application-controller"


def run_additional(deny):
    """CF-46: with argocd.additionalApplicationControllers set, both listed controllers are held to clearance-argocd-limits, and
    the one with requireGrant: true to clearance-protected-writes too. A controller that is not listed is matched by neither.
    The policies are the chart's own render."""
    mode = "Deny" if deny else "Warn"
    results, cel_errors = [], []
    value = "argocd.additionalApplicationControllers"
    policies = platform_policies(deny, "--set", f"{value}[0].serviceAccount=platform-argocd/argocd-application-controller",
                                 "--set", f"{value}[0].requireGrant=false",
                                 "--set", f"{value}[1].serviceAccount=second-argocd/argocd-application-controller",
                                 "--set", f"{value}[1].requireGrant=true")
    with Apiserver(os.environ["KUBEBUILDER_ASSETS"]) as k:
        def sh(args, doc=None, who=None):
            ok, out = k.kubectl(args, doc, who)
            if is_cel_error(out):
                cel_errors.append(out)
            return ok, out

        def record(name, good, out):
            results.append(good)
            print(("PASS " if good else "FAIL ") + f"[{mode}/additional] {name}" + ("" if good else f"\n     out={out[:400]}"))

        def check(name, want, got, expect_text=None):
            """want: True = admitted with no warning, False = refused (in Warn: admitted with a warning)."""
            ok, out = got
            warned = "Warning: Validation failed" in out
            good = (ok and not warned) if want else (not ok if deny else ok and warned)
            record(name, good and (not expect_text or expect_text in out), f"ok={ok} warned={warned} {out}")

        def need(args, doc=None, who=None):
            ok, out = sh(args, doc, who)
            if not ok:
                raise RuntimeError(f"setup failed: {args}: {out}")

        def scale(who, n):
            return sh(["patch", "deployment", "web", "-n", "prot", "--subresource=scale", "--type=merge", "-p",
                       json.dumps({"spec": {"replicas": n}})], who=who)

        protected = {"clearance.hangar.io/protected": "true"}
        need(["apply", "-f", str(HERE / "clearancegrant-crd.yaml")])
        need(["wait", "--for=condition=Established", "crd/clearancegrants.clearance.hangar.io", "--timeout=60s"])
        for who in (ARGO, AGENT, OTHER, LIMITED, GRANTED, UNLISTED):  # RBAC allows all of them everything
            need(["create", "clusterrolebinding", "t-" + who.replace(":", "-"), "--clusterrole=cluster-admin", "--user=" + who])
        for name in ("prot", "victim-0", "victim-1", "victim-2", "victim-unlisted"):
            need(["create", "-f", "-"], {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": name, "labels": protected}})
        need(["create", "-f", "-"], deploy("web", H2))
        need(["apply", "-f", "-"], {"apiVersion": "v1", "kind": "List", "items": policies})

        # Wait until each policy answers for the last controller of its list: the limits, then the gate (with no active grant
        # yet a Deny binding refuses; Warn admits in silence, so there the gate is probed under the grant below).
        # The probes are real writes, each of a new object: as shipped, a dry run is let through.
        def until(what, probe, seen):
            out = ""
            for i in range(60):
                ok, out = probe(f"probe-{i}")
                if seen(ok, out):
                    return
                time.sleep(1)
            raise RuntimeError(f"{what} never took effect: {out}")
        until("clearance-argocd-limits", lambda name: k.kubectl(["create", "-f", "-"], endpoints(name), GRANTED),
              lambda ok, out: "clearance-argocd-limits" in out)
        if deny:
            until("clearance-protected-writes", lambda name: k.kubectl(["create", "-f", "-"], cm("gate-" + name, H1), GRANTED),
                  lambda ok, out: not ok and "clearance-protected-writes" in out)

        print(f"-- no active grant ({mode})")
        # Warn: parameterNotFoundAction Allow, so nothing is checked and nothing warns, as for the gated controller.
        check("requireGrant: true, a ConfigMap create with no grant: " + ("refused" if deny else "admitted (parameterNotFoundAction Allow)"),
              not deny, sh(["create", "-f", "-"], cm("no-grant", H1), GRANTED), "clearance-protected-writes" if deny else None)

        need(["create", "-f", "-"], grant("g1", {"/ConfigMap/app-cm": H1}), AGENT)
        need(["patch", "clearancegrant", "g1", "-n", "prot", "--subresource=status", "--type=merge", "-p",
              '{"status":{"valid":true,"reason":"verified"}}'], who=AGENT)
        until("the gate under the active grant", lambda name: k.kubectl(["create", "-f", "-"], cm("grant-" + name, H1), GRANTED),
              lambda ok, out: "does not list /ConfigMap/grant-probe" in out and "is not valid" not in out)

        print(f"-- a ConfigMap create under a grant ({mode})")
        check("requireGrant: false: an unstamped ConfigMap the grant does not list is admitted", True,
              sh(["create", "-f", "-"], cm("by-limited"), LIMITED))
        check("requireGrant: false: and its update", True,
              sh(["patch", "configmap", "by-limited", "-n", "prot", "--type=merge", "-p", '{"data":{"k":"v2"}}'], who=LIMITED))
        check("requireGrant: true: an unstamped ConfigMap is refused", False,
              sh(["create", "-f", "-"], cm("by-granted"), GRANTED), "no clearance.hangar.io/rendered annotation")
        check("requireGrant: true: a stamped ConfigMap the grant does not list is refused", False,
              sh(["create", "-f", "-"], cm("by-granted-2", H1), GRANTED), "does not list /ConfigMap/by-granted-2")
        check("requireGrant: true: the listed ConfigMap at another hash is refused", False,
              sh(["create", "-f", "-"], cm("app-cm", H3), GRANTED), "does not list /ConfigMap/app-cm")
        need(["delete", "configmap", "app-cm", "-n", "prot", "--ignore-not-found"])  # Warn lets it land
        check("requireGrant: true: the ConfigMap the grant lists, at its hash, is admitted", True,
              sh(["create", "-f", "-"], cm("app-cm", H1), GRANTED))
        check("the gated controller is still gated: an unlisted ConfigMap is refused", False,
              sh(["create", "-f", "-"], cm("by-argo", H1), ARGO), "does not list /ConfigMap/by-argo")
        check("the gated controller updates the listed ConfigMap", True,
              sh(["patch", "configmap", "app-cm", "-n", "prot", "--type=merge", "-p", '{"data":{"k":"v2"}}'], who=ARGO))
        check("an unlisted controller's ConfigMap create is not matched", True, sh(["create", "-f", "-"], cm("by-unlisted"), UNLISTED))

        print(f"-- the limits, for every listed controller ({mode})")
        for i, (what, who) in enumerate((("the gated controller", ARGO), ("requireGrant: false", LIMITED), ("requireGrant: true", GRANTED))):
            victim = f"victim-{i}"
            check(f"{what}: its write to scale is refused", False, scale(who, 2 + i), "deployments/scale subresource in a protected namespace")
            check(f"{what}: its Endpoints write is refused", False,
                  sh(["create", "-f", "-"], endpoints(f"ep-{i}"), who), "may not write endpoints in a protected namespace")
            check(f"{what}: its EndpointSlice write is refused", False,
                  sh(["create", "-f", "-"], endpointslice(f"es-{i}"), who), "may not write endpointslices in a protected namespace")
            check(f"{what}: taking the protected label off a Namespace is refused", False,
                  sh(["label", "namespace", victim, "clearance.hangar.io/protected-"], who=who),
                  "may not remove clearance.hangar.io/protected=true")
            need(["label", "namespace", victim, "clearance.hangar.io/protected=true", "--overwrite"])  # Warn lets it land: put it back
            check(f"{what}: its delete of a protected Namespace is refused", False,
                  sh(["delete", "namespace", victim, "--wait=false"], who=who), "or delete a namespace that carries it")
            ok, out = sh(["get", "namespace", victim, "-o", "jsonpath={.metadata.deletionTimestamp}"])
            record(f"{what}: the Namespace is " + ("still there" if deny else "being deleted (or gone)"), (ok and not out) if deny else bool(out), out)
        check("an unlisted controller's write to scale is not matched", True, scale(UNLISTED, 7))
        check("an unlisted controller takes the label off: not matched", True,
              sh(["label", "namespace", "victim-unlisted", "clearance.hangar.io/protected-"], who=UNLISTED))
        need(["label", "namespace", "victim-unlisted", "clearance.hangar.io/protected=true"])
        check("an unlisted controller deletes a protected Namespace: not matched", True,
              sh(["delete", "namespace", "victim-unlisted", "--wait=false"], who=UNLISTED))
        check("a listed controller cannot write a grant", False,
              sh(["create", "--dry-run=server", "-f", "-"], grant("by-limited", {}), LIMITED), "only the Clearance grant-sync agent")
    record("no CEL evaluation error in any response", not cel_errors, cel_errors[0] if cel_errors else "")
    return results


def run_namespace(deny):
    """clearance-protected-namespace: an UPDATE of the protected Namespace itself, over the cases that the grant-expiry webhook's
    test reads too (testdata/namespace_cases.json), then who is matched, no grant, a carried entry and the size limits."""
    mode = "Deny" if deny else "Warn"
    results = []
    cel_errors = []
    text = (HERE / "testdata" / "namespace_cases.json").read_text().replace('"H1"', f'"{H1}"').replace('"H2"', f'"{H2}"')
    cases = json.loads(text)
    assert len(cases) >= 20, len(cases)
    # Those of a migration to a product domain need the domain's stamps in the list of what is not compared.
    domain_cases = [c for c in cases if c.get("domain")]
    cases = [c for c in cases if not c.get("domain")]
    assert len(domain_cases) >= 4, len(domain_cases)
    R = "clearance.hangar.io/rendered"
    with Apiserver(os.environ["KUBEBUILDER_ASSETS"]) as k:
        def sh(args, doc=None, who=None):
            ok, out = k.kubectl(args, doc, who)
            if is_cel_error(out):
                cel_errors.append(out)
            return ok, out

        def check(name, want, got, expect_text=None):
            ok, out = got
            warn = False
            if not deny and want is False:  # Warn: a refusal is an admit that carries a warning
                want, warn = True, True
            warned = "Warning: Validation failed" in out
            good = ok == want and (not expect_text or expect_text in out) and (warned == warn if want else True)
            results.append(good)
            print(("PASS " if good else "FAIL ") + f"[{mode}/namespace] {name}" + ("" if good else f"\n     ok={ok} warned={warned} out={out[:400]}"))

        def need(args, doc=None, who=None):
            ok, out = sh(args, doc, who)
            if not ok:
                raise RuntimeError(f"setup failed: {args}: {out[:600]}")

        def ns(name, meta, protected=True):
            meta = json.loads(json.dumps(meta))
            meta["name"] = name
            if protected:
                meta.setdefault("labels", {})["clearance.hangar.io/protected"] = "true"
            return {"apiVersion": "v1", "kind": "Namespace", "metadata": meta}

        def reset(name, meta, **kw):
            """The Namespace as meta says, written by the administrator, whom no policy matches."""
            need(["replace", "-f", "-"], ns(name, meta, **kw))

        def update(name, old, new, who=ARGO, dry=False, **kw):
            """The Namespace goes from old to new. It is a real write, since the policy leaves a dry run alone."""
            reset(name, old, **kw)
            return sh(["replace"] + (["--dry-run=server"] if dry else []) + ["-f", "-"], ns(name, new, **kw), who)

        def put_grant(name, g):
            """g as the only grant of namespace name, valid."""
            need(["delete", "clearancegrant", "--all", "-n", name], who=AGENT)
            if g:
                g["metadata"]["namespace"] = name
                need(["create", "-f", "-"], g, AGENT)
                need(["patch", "clearancegrant", g["metadata"]["name"], "-n", name, "--subresource=status", "--type=merge", "-p",
                      '{"status":{"valid":true,"reason":"verified"}}'], who=AGENT)
            time.sleep(1.5)  # the API server's own cache of the grants

        need(["apply", "-f", str(HERE / "clearancegrant-crd.yaml")])
        need(["wait", "--for=condition=Established", "crd/clearancegrants.clearance.hangar.io", "--timeout=60s"])
        for who in (ARGO, AGENT, OTHER):
            need(["create", "clusterrolebinding", "t-" + who.split(":")[-1], "--clusterrole=cluster-admin", "--user=" + who])
        plain = {"annotations": {R: H1}, "labels": {"team": "a"}}
        changed = {"annotations": {R: H1}, "labels": {"team": "b"}}
        for name in ("prot", "bare", "big"):
            need(["create", "-f", "-"], ns(name, plain))
        need(["create", "-f", "-"], ns("open", plain, protected=False))
        need(["apply", "-f", "-"], {"apiVersion": "v1", "kind": "List", "items": load_policies(deny)})
        put_grant("prot", grant("g1", {"/ConfigMap/app-cm": H1}))
        for _ in range(60):  # until the policy takes effect
            ok, out = update("prot", plain, changed)
            if "does not list /Namespace/prot" in out:
                break
            time.sleep(1)
        else:
            raise RuntimeError("the policy never took effect: " + out)

        def part(what, run_part):
            """One part of the matrix. Each sets the state it needs, so one that cannot go on does not hide the next."""
            try:
                run_part()
            except Exception:  # noqa: BLE001 - whatever it is, it is this part's failure
                results.append(False)
                print(f"FAIL [{mode}/namespace] {what} did not get to its end\n{traceback.format_exc()}--- last lines of apiserver.log ---\n{log_tail(k.dir / 'apiserver.log')}")

        def table():
            for listed in ("not listed", "listed", "carried"):
                for h in (H1, H2):
                    g = grant("g1", {"/ConfigMap/app-cm": H1})
                    if listed == "listed":
                        g = grant("g1", {"/ConfigMap/app-cm": H1, "/Namespace/prot": h})
                    elif listed == "carried":
                        g["spec"]["carried"] = [{"change": "ch-0", "tree": "e" * 64, "expiresAt": "2099-01-01T00:00:00Z",
                                                 "objects": {"/Namespace/prot": {"rendered": h, "changed": True}}}]
                    put_grant("prot", g)
                    for c in cases:
                        if c["new"].get("annotations", {}).get(R, H1) != h:
                            continue
                        want = not c["checked"] if listed == "not listed" else not c.get("stampRemoved")
                        why = None if want else "takes the annotation" if c.get("stampRemoved") else "does not list /Namespace/prot at " + h
                        check(f"{listed}: {c['name']}", want, update("prot", c["old"], c["new"]), why)

        def spec():
            # The API server keeps the old spec on this kind of update, so the policy does not compare it.
            put_grant("prot", grant("g1", {"/ConfigMap/app-cm": H1}))
            reset("prot", plain)
            doc = ns("prot", plain)
            doc["spec"] = {"finalizers": ["kubernetes", "example.com/more"]}
            ok, out = sh(["replace", "-o", "json", "-f", "-"], doc, ARGO)
            kept = ok and "Warning:" not in out and json.loads(out)["spec"]["finalizers"] == ["kubernetes"]
            check("a changed spec is not stored, and not refused", True, (kept, out))

        def domain():
            # A migration's steps 1 and 2: the installer's file with the domain's four stamps added, as its comment says.
            with_domain = load_policies(deny)
            ignored = [v for d in with_domain if d["metadata"]["name"] == "clearance-protected-namespace" and d["kind"] == "ValidatingAdmissionPolicy"
                       for v in d["spec"]["variables"] if v["name"] == "ignored"]
            assert len(ignored) == 1, ignored
            ignored[0]["expression"] = "[" + "".join(f"'clearance.example/{s}', " for s in ("rendered", "tree", "grant", "release")) + ignored[0]["expression"][1:]
            put_grant("prot", grant("g1", {"/ConfigMap/app-cm": H1}))
            check("without the domain's stamps in the list, its tree counts as a change", False, update("prot", domain_cases[0]["old"], domain_cases[0]["new"]), "does not list /Namespace/prot")
            need(["apply", "-f", "-"], {"apiVersion": "v1", "kind": "List", "items": with_domain})
            for _ in range(60):  # until the new list takes effect
                ok, out = update("prot", domain_cases[0]["old"], domain_cases[0]["new"])
                if ok and "Warning:" not in out:
                    break
                time.sleep(1)
            for c in domain_cases:
                check(f"with the domain's stamps in the list: {c['name']}", not c["checked"], update("prot", c["old"], c["new"]))

        def who():
            put_grant("prot", grant("g1", {"/Namespace/prot": H3}))
            check("listed at another hash: a label changes", False, update("prot", plain, changed), "does not list /Namespace/prot at " + H1)
            check("a dry run of the same change, which stores nothing", True, update("prot", plain, changed, dry=True))
            check("the administrator changes the same label", True, update("prot", plain, changed, who=None))
            check("another service account changes it", True, update("prot", plain, changed, who=OTHER))
            need(["patch", "clearancegrant", "g1", "-n", "prot", "--subresource=status", "--type=merge", "-p", '{"status":{"valid":false}}'], who=AGENT)
            time.sleep(1.5)
            check("a grant that is not valid", False, update("prot", plain, changed), "is not valid")
            check("a grant that is not valid, nothing changes", True, update("prot", plain, plain))
            check("no active grant: Argo CD's change is allowed", True, update("bare", plain, changed))
            check("no active grant: the administrator's change is allowed", True, update("bare", plain, changed, who=None))
            check("a namespace that is not protected", True, update("open", plain, changed, protected=False))

        def large():
            # Near the limits: 256 KiB of annotations in all, and many labels. An expression over its cost limit would refuse the write.
            many = {f"example.com/a{i}": "v" * 90 for i in range(1500)}
            many["blob"] = "x" * 60000
            many[R] = H1
            big = {"annotations": many, "labels": {f"example.com/l{i}": "v" * 60 for i in range(500)}}
            put_grant("big", grant("g1", {"/ConfigMap/app-cm": H1}))
            moved = json.loads(json.dumps(big))
            moved["annotations"]["clearance.hangar.io/tree"] = "t2"
            check("a large Namespace, nothing real changes", True, update("big", big, moved))
            moved["annotations"]["example.com/a1499"] = "w"
            check("a large Namespace, one annotation changes", False, update("big", big, moved), "does not list /Namespace/big")
            put_grant("big", grant("g1", {"/Namespace/big": H1}))
            check("a large Namespace, one annotation changes, listed", True, update("big", big, moved))

        part("the table of cases", table)
        part("a changed spec", spec)
        part("who is matched, and no valid grant", who)
        part("a large Namespace", large)
        part("a migration to a product domain", domain)  # last: it changes the policy
    results.append(not cel_errors)
    print(("PASS " if not cel_errors else "FAIL ") + f"[{mode}/namespace] no CEL evaluation error" + ("" if not cel_errors else "\n     " + cel_errors[0][:400]))
    return results


def main():
    if not os.environ.get("KUBEBUILDER_ASSETS"):
        if os.environ.get("CI") == "true":  # a green CI run must have tested something
            print("FAIL: KUBEBUILDER_ASSETS is not set under CI=true")
            return 1
        print("skipped: KUBEBUILDER_ASSETS is not set (setup-envtest use 1.36.2 -p path)")
        return 0
    results = []
    for group in (run, run_platform, run_status, run_previous_image, run_previous_url, run_bypass, run_additional, run_namespace):
        for deny in (True, False):
            try:
                results += group(deny)
            except Exception:  # noqa: BLE001 - a group that stops is a failure of its own, and the next ones still run
                results.append(False)
                print(f"FAIL {group.__name__}({'Deny' if deny else 'Warn'}) did not get to its end\n{traceback.format_exc()}")
    print(f"{sum(results)}/{len(results)} checks passed")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
