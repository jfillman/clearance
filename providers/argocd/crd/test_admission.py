#!/usr/bin/env python3
"""G-ARGO-2: the ClearanceGrant CRD and the two admission policies, proven against a real kube-apiserver (envtest
binaries: etcd + kube-apiserver, no cluster, no network). No keys, no tokens: users are impersonated.

    KUBEBUILDER_ASSETS=$(setup-envtest use 1.36.2 -p path) python3 providers/argocd/crd/test_admission.py

Without KUBEBUILDER_ASSETS it prints "skipped" and exits 0 (exits 1 under CI=true). Runs the whole matrix twice: Deny (both fields flipped)
and Warn (the shipped mode: every refusal becomes a warning, nothing is refused, no active grant is allowed).
It also fails on any CEL evaluation error and checks the grant name reaches the API server's audit log.
"""
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
ARGO = "system:serviceaccount:argocd-apps:argocd-application-controller"
AGENT = "system:serviceaccount:clearance-system:clearance-argocd-agent"
OTHER = "system:serviceaccount:default:somebody-else"
H1, H2, H3 = "a" * 64, "b" * 64, "c" * 64


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class Apiserver:
    def __init__(self, assets):
        self.assets = Path(assets)
        self.dir = Path(tempfile.mkdtemp(prefix="clearance-vap-"))
        self.procs = []
        self.audit = self.dir / "audit.log"

    def __enter__(self):
        d = self.dir
        subprocess.run(["openssl", "genrsa", "-out", d / "sa.key", "2048"], check=True, capture_output=True)
        subprocess.run(["openssl", "rsa", "-in", d / "sa.key", "-pubout", "-out", d / "sa.pub"], check=True, capture_output=True)
        (d / "tokens.csv").write_text("admintoken,admin,admin,system:masters\n")
        (d / "audit-policy.yaml").write_text(
            "apiVersion: audit.k8s.io/v1\nkind: Policy\nrules:\n- level: Metadata\n  resources: [{group: '', resources: [configmaps]}]\n")
        ec, ep, ap = free_port(), free_port(), free_port()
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
        for _ in range(90):
            if self.kubectl(["get", "--raw", "/readyz"])[0]:
                return self
            time.sleep(1)
        raise RuntimeError(f"kube-apiserver did not become ready; see {d}/apiserver.log")

    def __exit__(self, *exc):
        for p in reversed(self.procs):
            p.terminate()
            try:
                p.wait(10)
            except subprocess.TimeoutExpired:
                p.kill()
        shutil.rmtree(self.dir, ignore_errors=True)

    def kubectl(self, args, doc=None, as_user=None):
        cmd = [shutil.which("kubectl") or "kubectl", "--kubeconfig", self.kubeconfig]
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


WAIT_IMAGE = "registry.invalid/clearance-wait@sha256:" + "0" * 64
CORE_URL = "http://clearance-core.invalid:8080"
# The one-release previous core URL and the CA ConfigMap that admission.yaml pins (placeholders, like the two above).
PREV_URL = "http://clearance-core-previous.invalid:8080"
CA_CONFIGMAP = "ca-bundle.invalid"


def wait_job(name, image=WAIT_IMAGE, label="wait", hook="PreSync", ns="prot", extra_volume=False, token="clearance",
             host=None, privileged=False, command=None, args=None, env=None, env_from=False, aliases=False, init=False,
             pod=None, ctr=None, job=None, automount=False, ca=None, mutate=None):
    ctr_extra = ctr
    """The Job exactly as providers/argocd/cmp/job.go builds it, with one deviation per call. ca: the ConfigMap the CMP mounts as
    its CA (CLEARANCE_WAIT_CA_CONFIGMAP; cmp/job.go WaitCAVolume), after the token's. mutate(spec): one change to the pod spec."""
    md = {"name": name, "namespace": ns, "annotations": {"argocd.argoproj.io/hook": hook}}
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


# The pod securityContext of the wait Job when the plugin runs with CLEARANCE_POD_IDS=platform: no runAsUser, runAsGroup or fsGroup.
PLATFORM_SC = {"runAsNonRoot": True, "seccompProfile": {"type": "RuntimeDefault"}}


def grant(name, objects, active=True, ns="prot"):
    return {"apiVersion": "clearance.hangar.io/v1", "kind": "ClearanceGrant",
            "metadata": {"name": name, "namespace": ns, "labels": {"clearance.hangar.io/active": "true"} if active else {}},
            "spec": {"subject": {"commit": "1" * 40, "tree": "d" * 64}, "expiresAt": "2099-01-01T00:00:00Z",
                     "clearance": {"id": "ch-1", "tier": 2, "policy": {"name": "deploy", "version": "1"}},
                     "signature": "dGVzdA==",
                     "objects": {k: {"rendered": v, "changed": True} for k, v in objects.items()}}}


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
                d["spec"]["paramRef"]["parameterNotFoundAction"] = "Deny" if deny else "Allow"
    return docs


def platform_policies(deny, *sets):
    """The two policies and bindings as the chart renders them with podSecurity.ids=platform (the file in this directory is the
    fixed render), in Deny or Warn."""
    root = HERE.parent.parent.parent
    out = subprocess.run(["helm", "template", "t", str(root / "charts/clearance-argocd-agent"), "-n", "clearance-system",
                          "-f", str(root / "internal/tools/charttest/testdata/admission-example-values.yaml"),
                          "--show-only", "templates/admission.yaml", *(sets or ("--set", "podSecurity.ids=platform"))],
                         capture_output=True, text=True, check=True).stdout
    docs = [d for d in yaml.safe_load_all(out) if d]
    for d in docs:
        if d["kind"] == "ValidatingAdmissionPolicyBinding":
            d["spec"]["validationActions"] = ["Deny", "Audit"] if deny else ["Warn", "Audit"]
            if "paramRef" in d["spec"]:
                d["spec"]["paramRef"]["parameterNotFoundAction"] = "Deny" if deny else "Allow"
    assert len(docs) == 4, len(docs)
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
                k.kubectl(["delete", "clearancegrant", "probe", "-n", "prot"])
                break
            if ok:
                k.kubectl(["delete", "clearancegrant", "probe", "-n", "prot"])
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
                k.kubectl(["delete", "clearancegrant", "probe", "-n", "prot"])
                break
            if ok:
                k.kubectl(["delete", "clearancegrant", "probe", "-n", "prot"])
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


def run(deny):
    mode = "Deny" if deny else "Warn"
    results = []
    cel_errors = []

    with Apiserver(os.environ["KUBEBUILDER_ASSETS"]) as k:
        def sh(args, doc=None, who=None):
            ok, out = k.kubectl(args, doc, who)
            low = out.lower()
            if "evaluation error" in low or "compilation failed" in low or "cel" in low and "error" in low:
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
        for who in (ARGO, AGENT, OTHER):  # RBAC allows all three everything; the policies are what is under test
            need(["create", "clusterrolebinding", "t-" + who.split(":")[-1], "--clusterrole=cluster-admin", "--user=" + who])
        for name, labels in (("prot", {"clearance.hangar.io/protected": "true"}), ("open", {})):
            need(["create", "-f", "-"], {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": name, "labels": labels}})
        need(["apply", "-f", "-"], {"apiVersion": "v1", "kind": "List", "items": load_policies(deny)})

        def settle():
            # The policy controller needs a moment: wait until the grant-writer policy refuses (Deny) or warns (Warn).
            for _ in range(60):
                ok, out = k.kubectl(["create", "-f", "-"], grant("probe", {}), OTHER)
                if (not ok and "only the Clearance grant-sync agent" in out) or (ok and "Warning:" in out):
                    k.kubectl(["delete", "clearancegrant", "probe", "-n", "prot"])
                    return
                if ok:
                    k.kubectl(["delete", "clearancegrant", "probe", "-n", "prot"])
                time.sleep(1)
            raise RuntimeError("policies never took effect: " + out)
        settle()
        time.sleep(2)

        print(f"-- ClearanceGrant: who writes it ({mode})")
        g = grant("g1", {"/ConfigMap/app-cm": H1, "apps/Deployment/web": H2, "/ConfigMap/later": H1})
        check("another user cannot create a grant", False, sh(["create", "-f", "-"], g, OTHER), "only the Clearance grant-sync agent")
        sh(["delete", "clearancegrant", "g1", "-n", "prot", "--ignore-not-found"])
        check("an admin cannot create a grant either", False, sh(["create", "-f", "-"], g), "only the Clearance grant-sync agent")
        sh(["delete", "clearancegrant", "g1", "-n", "prot", "--ignore-not-found"])
        check("the agent creates the grant", True, sh(["create", "-f", "-"], g, AGENT))
        check("the agent writes status.valid", True, sh(["patch", "clearancegrant", "g1", "-n", "prot", "--subresource=status",
              "--type=merge", "-p", '{"status":{"valid":true,"reason":"verified"}}'], who=AGENT))
        check("another user cannot write status.valid", False, sh(["patch", "clearancegrant", "g1", "-n", "prot",
              "--subresource=status", "--type=merge", "-p", '{"status":{"valid":true}}'], who=OTHER), "only the Clearance grant-sync agent")
        if deny:
            check("the CRD refuses a grant whose objects entry has no hash", False,
                  sh(["create", "-f", "-"], dict(grant("bad", {}), spec={"subject": {"tree": "d" * 64}, "expiresAt": "2099-01-01T00:00:00Z",
                     "objects": {"/ConfigMap/x": {"changed": True}}}), AGENT), "rendered")
            check("the namespace controller's kind of write (DELETE) is not refused", True,
                  sh(["delete", "clearancegrant", "g1", "-n", "prot", "--dry-run=server"], who=OTHER))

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
        check("not matched: the scale subresource as Argo", True,
              sh(["patch", "deployment", "web", "-n", "prot", "--subresource=scale", "--type=merge", "-p", '{"spec":{"replicas":2}}'], who=ARGO))

        print(f"-- the injected PreSync wait Job, exactly as the CMP builds it ({mode})")
        check("admit: the Job exactly as the CMP builds it, no stamp, no grant entry", True,
              sh(["create", "-f", "-"], wait_job("wait-ok"), ARGO))
        cases = [
            ("another image", dict(image="busybox")),
            ("an extra --url style flag in args", dict(args=["--change", "ch-1", "--timeout", "1h", "--url", "http://evil"])),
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
        check("admit: the Job with the CMP's CA volume and mount", True, sh(["create", "-f", "-"], wait_job("wait-ca", ca=CA_CONFIGMAP), ARGO))
        check("admit: the CA volume with the API server's defaultMode 420", True, sh(["create", "-f", "-"], wait_job(
            "wait-ca420", ca=CA_CONFIGMAP, mutate=lambda s: s["volumes"][1]["configMap"].update(defaultMode=420)), ARGO))
        check("admit: the Job on the previous core URL (one release)", True, sh(["create", "-f", "-"], wait_job(
            "wait-prev", env=[{"name": "CLEARANCE_URL", "value": PREV_URL},
                              {"name": "CLEARANCE_TOKEN_FILE", "value": "/var/run/secrets/tokens/clearance"}]), ARGO))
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
        sh(["label", "clearancegrant", "g1", "-n", "prot", "clearance.hangar.io/active-"], who=AGENT)
        # Deny: a missing param is a binding error and refuses; Warn: parameterNotFoundAction Allow admits, silently.
        r = sh(["create", "-f", "-"], cm("no-grant", H3), ARGO)
        results.append(r[0] == (not deny))
        print(("PASS " if r[0] == (not deny) else "FAIL ") +
              f"[{mode}] no active grant: {'refused (parameterNotFoundAction Deny)' if deny else 'admitted (parameterNotFoundAction Allow)'}"
              + ("" if r[0] == (not deny) else "\n     " + r[1][:300]))

        r = sh(["create", "-f", "-"], cm("by-other-2"), OTHER)
        results.append(r[0] == (not deny))
        print(("PASS " if r[0] == (not deny) else "FAIL ") +
              f"[{mode}] no active grant, another writer: {'refused too (the param resolves before matchConditions)' if deny else 'admitted'}")
        r = sh(["create", "-f", "-"], grant("g3", {}), AGENT)
        results.append(r[0])
        print(("PASS " if r[0] else "FAIL ") + f"[{mode}] no active grant: the agent can still create a grant (excluded from the policy)")
        sh(["delete", "clearancegrant", "g3", "-n", "prot"])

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
        sh(["delete", "clearancegrant", "clearance-merged", "-n", "shared"])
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
        check("the clock off (as shipped): a CREATE under an expired, still-valid grant is admitted (I-44)", True,
              sh(["create", "--dry-run=server", "-f", "-"], cm("fresh", H1), ARGO))
        need(["apply", "-f", "-"], {"apiVersion": "v1", "kind": "List", "items": load_policies(deny, create_clock=True)})
        def clock_on():
            for _ in range(60):
                ok, out = k.kubectl(["create", "--dry-run=server", "-f", "-"], cm("fresh", H1), ARGO)
                if "the CREATE-only clock" in out:
                    return
                time.sleep(1)
            raise RuntimeError("the CREATE-only clock never took effect: " + out)
        clock_on()
        check("the clock on: a CREATE after the grant's expiresAt is refused", False,
              sh(["create", "--dry-run=server", "-f", "-"], cm("fresh", H1), ARGO), "expired before this create")
        check("the clock on: an UPDATE is not checked by it (creationTimestamp is the original)", True,
              sh(["patch", "configmap", "app-cm", "-n", "prot", "--type=merge", "-p", '{"data":{"k":"v-clock"}}'], who=ARGO))
        check("the clock on: the wait Job (exempt) is still admitted", True,
              sh(["create", "--dry-run=server", "-f", "-"], wait_job("wait-clock"), ARGO))
        sh(["patch", "clearancegrant", "g1", "-n", "prot", "--type=merge", "-p", '{"spec":{"expiresAt":"2099-01-01T00:00:00Z"}}'], who=AGENT)
        check("the clock on: a CREATE before the grant's expiresAt is admitted", True,
              sh(["create", "--dry-run=server", "-f", "-"], cm("fresh", H1), ARGO))
        check("the clock on: a client-sent creationTimestamp in the past changes nothing (the API server overwrites it)", True,
              sh(["create", "--dry-run=server", "-f", "-"], cm("fresh", H1, creationTimestamp="2019-01-01T00:00:00Z"), ARGO))
        sh(["patch", "clearancegrant", "g1", "-n", "prot", "--type=merge", "-p", '{"spec":{"expiresAt":"2020-01-01T00:00:00Z"}}'], who=AGENT)
        time.sleep(1)
        check("the clock on: a client-sent creationTimestamp in the future does not rescue an expired grant", False,
              sh(["create", "--dry-run=server", "-f", "-"], cm("fresh", H1, creationTimestamp="2099-06-01T00:00:00Z"), ARGO),
              "expired before this create")
        sh(["patch", "clearancegrant", "g1", "-n", "prot", "--type=merge", "-p", '{"spec":{"expiresAt":"2099-01-01T00:00:00Z"}}'], who=AGENT)
        need(["apply", "-f", "-"], {"apiVersion": "v1", "kind": "List", "items": load_policies(deny)})
        time.sleep(2)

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


def main():
    if not os.environ.get("KUBEBUILDER_ASSETS"):
        if os.environ.get("CI") == "true":  # a green CI run must have tested something
            print("FAIL: KUBEBUILDER_ASSETS is not set under CI=true")
            return 1
        print("skipped: KUBEBUILDER_ASSETS is not set (setup-envtest use 1.36.2 -p path)")
        return 0
    results = run(deny=True) + run(deny=False) + run_platform(deny=True) + run_platform(deny=False) + run_status(deny=True) + run_status(deny=False)
    print(f"{sum(results)}/{len(results)} checks passed")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
