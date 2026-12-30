#!/usr/bin/env python3
"""N-7: the product-domain migration against a real kube-apiserver (envtest binaries, as test_admission.py):
step 1 -> 2 -> 3 and the rollbacks 3 -> 2 -> 1, with the gate holding at every step (an unstamped object is never
admitted, a wrong hash never), and step 3's removal guard run through the agent's real REST code (go test
TestEnvtestDomainPass): it refuses while an object is stamped only with the legacy prefix (negative) and while an
admission policy reads the legacy CRD, and removes the legacy grants and CRD once neither holds.

    KUBEBUILDER_ASSETS=$(setup-envtest use 1.36.2 -p path) python3 providers/argocd/crd/test_domain.py

The product domain is a test domain, clearance.example. The legacy policies are admission.yaml in Deny (both fields
flipped); the product domain's are `clearance product-domain policy` over that same file. Grants are written as the
agent's user, from the same grant data for both groups, as the agent writes them from one pass over the feed.
"""
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_admission import AGENT, ARGO, H1, H3, OTHER, Apiserver, judging_dry_runs, load_policies, sync_job, wait_data, wait_job  # noqa: E402

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
D = "clearance.example"
LEG = "clearance.hangar.io"


def cm(name, legacy=None, new=None, ns="prot"):
    ann = {}
    if legacy:
        ann[LEG + "/rendered"] = legacy
    if new:
        ann[D + "/rendered"] = new
    md = {"name": name, "namespace": ns}
    if ann:
        md["annotations"] = ann
    return {"apiVersion": "v1", "kind": "ConfigMap", "metadata": md, "data": {"k": "v"}}


def grant(group, name, objects, ns="prot"):
    return {"apiVersion": group + "/v1", "kind": "ClearanceGrant",
            "metadata": {"name": name, "namespace": ns, "labels": {group + "/active": "true",
                                                                   "app.kubernetes.io/managed-by": "clearance-argocd-agent"}},
            "spec": {"subject": {"commit": "1" * 40, "tree": "d" * 64}, "expiresAt": "2099-01-01T00:00:00Z",
                     "clearance": {"id": "ch-1", "tier": 2},
                     "objects": {k: {"rendered": v, "changed": True} for k, v in objects.items()}}}


OBJECTS = {"/ConfigMap/app-cm": H1, "/ConfigMap/old-cm": H1, "/ConfigMap/both": H1, "/ConfigMap/newonly": H1,
           "/ConfigMap/mixed": H1, "/ConfigMap/bare": H1, "/ConfigMap/rb": H1, "/ConfigMap/after": H1}


def main():
    if not os.environ.get("KUBEBUILDER_ASSETS"):
        if os.environ.get("CI") == "true":
            print("FAIL: KUBEBUILDER_ASSETS is not set under CI=true")
            return 1
        print("skipped: KUBEBUILDER_ASSETS is not set (setup-envtest use 1.36.2 -p path)")
        return 0
    work = Path(tempfile.mkdtemp(prefix="clearance-n7-"))
    cli = work / "clearance"
    subprocess.run(["go", "build", "-o", str(cli), "./cmd/clearance"], cwd=ROOT, check=True)
    # The questions below are dry runs, so the policies run without the condition that lets one through.
    legacy_policies = judging_dry_runs(load_policies(deny=True))
    # The installer's render, as text (the command reads the file's own layout): Deny, both fields flipped.
    text = (HERE / "admission.yaml").read_text()
    assert text.count("validationActions: [Warn, Audit]") == 5 and text.count("    parameterNotFoundAction: Allow") == 2
    text = text.replace("validationActions: [Warn, Audit]", "validationActions: [Deny, Audit]").replace(
        "    parameterNotFoundAction: Allow", "    parameterNotFoundAction: Deny", 1)  # the Namespace's binding, the second, keeps Allow
    legacy_file = work / "admission-deny.yaml"
    legacy_file.write_text(text)

    def render(*args):
        return subprocess.run([str(cli), "product-domain", *args, "--domain", D], check=True, capture_output=True, text=True).stdout

    new_crd = list(yaml.safe_load_all(render("crd")))
    assert new_crd and new_crd[0]["spec"]["group"] == D

    def new_policies(step):
        return judging_dry_runs([d for d in yaml.safe_load_all(render("policy", "--step", str(step), "--policy", str(legacy_file))) if d])

    results, cel_errors = [], []

    with Apiserver(os.environ["KUBEBUILDER_ASSETS"]) as k:
        server = yaml.safe_load(Path(k.kubeconfig).read_text())["clusters"][0]["cluster"]["server"]
        token_file = work / "token"
        token_file.write_text("admintoken")

        def sh(args, doc=None, who=None):
            ok, out = k.kubectl(args, doc, who)
            low = out.lower()
            if "evaluation error" in low or "compilation failed" in low:
                cel_errors.append(out)
            return ok, out

        def need(args, doc=None, who=None):
            ok, out = sh(args, doc, who)
            if not ok:
                raise RuntimeError(f"setup failed: {args}: {out}")
            return out

        def check(name, want, got, text=None):
            ok, out = got
            good = ok == want and (not text or text in out)
            results.append(good)
            print(("PASS " if good else "FAIL ") + name + ("" if good else f"\n     ok={ok} out={out[:500]}"))

        def eventually(name, fn, tries=60):
            for _ in range(tries):
                if fn():
                    return
                time.sleep(1)
            raise RuntimeError("never: " + name)

        def apply(docs):
            need(["apply", "-f", "-"], {"apiVersion": "v1", "kind": "List", "items": docs})

        def delete_policies(docs):
            for d in docs:
                kind = "validatingadmissionpolicybinding" if d["kind"].endswith("Binding") else "validatingadmissionpolicy"
                sh(["delete", kind, d["metadata"]["name"], "--ignore-not-found"])

        def write_grant(group):
            g = grant(group, "g1", OBJECTS)
            need(["apply", "-f", "-"], g, AGENT)
            need(["patch", "clearancegrant." + group, "g1", "-n", "prot", "--subresource=status", "--type=merge",
                  "-p", '{"status":{"valid":true,"reason":"verified"}}'], who=AGENT)

        def create(doc, who=ARGO):
            return sh(["create", "--dry-run=server", "-f", "-"], doc, who)

        def go_pass(phase):
            env = dict(os.environ, CLEARANCE_ENVTEST_API=server, CLEARANCE_ENVTEST_TOKEN_FILE=str(token_file),
                       CLEARANCE_ENVTEST_CA_FILE=str(k.dir / "certs" / "apiserver.crt"), CLEARANCE_ENVTEST_PHASE=phase,
                       CLEARANCE_ENVTEST_DOMAIN=D)
            r = subprocess.run(["go", "test", "-count=1", "-run", "^TestEnvtestDomainPass$", "-v", "./internal/providers/argocd/agent/"],
                               cwd=ROOT, env=env, capture_output=True, text=True)
            return r.returncode == 0, (r.stdout + r.stderr)[-1500:]

        def present(what):
            return sh(["get", what])[0]

        # -- setup: the legacy CRD and policies (Deny), the product domain's CRD and step 1 policies, both grants.
        need(["apply", "-f", str(HERE / "clearancegrant-crd.yaml")])
        apply(new_crd)
        for crd in ("crd/clearancegrants." + LEG, "crd/clearancegrants." + D):
            need(["wait", "--for=condition=Established", crd, "--timeout=60s"])
        for who in (ARGO, AGENT, OTHER):
            need(["create", "clusterrolebinding", "t-" + who.split(":")[-1], "--clusterrole=cluster-admin", "--user=" + who])
        for name, labels in (("prot", {LEG + "/protected": "true"}), ("clearance-system", {})):
            need(["create", "-f", "-"], {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": name, "labels": labels}})
        apply(legacy_policies)
        apply(new_policies(1))
        # Wait for both grant-writer policies to refuse another writer. The legacy grant goes first: until a protected
        # namespace has its active legacy grant, the legacy Deny binding refuses every matched write there (the API server
        # resolves the parameter before the match conditions), the domain's grants included, as on a cluster.
        eventually("the grant-writer policy of " + LEG, lambda: "only the Clearance grant-sync agent" in
                   sh(["create", "--dry-run=server", "-f", "-"], grant(LEG, "probe", {}), OTHER)[1])
        write_grant(LEG)
        eventually("the grant-writer policy of " + D, lambda: "only the Clearance grant-sync agent" in
                   sh(["create", "--dry-run=server", "-f", "-"], grant(D, "probe", {}), OTHER)[1])
        write_grant(D)
        eventually("the protected-writes policies", lambda: not create(cm("probe"))[0])
        time.sleep(2)

        print("-- step 1: the legacy stamp; the legacy policy governs, the domain's checks what carries its stamp")
        check("step 1: admit a legacy-stamped object at its hash", True, sh(["create", "-f", "-"], cm("old-cm", legacy=H1), ARGO))
        check("step 1: refuse an unstamped object", False, create(cm("bare")), "no " + LEG + "/rendered annotation")
        check("step 1: refuse a legacy stamp at another hash", False, create(cm("app-cm", legacy=H3)), "at " + H3)
        check("step 1: refuse an object stamped only with the product domain (the legacy policy wants its stamp)", False,
              create(cm("newonly", new=H1)), "no " + LEG + "/rendered annotation")
        check("step 1: admit both stamps at the hash", True, create(cm("both", legacy=H1, new=H1)))
        check("step 1: refuse both stamps with the domain's at another hash (the domain's policy checks it)", False,
              create(cm("mixed", legacy=H1, new=H3)), "at " + H3)
        check("step 1: the wait Job is still exempt", True, create(wait_job("wait-1")))
        check("step 1: the wait Job that is no hook is still exempt", True, create(sync_job("aaaaaaaaa1")))
        check("step 1: its ConfigMap is still exempt", True, create(wait_data("clearance-awaiting-approval-sync-bbbbbbbbb1")))
        sh(["delete", "clearancegrant." + D, "g1", "-n", "prot"], who=AGENT)
        time.sleep(1)
        check("step 1: a namespace with no domain grant yet is governed by the legacy policy alone", True,
              create(cm("app-cm", legacy=H1)))
        check("step 1: ... and an unstamped object is still refused there", False, create(cm("bare")))
        write_grant(D)
        time.sleep(1)

        print("-- step 2: both stamps; the legacy group still read")
        apply(new_policies(2))
        time.sleep(2)
        check("step 2: admit both stamps at the hash", True, sh(["create", "-f", "-"], cm("both", legacy=H1, new=H1), ARGO))
        check("step 2: refuse both stamps with the domain's at another hash", False, create(cm("mixed", legacy=H1, new=H3)), "at " + H3)
        check("step 2: refuse both stamps with the legacy one at another hash", False, create(cm("mixed", legacy=H3, new=H1)), "at " + H3)
        check("step 2: refuse an unstamped object", False, create(cm("bare")))
        check("step 2: admit an update of an object stamped in step 1 (legacy only, still read)", True,
              sh(["patch", "configmap", "old-cm", "-n", "prot", "--type=merge", "-p", '{"data":{"k":"v2"}}'], who=ARGO))

        print("-- step 3: the domain's stamp only; the legacy policies removed")
        delete_policies(legacy_policies)
        # SEP-18: the step-2 copy of the legacy policy (for a namespace labelled only under the domain) reads the legacy
        # grants; the installer's step-3 render no longer has it, so it goes with the legacy policies.
        delete_policies([d for d in new_policies(2) if "domain-label" in d["metadata"]["name"]])
        apply(new_policies(3))
        eventually("the step-3 policy", lambda: "no " + D + "/rendered annotation" in create(cm("app-cm", legacy=H1))[1])
        check("step 3: admit an object stamped only with the product domain", True, sh(["create", "-f", "-"], cm("newonly", new=H1), ARGO))
        check("step 3: refuse an object stamped only with the legacy prefix", False, create(cm("app-cm", legacy=H1)),
              "no " + D + "/rendered annotation")
        check("step 3: refuse an unstamped object", False, create(cm("bare")), "no " + D + "/rendered annotation")
        check("step 3: refuse the domain's stamp at another hash", False, create(cm("app-cm", new=H3)), "at " + H3)
        check("step 3: the wait Job is still exempt", True, create(wait_job("wait-3")))
        check("step 3: the wait Job that is no hook is still exempt", True, create(sync_job("aaaaaaaaa3")))
        check("step 3: its ConfigMap is still exempt", True, create(wait_data("clearance-awaiting-approval-sync-bbbbbbbbb3")))

        print("-- step 3: the removal guard, through the agent's REST code")
        # old-cm is stamped only with the legacy prefix (step 1): the guard must refuse (negative).
        check("guard: refuses while an object is stamped only with the legacy prefix", True, go_pass("refuse"))
        check("guard: ... the legacy CRD is still there", True, (present("crd/clearancegrants." + LEG), ""))
        check("guard: ... and its grant", True, sh(["get", "clearancegrant." + LEG, "g1", "-n", "prot"]))
        # The object re-stamped (the plugin at step 3 renders it again): an admin's patch, outside the policy's match.
        need(["patch", "configmap", "old-cm", "-n", "prot", "--type=merge", "-p",
              json.dumps({"metadata": {"annotations": {D + "/rendered": H1, LEG + "/rendered": None}}})])
        leftover = [d for d in legacy_policies if d["kind"] == "ValidatingAdmissionPolicy" and d["metadata"]["name"] == "clearance-protected-writes"]
        leftover = json.loads(json.dumps(leftover))
        leftover[0]["metadata"]["name"] = "leftover-reads-legacy"
        apply(leftover)  # a policy (no binding needed) that still takes its parameters from the legacy CRD
        check("guard: refuses while an admission policy reads the legacy CRD", True, go_pass("policy"))
        check("guard: ... the legacy CRD is still there", True, (present("crd/clearancegrants." + LEG), ""))
        sh(["delete", "validatingadmissionpolicy", "leftover-reads-legacy"])
        check("guard: removes the legacy grants and then the CRD once neither holds", True, go_pass("remove"))
        eventually("the legacy CRD gone", lambda: not present("crd/clearancegrants." + LEG))
        check("guard: the legacy CRD is gone", False, (present("crd/clearancegrants." + LEG), ""))
        check("step 3 after the removal: the gate still admits the domain's stamp", True, create(cm("after", new=H1)))
        check("step 3 after the removal: and refuses an unstamped object", False, create(cm("bare")))

        print("-- rollback 3 -> 2: the legacy CRD and policies reinstalled; its grants come back from the feed")
        need(["apply", "-f", str(HERE / "clearancegrant-crd.yaml")])
        need(["wait", "--for=condition=Established", "crd/clearancegrants." + LEG, "--timeout=60s"])
        apply(legacy_policies)
        apply(new_policies(2))
        eventually("the legacy policy back", lambda: not create(cm("rb", legacy=H1, new=H1))[0])
        check("rollback 3 -> 2: before the legacy grant is re-created a write is refused (fail closed)", False,
              create(cm("rb", legacy=H1, new=H1)))
        write_grant(LEG)  # what the agent does on its next pass, from the signed feed
        time.sleep(1)
        check("rollback 3 -> 2: then admitted with both stamps", True, create(cm("rb", legacy=H1, new=H1)))
        check("rollback 3 -> 2: an unstamped object is refused", False, create(cm("bare")))
        check("rollback 3 -> 2: a domain-only object is refused (the legacy policy governs again)", False, create(cm("rb", new=H1)))

        print("-- rollback 2 -> 1")
        apply(new_policies(1))
        time.sleep(2)
        check("rollback 2 -> 1: admit the legacy stamp at the hash", True, create(cm("rb", legacy=H1)))
        check("rollback 2 -> 1: refuse an unstamped object", False, create(cm("bare")))

    results.append(not cel_errors)
    print(("PASS " if not cel_errors else "FAIL ") + "no CEL evaluation error in any response" + ("" if not cel_errors else "\n" + cel_errors[0]))
    print(f"{sum(results)}/{len(results)} checks passed")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
