#!/usr/bin/env python3
"""Tests of tools/cmp-tools-check.py and tools/cmp-compare.py: each accepts what is right and names each thing that is wrong.

Run: python3 tools/cmp_tools_test.py    (needs PyYAML; the cmp-ha job runs it)"""
import copy
import importlib.util
import os
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))


def load(name):
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), os.path.join(HERE, name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


tools_check, compare = load("cmp-tools-check"), load("cmp-compare")
IMAGE = "quay.io/argoproj/argocd:v3.5.13"


def deployment():
    return {"kind": "Deployment", "metadata": {"name": "argocd-repo-server"}, "spec": {"template": {"spec": {
        "initContainers": [
            {"name": "copyutil", "image": IMAGE, "volumeMounts": [{"name": "var-files", "mountPath": "/var/run/argocd"}]},
            {"name": "copy-argocd-tools", "image": IMAGE,
             "securityContext": {"runAsNonRoot": True, "readOnlyRootFilesystem": True, "allowPrivilegeEscalation": False,
                                 "capabilities": {"drop": ["ALL"]}},
             "resources": {"requests": {"ephemeral-storage": "100Mi"}, "limits": {"memory": "256Mi"}},
             "volumeMounts": [{"name": "argocd-tools", "mountPath": "/opt/argocd-tools"}]}],
        "containers": [
            {"name": "repo-server", "image": IMAGE, "volumeMounts": [{"name": "var-files", "mountPath": "/var/run/argocd"}]},
            {"name": "clearance-cmp", "image": "clearance-cmp:x",
             "env": [{"name": "CLEARANCE_CMP_TOOLS_DIR", "value": "/opt/argocd-tools"}],
             "volumeMounts": [{"name": "argocd-tools", "mountPath": "/opt/argocd-tools", "readOnly": True}]}],
        "volumes": [{"name": "var-files", "emptyDir": {}}, {"name": "argocd-tools", "emptyDir": {}}]}}}}


class ToolsCheck(unittest.TestCase):
    def test_accepts_the_documented_shape(self):
        self.assertEqual(tools_check.check([None, {"kind": "Service", "metadata": {"name": "x"}}, deployment()], IMAGE), IMAGE)

    def test_names_what_is_wrong(self):
        def init(p):
            return p["initContainers"][1]

        def side(p):
            return p["containers"][1]

        cases = {
            "another image": (lambda p: init(p).update(image="argocd:other"), "the repo-server"),
            "no init container": (lambda p: p["initContainers"].pop(), "0 of the init container"),
            "root": (lambda p: init(p)["securityContext"].pop("runAsNonRoot"), "too many rights"),
            "a writable root": (lambda p: init(p)["securityContext"].update(readOnlyRootFilesystem=False), "too many rights"),
            "a capability": (lambda p: init(p)["securityContext"]["capabilities"].update(add=["CHOWN"]), "too many rights"),
            "escalation": (lambda p: init(p)["securityContext"].pop("allowPrivilegeEscalation"), "too many rights"),
            "no request": (lambda p: init(p)["resources"]["requests"].clear(), "requests no ephemeral-storage"),
            "a limit": (lambda p: init(p)["resources"]["limits"].update({"ephemeral-storage": "100Mi"}), "limits ephemeral-storage"),
            "a writable mount": (lambda p: side(p)["volumeMounts"][0].pop("readOnly"), "can write"),
            "a second, writable mount": (lambda p: side(p)["volumeMounts"].append({"name": "argocd-tools", "mountPath": "/w"}), "can write to the tools at /w"),
            "no mount": (lambda p: side(p)["volumeMounts"].clear(), "0 of the sidecar's mount"),
            "no setting": (lambda p: side(p)["env"].clear(), "0 of CLEARANCE_CMP_TOOLS_DIR"),
            "another path": (lambda p: init(p)["volumeMounts"][0].update(mountPath="/tools"), "mounts"),
            "var-files too": (lambda p: init(p)["volumeMounts"].append({"name": "var-files", "mountPath": "/x"}), "mounts"),
            "another writer": (lambda p: p["containers"][0]["volumeMounts"].append({"name": "argocd-tools", "mountPath": "/t"}), "repo-server"),
            "a host path": (lambda p: p["volumes"].__setitem__(1, {"name": "argocd-tools", "hostPath": {"path": "/x"}}), "no emptyDir"),
        }
        for name, (change, want) in cases.items():
            with self.subTest(name):
                d = copy.deepcopy(deployment())
                change(d["spec"]["template"]["spec"])
                with self.assertRaisesRegex(ValueError, want):
                    tools_check.check([d])

    def test_the_wanted_image(self):
        with self.assertRaisesRegex(ValueError, "want argocd:new"):
            tools_check.check([deployment()], "argocd:new")


ARGO = """
apiVersion: v1
kind: ConfigMap
metadata:
  name: a
  annotations: {argocd.argoproj.io/tracking-id: "argo-a:/ConfigMap:ns/a"}
data: {text: "x\\n"}
"""
PLUGIN = """
apiVersion: v1
kind: ConfigMap
metadata:
  name: a
  namespace: ns
  annotations:
    argocd.argoproj.io/tracking-id: "a:/ConfigMap:ns/a"
    example.test/rendered: "1"
    example.test/tree: "2"
    example.test/grant: "3"
data: {text: "x\\n"}
"""


class Compare(unittest.TestCase):
    def diff(self, a, b):
        return list(compare.differences(*(compare.objects(t, "example.test", "ns") for t in (a, b))))

    def test_stamps_and_tracking_are_no_difference(self):
        self.assertEqual(self.diff(ARGO, PLUGIN), [])

    def test_differences(self):
        for name, plugin, want in (
                ("a value", PLUGIN.replace("x\\n", "x\\n\\n"), "/data/text: Argo CD"),
                ("a type", PLUGIN.replace('"x\\n"', "1"), "/data/text: Argo CD"),
                ("another annotation", PLUGIN.replace("example.test/tree", "example.test/other"), "annotations: only the plugin has it"),
                ("another namespace", PLUGIN.replace("namespace: ns", "namespace: other"), "only Argo CD has it"),
                ("one more object", PLUGIN + "---" + PLUGIN.replace("name: a", "name: b"), "only the plugin has it")):
            with self.subTest(name):
                found = self.diff(ARGO, plugin)
                self.assertTrue(found and any(want in f for f in found), found)

    def test_the_same_kind_and_name_in_two_groups(self):
        def widget(version, text="x"):
            return ARGO.replace("apiVersion: v1", "apiVersion: " + version).replace("ConfigMap\n", "Widget\n").replace('"x', '"' + text)

        both = widget("a.example/v1") + "---" + widget("b.example/v1")
        self.assertEqual(self.diff(both, both), [])
        found = self.diff(both, widget("a.example/v1") + "---" + widget("b.example/v1", "y"))
        self.assertTrue(len(found) == 1 and "Widget.b.example ns/a" in found[0], found)
        with self.assertRaises(ValueError):  # two versions of one group are one object
            compare.objects(widget("a.example/v1") + "---" + widget("a.example/v2"), "example.test", "ns")

    def test_what_cannot_be_compared(self):
        for name, text in (("nothing", ""), ("an object twice", ARGO + "---" + ARGO)):
            with self.subTest(name), self.assertRaises(ValueError):
                compare.objects(text, "example.test", "ns")


if __name__ == "__main__":
    unittest.main()
