"""GW-8: the foreign (plain AuthZEN) request is its own model; the native one is unchanged and there is no union."""

from __future__ import annotations

import clearance_client as cc
from clearance_client import _models as m

FOREIGN = {
    "subject": {"type": "identity", "id": "spiffe://example.org/ns/agents/sa/bot"},
    "action": {"name": "tools/call", "properties": {"args": {"query": "up"}, "args_truncated": False}},
    "resource": {"type": "tool", "id": "catalog.read"},
    "context": {"agent": "anything the gateway maps"},  # a member the contract does not name: the core ignores it
}


def test_the_foreign_request_round_trips_and_ignores_unknown_members():
    req = cc.ForeignRequest.from_dict(FOREIGN, strict=False)
    assert req.subject.id.startswith("spiffe://") and req.action.name == "tools/call"
    assert req.action.properties.args == {"query": "up"} and req.action.properties.args_truncated is False
    assert req.resource.id == "catalog.read"
    out = req.to_dict()
    assert out["subject"]["id"] == FOREIGN["subject"]["id"] and "agent" not in out.get("context", {})


def test_the_foreign_request_requires_what_the_core_requires():
    fields = {f.json: f.required for f in m.ForeignRequest._FIELDS}
    assert fields == {"action": True, "context": False, "resource": False, "subject": True}
    assert {f.json: f.required for f in m.ForeignSubject._FIELDS}["id"] is True
    assert {f.json: f.required for f in m.ForeignAction._FIELDS}["name"] is True
    assert not m.ForeignRequest._STRICT  # open: the core ignores a member it does not know


def test_the_native_request_and_the_operation_are_unchanged():
    assert m.EvaluationRequest._STRICT
    assert [f.json for f in m.EvaluationRequest._FIELDS] == ["action", "context", "resource", "subject"]
    assert m.OPERATIONS["evaluate"].request is m.EvaluationRequest  # no request-side union
