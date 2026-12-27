#!/usr/bin/env python3
"""The answers a released client is tried with (tools/clientcompat/run.sh, docs/consumers.md "Client compatibility").

    answers.py CURRENT_CONTRACT RELEASED_CONTRACT > cases.json

For every operation of the released contract it makes one 200 answer that follows the current contract, with every optional
field present, also inside lists. Beside it, `known` is the same answer with only what the released contract names, and `added`
is the names of the fields that were left out. Only the shape is made here: a value means nothing.
"""

from __future__ import annotations

import json
import re
import sys

TIME = "2026-01-02T03:04:05+02:00"  # an offset, so that no client writes it back in another form


class Contract:
    def __init__(self, doc: dict):
        self.doc = doc
        self.schemas = doc.get("components", {}).get("schemas", {})
        self.revision = doc["info"]["version"]

    def operations(self) -> dict[str, tuple[str, str, dict | None]]:
        """operationId: (method, path, the schema of the JSON 200 answer)."""
        out = {}
        for path, item in self.doc["paths"].items():
            for method, op in item.items():
                if not isinstance(op, dict) or "operationId" not in op:
                    continue
                content = (op["responses"].get("200") or {}).get("content") or {}
                schema = (content.get("application/json") or {}).get("schema")
                out[op["operationId"]] = (method.upper(), path, schema)
        return out

    def flat(self, schema) -> dict:
        """The schema with its $ref, its allOf and the null of a nullable resolved."""
        if schema is True:
            return {}
        if "$ref" in schema:
            return self.flat(self.schemas[schema["$ref"].rsplit("/", 1)[1]])
        for union in ("oneOf", "anyOf"):
            if union in schema:
                real = [s for s in schema[union] if s.get("type") != "null"]
                if len(real) != 1:
                    raise SystemExit(f"answers.py: a union of {len(real)} types in an answer: teach it which one to send")
                return self.flat(real[0])
        if "allOf" in schema:
            out = {k: v for k, v in schema.items() if k != "allOf"}
            for part in schema["allOf"]:
                part = self.flat(part)
                props = {**out.get("properties", {}), **part.get("properties", {})}
                required = list(dict.fromkeys(out.get("required", []) + part.get("required", [])))
                out = {**out, **part, "properties": props, "required": required}
            return out
        return schema


def kind(schema: dict) -> str:
    t = schema.get("type")
    if isinstance(t, list):
        t = next(x for x in t if x != "null")
    return t or ("object" if "properties" in schema else "any")


def sample(c: Contract, schema, name: str = "", above: tuple = ()):
    """A value of the schema with every field. A type inside itself is left out the second time."""
    ref = schema.get("$ref") if isinstance(schema, dict) else None
    s = c.flat(schema)
    k = kind(s)
    if "enum" in s:
        return next(v for v in s["enum"] if v is not None)
    if "const" in s:
        return s["const"]
    if k == "object":
        above = above + ((ref,) if ref else ())
        out = {}
        for field, sub in s.get("properties", {}).items():
            if _refs(sub) & set(above):
                if field in s.get("required", []):
                    out[field] = [] if kind(c.flat(sub)) == "array" else None
                continue
            out[field] = sample(c, sub, field, above)
        extra = s.get("additionalProperties")
        if isinstance(extra, dict) or (extra is True and not out):
            out["k"] = sample(c, extra, "", above)
        return out
    if k == "array":
        return [sample(c, s.get("items", {}), name, above) for _ in range(2)]
    if k == "integer":
        return 7
    if k == "number":
        return 1.5
    if k == "boolean":
        return True
    if k == "any" and re.search(r"(^|_)seq$", name):
        return 7
    if s.get("format") == "date-time":
        return TIME
    return f"a {name or 'value'}"


def _refs(schema) -> set[str]:
    if not isinstance(schema, dict):
        return set()
    out = {schema["$ref"]} if "$ref" in schema else set()
    for sub in schema.get("oneOf", []) + schema.get("anyOf", []):
        out |= _refs(sub)
    return out | _refs(schema.get("items"))


def known(c: Contract, schema, value, added: set[str], path: str):
    """value with only the fields that the (released) contract names; the names of the others go into added."""
    s = c.flat(schema)
    if isinstance(value, list) and kind(s) == "array":
        return [known(c, s.get("items", {}), v, added, path + "[]") for v in value]
    if not isinstance(value, dict) or kind(s) != "object":
        return value
    props, extra, out = s.get("properties", {}), s.get("additionalProperties"), {}
    if gone := [f for f in s.get("required", []) if f not in value]:
        raise SystemExit(f"answers.py: {path}: the released contract promises {gone}, and the current one does not have it")
    for field, v in value.items():
        if field in props:
            out[field] = known(c, props[field], v, added, f"{path}.{field}")
        elif isinstance(extra, dict):
            out[field] = known(c, extra, v, added, f"{path}.{field}")
        elif extra is True or not props:
            out[field] = v
        else:
            added.add(field)
    return out


def cases(current: dict, released: dict) -> dict:
    now, then = Contract(current), Contract(released)
    out = {"current": now.revision, "released": then.revision, "cases": []}
    ops = now.operations()
    for op, (method, path, schema) in then.operations().items():
        if schema is None:
            continue
        if op not in ops:
            raise SystemExit(f"answers.py: the operation {op} is gone from the current contract")
        answer = sample(now, ops[op][2])
        added: set[str] = set()
        out["cases"].append({"op": op, "method": method, "path": path, "answer": answer,
                             "known": known(then, schema, answer, added, op), "added": sorted(added)})
    return out


if __name__ == "__main__":
    with open(sys.argv[1], encoding="utf-8") as a, open(sys.argv[2], encoding="utf-8") as b:
        json.dump(cases(json.load(a), json.load(b)), sys.stdout, indent=1)
