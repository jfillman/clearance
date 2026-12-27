#!/usr/bin/env python3
"""Calls every route method of the installed clearance_client and answers with the cases of answers.py.

    python python_client.py cases.json

It names no method: it takes them from the class, so it works with any release's client. Prints what failed, and exits
non-zero when something did.
"""

from __future__ import annotations

import http.server
import inspect
import json
import re
import sys
import threading

import clearance_client as cc

NOT_A_ROUTE = {"close", "verify_token"}
# The method answers less than the route does, on purpose: register_change_with_token has the rest.
LEFT_OUT = {"register_change": {"token", "render"}}


def serve(cases: list[dict]):
    routes = [(c, re.compile(re.sub(r"\\{[^/]*?\\}", "[^/]+", re.escape(c["path"])) + "$")) for c in cases]
    hits: list[dict] = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def answer(self):
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            path = self.path.split("?")[0]
            hit = [c for c, r in routes if c["method"] == self.command and r.match(path)]
            hit.sort(key=lambda c: c["path"].count("{"))
            body = json.dumps(hit[0]["answer"]).encode() if hit else b'{"error": "no such route in the contract"}'
            hits.extend(hit[:1])
            self.send_response(200 if hit else 404)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        do_GET = do_POST = do_PUT = answer

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return f"http://127.0.0.1:{server.server_port}", hits


def arguments(method) -> list:
    """One value for each parameter that must be given: a string, an empty list or an empty object."""
    out = []
    for p in inspect.signature(method).parameters.values():
        if p.default is p.empty and p.kind is p.POSITIONAL_OR_KEYWORD:
            a = str(p.annotation)
            out.append("x" if a.startswith("str") else [] if a.startswith("list") else {})
    return out


def missing(want, got, path: str = "") -> str:
    """Where got does not hold what want has; "" when it holds all of it."""
    if isinstance(want, dict) and isinstance(got, dict):
        for k, v in want.items():
            if k not in got:
                return f"{path}.{k} is not there"
            if where := missing(v, got[k], f"{path}.{k}"):
                return where
        return ""
    if isinstance(want, list) and isinstance(got, list) and len(want) == len(got):
        return next((w for i, v in enumerate(want) if (w := missing(v, got[i], f"{path}[{i}]"))), "")
    return "" if want == got and type(want) is type(got) else f"{path} is {got!r}, not {want!r}"


def names(error: Exception, fields: list[str]) -> bool:
    """Whether the error names one of the fields, in quotes as the client writes it: the bare word can be part of another."""
    return any(repr(f) in str(error) for f in fields)


def main(cases_file: str) -> int:
    with open(cases_file, encoding="utf-8") as f:
        doc = json.load(f)
    url, hits = serve(doc["cases"])
    failed, calls, refused = [], 0, 0
    for name, _ in inspect.getmembers(cc.CoreClient, inspect.isfunction):
        if name.startswith("_") or name in NOT_A_ROUTE:
            continue
        for strict in (False, True):
            where = f"{name} ({'strict' if strict else 'default'} mode)"
            hits.clear()
            calls += 1
            with cc.CoreClient(url, token="t", provider="p", retries=0, strict_responses=strict) as client:
                method = getattr(client, name)
                try:
                    got, error = method(*arguments(method)), None
                except Exception as e:  # noqa: BLE001 - whatever a client raises is the finding
                    got, error = None, e
            if not hits:
                failed.append(f"{where}: it did not reach a route of the contract: {error!r}")
                continue
            case = hits[0]
            if strict and case["added"]:
                refused += 1
                if not isinstance(error, cc.BadResponse) or not names(error, case["added"]):
                    failed.append(f"{where}: want a refusal that names one of {case['added']}, got {error!r}")
            elif error is not None:
                failed.append(f"{where}: {error!r}")
            else:
                want = {k: v for k, v in case["known"].items() if k not in LEFT_OUT.get(name, ())}
                if where_not := missing(want, got.to_dict()):
                    failed.append(f"{where}: {where_not}")
    for line in failed:
        print("FAIL Python client:", line)
    print(f"Python client {cc.__version__}, contract {doc['released']} against {doc['current']}: {calls} calls, "
          f"{refused} refused as strict mode should, {len(failed)} failed")
    return 1 if failed or calls < 20 else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
