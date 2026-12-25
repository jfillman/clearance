"""The gateway conformance test's client (tools/gateway-conformance/run.sh runs one phase at a time with kubectl exec).

It speaks MCP to agentgateway, reads the evidence chain from clearance-api, and prints one PASS or FAIL line per
check; a phase exits 1 on any FAIL. What must outlive a phase (the MCP session) is kept in /state.
Python's standard library only.
"""

import http.client
import json
import os
import socket
import sys
import threading
import time

GATEWAY = ("agentgateway.clearance-gw4.svc", 3000)
CORE = ("clearance-core.clearance.svc", 8080)
API = ("clearance-api.clearance.svc", 8080)
SERVER = ("sample-mcp.clearance-gw4.svc", 8000)
AGENT = "spiffe://cluster.local/ns/agents/sa/demo-agent"
ADAPTER = "clearance-extauthz"
INIT_TRIES = 6  # open_session
CONNECT_TRIES = 6  # wait_for_gateway
# The core's decision p99 for a foreign call (ADR 0009 decision 11, spec Q-5), not the end-to-end time. A shared CI runner
# cannot hold the target reliably, so the pull request run only warns above it and fails above the limit; the scheduled
# run (--strict, .github/workflows/gateway-latency.yaml) fails at the target itself.
P99_TARGET_MS = 50.0
P99_LIMIT_MS = 250.0

failed = 0


def check(name, ok, detail=""):
    global failed
    failed += 0 if ok else 1
    print(f"{'PASS' if ok else 'FAIL'} {name}{': ' + str(detail) if detail else ''}", flush=True)
    return ok


def token():
    with open("/var/run/clearance/token") as f:
        return f.read().strip()


def request(conn, method, path, body=None, headers=None):
    conn.request(method, path, None if body is None else json.dumps(body), headers or {})
    r = conn.getresponse()
    data = r.read().decode()
    return r.status, {k.lower(): v for k, v in r.getheaders()}, data


def once(addr, method, path, body=None, headers=None):
    conn = http.client.HTTPConnection(*addr, timeout=20)
    try:
        return request(conn, method, path, body, headers)
    finally:
        conn.close()


def api(path):
    status, _, data = once(API, "GET", path, headers={"Authorization": "Bearer " + token()})
    if status != 200:
        raise RuntimeError(f"GET {path}: HTTP {status} {data[:300]}")
    return json.loads(data)


def head():
    """The newest record's seq (the list is newest first)."""
    items = api("/v1/evidence?limit=1")["items"]
    return int(items[0]["seq"]) if items else 0


def record(seq):
    rec = api(f"/v1/evidence/{seq}")
    return rec.get("record", rec)


def calls():
    return json.loads(once(SERVER, "GET", "/calls")[2])


def mcp(method, params=None, session=None, notify=False, conn=None):
    """One MCP message through the gateway: (status, headers, the JSON-RPC answer or the raw body)."""
    msg = {"jsonrpc": "2.0", "method": method}
    if not notify:
        msg["id"] = 1
    if params is not None:
        msg["params"] = params
    headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
    if session:
        headers["Mcp-Session-Id"] = session
        headers["Mcp-Protocol-Version"] = "2025-06-18"
    send = (lambda *a: request(conn, *a)) if conn else (lambda *a: once(GATEWAY, *a))
    status, h, data = send("POST", "/mcp", msg, headers)
    if h.get("content-type", "").startswith("text/event-stream"):
        data = "".join(line[5:].strip() for line in data.splitlines() if line.startswith("data:"))
    try:
        return status, h, json.loads(data) if data else None
    except ValueError:
        return status, h, data


def call(tool, session, conn=None):
    return mcp("tools/call", {"name": tool, "arguments": {"query": "kind=component"}}, session, conn=conn)


def open_session(prefix):
    """initialize and notifications/initialized: the session id, and the record id of each."""
    # Just after the rollout the gateway may not reach the MCP server's Service yet. That one answer, a 500 with "failed
    # to send message", is tried again, at most INIT_TRIES times with a doubling wait, and each retry is logged.
    for attempt in range(1, INIT_TRIES + 1):
        status, h, body = mcp("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                             "clientInfo": {"name": "conformance", "version": "1"}})
        error = body.get("error") if isinstance(body, dict) else None
        unsent = status == 500 and isinstance(error, dict) and error.get("message") == "failed to send message"
        if not unsent or attempt == INIT_TRIES:
            break
        wait = 2 ** (attempt - 1)
        print(f"RETRY {prefix}initialize: 500 failed to send message (try {attempt} of {INIT_TRIES}), "
              f"again in {wait}s", flush=True)
        time.sleep(wait)
    check(f"{prefix}initialize", status == 200 and "result" in (body or {}), (status, body))
    session = h.get("mcp-session-id")
    status2, h2, body2 = mcp("notifications/initialized", session=session, notify=True)
    check(f"{prefix}notifications/initialized", status2 in (200, 202), (status2, body2))
    return session, {"initialize": h.get("clearance-record"), "notifications/initialized": h2.get("clearance-record")}


def check_record(name, seq, **want):
    if not check(f"{name}: the answer names a record", bool(seq), seq):
        return
    rec = record(seq)
    got = {k: rec.get(k) for k in want}
    check(f"{name}: record {seq}", got == want, got if got != want else json.dumps(got, sort_keys=True))
    caller = (rec.get("caller") or {}).get("provider")
    check(f"{name}: written for a foreign call by {ADAPTER}",
          rec.get("profile") == "foreign" and caller == ADAPTER and rec.get("agent") == "demo-agent",
          {"profile": rec.get("profile"), "provider": caller, "agent": rec.get("agent")})


def wait_for_gateway():
    """Until the gateway's Service accepts a TCP connection: just after the rollout it may not route to the pod yet. It
    sends no request, so no answer of the gateway is ever asked for twice."""
    for attempt in range(1, CONNECT_TRIES + 1):
        try:
            socket.create_connection(GATEWAY, timeout=20).close()
            return
        except ConnectionRefusedError:
            if attempt == CONNECT_TRIES:
                raise
        wait = 2 ** (attempt - 1)
        print(f"RETRY connect to the gateway: refused (try {attempt} of {CONNECT_TRIES}), again in {wait}s", flush=True)
        time.sleep(wait)


def handshake():
    wait_for_gateway()
    session, records = open_session("")
    for method in ("tools/list", "ping"):
        status, h, body = mcp(method, session=session)
        check(method, status == 200 and "result" in (body or {}), (status, body))
        records[method] = h.get("clearance-record")
    for method, seq in records.items():
        check_record(method, seq, tool=method, decision="allow", tier=0)
    with open("/state/session", "w") as f:
        f.write(session or "")


def session_id():
    with open("/state/session") as f:
        return f.read()


def allowed():
    before = len(calls())
    status, h, body = call("catalog.read", session_id())
    check("allowed call: the tool's result comes back",
          status == 200 and "ran catalog.read" in json.dumps(body), (status, body))
    check("allowed call: the MCP server ran it", calls()[before:] == ["catalog.read"], calls()[before:])
    check_record("allowed call", h.get("clearance-record"), tool="catalog.read", decision="allow", principal=AGENT)


def refused():
    before = len(calls())
    status, h, body = call("metrics.query", session_id())
    body = body if isinstance(body, dict) else {}
    check("refused call: HTTP 403 with the rule id",
          status == 403 and body.get("rule") == "R006" and body.get("decision") is False, (status, body))
    check("refused call: the MCP server did not run it", len(calls()) == before, calls()[before:])
    check_record("refused call", h.get("clearance-record"), tool="metrics.query", decision="deny", rule="R006",
                 principal=AGENT)


def core_down():
    before, seq = len(calls()), head()
    status, h, body = call("catalog.read", session_id())
    body = body if isinstance(body, dict) else {}
    check("core down: the call is denied",
          status == 403 and body.get("reason") == "core-unavailable" and body.get("decision") is False, (status, body))
    check("core down: the MCP server did not run it", len(calls()) == before, calls()[before:])
    check("core down: no record is claimed", "clearance-record" not in h, h.get("clearance-record"))
    check("core down: no record was written", head() == seq, f"head {seq} then {head()}")


def adapter_down():
    """The gateway's own failureMode: deny, with nothing answering ext_authz."""
    before, seq = len(calls()), head()
    status, h, body = call("catalog.read", session_id())
    check("adapter down: agentgateway denies (failureMode: deny)", status == 403, (status, body))
    check("adapter down: the MCP server did not run it", len(calls()) == before, calls()[before:])
    check("adapter down: no record was written", head() == seq and "clearance-record" not in h, f"head {head()}")


def recovered():
    status, h, body = call("catalog.read", session_id())
    check("core back: the same session's call is allowed again", status == 200, (status, body))
    check_record("core back", h.get("clearance-record"), tool="catalog.read", decision="allow")


def adapter_back():
    """After the adapter returns, the gateway may still deny a call (an old connection or endpoint). Wait, for at most
    30 s, until 10 calls in a row are allowed; from then on every call must be. Only an allowed call with its record and
    the gateway's own denial are expected here: any other answer fails at once."""
    session, denied, row = session_id(), 0, 0
    end = time.monotonic() + 30
    while row < 10 and time.monotonic() < end:
        status, h, body = call("catalog.read", session)
        if status == 200 and "clearance-record" in h:
            row += 1
        elif status == 403 and body == "authorization failed" and "clearance-record" not in h:
            denied, row = denied + 1, 0
            time.sleep(0.2)
        else:
            check("adapter back: a call is allowed with its record, or denied by the gateway", False, (status, h, body))
            return
    check("adapter back: 10 calls in a row are allowed within 30 s", row == 10, f"{denied} calls denied before")


def rolling_restart(started="/state/rolling", stop="/state/rolling-stop", limit=900):
    """Steady calls from four callers while run.sh restarts the adapter's pods one after the other: none may be denied. It
    makes the file `started` once every caller has had an allowed call, and goes on until the file `stop` is there.
    The limit is longer than run.sh's three restarts can take."""
    session, before = session_id(), len(calls())
    begin, lock, allowed_by, bad, slowest = time.monotonic(), threading.Lock(), [0] * 4, [], 0.0
    halt = threading.Event()

    def caller(n):
        nonlocal slowest
        while not halt.is_set():
            at = time.monotonic()
            try:
                status, h, body = call("catalog.read", session)
                ok, answer = status == 200 and "clearance-record" in h, (status, h.get("clearance-record"), body)
            except (OSError, http.client.HTTPException) as e:
                ok, answer = False, repr(e)
            with lock:
                slowest = max(slowest, time.monotonic() - at)
                if ok:
                    allowed_by[n] += 1
                else:
                    bad.append((round(at - begin, 2), answer))
            halt.wait(0.05)

    callers = [threading.Thread(target=caller, args=(n,), daemon=True) for n in range(len(allowed_by))]
    for t in callers:
        t.start()
    ready = False
    while not os.path.exists(stop) and time.monotonic() - begin < limit:
        if not ready and all(allowed_by):
            ready = True
            open(started, "w").close()
        time.sleep(0.1)
    stopped = os.path.exists(stop)
    halt.set()
    for t in callers:
        t.join(30)
    total = sum(allowed_by) + len(bad)
    print(f"rolling restart: {total} calls in {time.monotonic() - begin:.0f} s, {len(bad)} not allowed, "
          f"slowest {slowest * 1000:.0f} ms", flush=True)
    for at, answer in bad[:20]:
        print(f"  at {at} s: {answer}", flush=True)
    check("rolling restart: the restarts ended while the calls ran", ready and stopped, f"started {ready}, ended {stopped}")
    check("rolling restart: at least 200 calls were made", total >= 200, total)
    check("rolling restart: no call was denied or failed", not bad, f"{len(bad)} of {total}")
    ran = len(calls()) - before
    check("rolling restart: the MCP server ran each allowed call once", ran == sum(allowed_by), (ran, sum(allowed_by)))


def verify():
    out = api("/v1/evidence/verify")
    check("the whole chain verifies", out.get("ok") is True, out)


def percentile(samples, p):
    s = sorted(samples)
    return s[min(len(s) - 1, int(round(p / 100 * len(s) + 0.5)) - 1)]


def timed(n, warmup, one):
    out = []
    for i in range(warmup + n):
        start = time.perf_counter()
        one()
        if i >= warmup:
            out.append((time.perf_counter() - start) * 1000)
    return out


def judge_latency(p99, strict):
    """The core's p99 against the gate: (passes, the check's name, a warning or None)."""
    if strict:
        return p99 < P99_TARGET_MS, f"latency: the core's p99 is under {P99_TARGET_MS:.0f} ms", None
    warning = None
    if P99_TARGET_MS < p99 <= P99_LIMIT_MS:
        warning = (f"the core's decision p99 was {p99:.1f} ms, above the {P99_TARGET_MS:.0f} ms target; this run fails only "
                   f"above {P99_LIMIT_MS:.0f} ms, and the scheduled gateway-latency run enforces the target")
    return p99 <= P99_LIMIT_MS, f"latency: the core's p99 is at most {P99_LIMIT_MS:.0f} ms", warning


def latency(mode=""):
    core = http.client.HTTPConnection(*CORE, timeout=20)
    headers = {"Authorization": "Bearer " + token(), "Content-Type": "application/json"}
    evaluation = {"subject": {"type": "identity", "id": AGENT}, "action": {"name": "tools/call"},
                  "resource": {"type": "tool", "id": "catalog.read"},
                  "context": {"args": {"query": "kind=component"}}}
    wrong = []

    def direct():
        status, _, data = request(core, "POST", "/access/v1/evaluation", evaluation, headers)
        if status != 200 or json.loads(data).get("decision") is not True:
            wrong.append((status, data[:200]))

    decisions = timed(1000, 50, direct)
    check("latency: every direct decision was an allow", not wrong, wrong[:3])
    session = session_id()

    def through():
        # A connection per call: the figure includes its setup, as a new client's first call would.
        status, _, body = call("catalog.read", session)
        if status != 200:
            wrong.append((status, body))

    gateway = timed(500, 20, through)
    check("latency: every call through the gateway was allowed", not wrong, wrong[:3])
    rows = [("core decision (POST /access/v1/evaluation)", decisions),
            ("tools/call through agentgateway, end to end", gateway)]
    lines = ["| Measured (sequential, in cluster) | calls | p50 ms | p99 ms |", "| --- | ---: | ---: | ---: |"]
    lines += [f"| {name} | {len(s)} | {percentile(s, 50):.1f} | {percentile(s, 99):.1f} |" for name, s in rows]
    print("\n".join(["SUMMARY"] + lines), flush=True)
    p99 = percentile(decisions, 99)
    ok, name, warning = judge_latency(p99, mode == "--strict")
    if warning:
        print(f"::warning title=core p99 above target::{warning}", flush=True)
    check(name, ok, f"{p99:.1f} ms")


PHASES = {f.__name__.replace("_", "-"): f
          for f in (handshake, allowed, refused, core_down, adapter_down, adapter_back, recovered, rolling_restart, verify, latency)}

if __name__ == "__main__":
    try:
        PHASES[sys.argv[1]](*sys.argv[2:])
    except Exception as e:  # a phase that cannot finish has failed
        check(sys.argv[1], False, repr(e))
    sys.exit(1 if failed else 0)
