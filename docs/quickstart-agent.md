---
summary: "One script: agentgateway asks Clearance about two tool calls on kind, one allowed and one refused, and both records verify offline."
brief: >-
  hack/quickstart-agent.sh builds Clearance from your checkout and creates a throwaway kind cluster with the core,
  the evidence ledger and its witness, the ext_authz adapter and agentgateway in front of a sample MCP server.
  An agent calls a tool it may use and one it may not: the first runs, the second is a 403 that names the rule.
  You read both records back with clearance evidence, make an evidence packet and check it offline with clearance
  verify against keys you made. It needs a container runtime, kind, kubectl, helm, Go and curl, and takes under
  fifteen minutes.
audience: [evaluate, author]
depth: 3
component: agent-path
---

# Quickstart: an agent's tool call, decided and recorded

An agent's tool call goes through [agentgateway](https://agentgateway.dev), which asks Clearance before it lets the call
reach the MCP server. Clearance allows or denies it and writes a record either way. Here one call is allowed, one is
refused, and you then read both records back and verify them without trusting the server that wrote them.

```
curl (the agent) -> agentgateway -> sample MCP server
                        |
                        v ext_authz
              clearance-extauthz -> core -> evidence chain -> ledger <- witness
```

## What you need

Under fifteen minutes; most of a first run is building three images. On your `PATH`: Docker or Podman (with about
4 CPUs and 8 GiB of memory), [kind](https://kind.sigs.k8s.io/), `kubectl`, Helm 3.14 or later, Go (the version in
`go.mod`, or a newer `go` that may download it), `git` and `curl`. Then:

```sh
git clone https://github.com/jfillman/clearance
cd clearance
```

The script builds what is in your checkout. It creates a kind cluster named `clearance-agent-quickstart` and names that
cluster's context on every `kubectl` and `helm` call, so it reads and changes no other cluster. Keys, the CLI it builds
and the packet go in `~/.local/state/clearance-quickstart-agent` (`$XDG_STATE_HOME` if set; mode 700).

CI runs this script (`all`, which is the four steps below in order) on every pull request, so the steps here work with
the code beside them.

## 1. Start it

```sh
hack/quickstart-agent.sh up
```

It builds the `clearance` CLI and the images of the core, [the ext_authz adapter](core/extauthz.md) and the witness, then
installs:

- the Clearance core and read API (chart `charts/clearance`) with a plain Postgres, the adapter and
  [the evidence ledger](core/ledger.md), which checkpoints every two seconds;
- [the witness](core/ledger-keys.md) (`charts/clearance-witness`) in its own namespace, which countersigns a checkpoint
  only when it extends the last one. In production someone other than Clearance's operator runs it;
- agentgateway, pinned by digest, with every request on its route checked over ext_authz and denied when the check
  cannot be made ([its configuration](https://github.com/jfillman/clearance/blob/main/tools/gateway-conformance/agentgateway.yaml));
- a sample MCP server with two tools, `catalog.read` and `metrics.query`.

The agent is [`demo-agent`](https://github.com/jfillman/clearance/blob/main/tools/gateway-conformance/agent.yaml). Its
definition lets it call `catalog.read` and nothing else. The gateway's configuration names the agent, so the client
cannot choose who it is. A second run resumes where the first stopped.

## 2. One allowed call, one refused

```sh
hack/quickstart-agent.sh call
```

The script opens an MCP session through the gateway and calls both tools:

```
POST /mcp (to agentgateway) {... "method":"tools/call","params":{"name":"catalog.read", ...}}
HTTP 200, record 2
{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"ran catalog.read"}]}}

POST /mcp (to agentgateway) {... "method":"tools/call","params":{"name":"metrics.query", ...}}
HTTP 403, record 3
{"decision":false,"reason":"tool-not-permitted","rule":"R006","message":"tool is not permitted for this session",
 "hint":"Use a tool in your definition, or ask for the definition to be changed by a reviewed commit.","decision_id":"3"}
```

The record number is the `clearance-record` response header. The refused call never reaches the MCP server. The session's
`initialize` and `notifications/initialized` messages were decided and recorded too, so your numbers may differ.

## 3. Read the records back

```sh
hack/quickstart-agent.sh records
```

It runs `clearance evidence`, [the person CLI](cli.md), against the read API through a port-forward, with a ten-minute
token of a ServiceAccount the install lists as an auditor:

```
$ clearance evidence --tool catalog.read --agent demo-agent
SEQ  TIME                 TOOL          PRINCIPAL                                       DECISION  COVERAGE                 APP  TARGET
2    2026-12-24 04:54:15  catalog.read  spiffe://cluster.local/ns/agents/sa/demo-agent  allow     authorized-and-verified       none

$ clearance evidence --tool metrics.query --agent demo-agent
SEQ  TIME                 TOOL           PRINCIPAL                                       DECISION  COVERAGE                 APP  TARGET
3    2026-12-24 04:54:15  metrics.query  spiffe://cluster.local/ns/agents/sa/demo-agent  deny      authorized-and-verified       none
```

## 4. Verify them offline

```sh
hack/quickstart-agent.sh verify
```

It waits for the witness to countersign a checkpoint that covers both records, builds an [evidence packet](packet.md)
from the chain with `clearance packet`, and checks the directory with [`clearance verify`](verify.md), giving it the
log's public key and the witness policy you made in step 1. The verifier opens no network connection. The end of its
output:

```
  [PASS] manifest: 18 files, every SHA-256 matches
  [PASS] records: hashes and chain links: 4 records, every hash recomputes from the original, adjacent seqs are linked, ...
  [PASS] ledger: checkpoint signed by the log: ...
  [PASS] ledger: witness countersignatures: witness policy satisfied by quickstart.clearance.example/witness
  [PASS] ledger: inclusion proofs: 4 records under the checkpoint (4 records) each prove into its root
  [PASS] packet.json: counted figures recompute from the records: ...
  [PASS] packet.json: each scope's coverage statement recomputes from the records: ...
  ...
VERIFIED: every check passed against the trust inputs you supplied.
```

The `clearance packet` line before it says `window NOT verified`, and that is correct. `VERIFIED` means the packet is what
the chain holds and the witness saw. It does not mean every call was watched: nothing here observes the agent for calls
that go around the gateway, and the packet's coverage statement for the cluster says so.
[Observation](observe-pipeline.md) is what closes that.

The packet is in `~/.local/state/clearance-quickstart-agent/packet`. To see the verifier catch a change, edit a record in
`evidence/records.jsonl` there and run the `clearance verify` command the script printed: it names the altered line and
exits 1.

## Clean up

```sh
hack/quickstart-agent.sh cleanup
```

## Next

- [The agent path in full](agent-path.md): what a gateway sends and gets back.
- [The ext_authz adapter](core/extauthz.md): your own gateway's filter, and the chart values.
- [Verifying a packet offline](verify.md): what each check proves and what it cannot.

To keep any of this, replace the throwaway parts: a database you back up, a witness run by someone else, and keys held
as your own secrets ([Installing](install.md)).
