- **The foreign AuthZEN profile (beta, new public surface).** A gateway that keeps no session state can ask
  `POST /access/v1/evaluation` with a plain AuthZEN 1.0 request: register its provider in `CLEARANCE_PROVIDERS` with
  `"profile": "foreign"` and `"subjects"` (globs of the agent identities it may assert). `subject.id` is resolved to an
  agent definition (a Kubernetes-form SPIFFE ID through `identity.serviceAccount`, anything else through the new optional
  `identity.subjects` of the agent-definition schema); `action.name` may be the MCP form `tools/call`; there is no
  `context.now`. Kind and tier come from the definition, the clock from the core, and the rules that read session state
  (R001, R004, R005, R009, R010, R011) are skipped and recorded as skipped. A call that needs a person is a deny
  (`approval-required`), a truncated body denies any call that needs its arguments, and every refusal, an unparsable
  request included, is HTTP 200 `{"decision": false, "context": {"reason": ...}}`. `GET /.well-known/authzen-configuration`
  serves the AuthZEN 1.0 metadata (`policy_decision_point`, `access_evaluation_endpoint`) without authentication, from the
  new `CLEARANCE_AUTHZEN_PUBLIC_URL` (chart `authzen.publicURL`; an https base URL, refused at start-up otherwise; 404 when
  unset; never taken from the request). A `subjects` glob must begin with a literal `spiffe://<trust-domain>/` (no wildcard
  in the trust domain) or with a literal that is not the start of `spiffe://`; an identity of another trust domain is
  denied. The
  native profile is unchanged. Evidence schema revision 10 adds `profile`, `skipped_rules`, `args_complete`,
  `outcome_state`, the claimed `gateway_claimed` (the request's `context.gateway`, never read by a rule) and the claimed `trace_id`, `span_id` and `business_ref` (not yet read from a request). Client-certificate
  authentication (`CLEARANCE_CLIENT_CA_FILE`, GW-5) and the ext_authz adapter (GW-3) are not in this change.
