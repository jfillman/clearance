---
summary: "Feeding the audit collector on OpenShift through the cluster log forwarder. Built, not verified on a cluster."
brief: >-
  OpenShift does not let an operator set kube-apiserver flags, so its cluster log forwarder reads the audit logs
  and sends them to the collector. This page has the research record, what the receiver does with the forwarder's
  format, the install steps and the limits. Claims marked to confirm are still owed a live check.
audience: [operate]
depth: 3
component: observe
---

# The Kubernetes audit collector on OpenShift

## OpenShift: audit through the cluster log forwarder {#openshift-audit-through-the-cluster-log-forwarder-os-8}

Status: **Built, not verified on a cluster.** The receiver, its tests and the chart render are in this repository. The research
below was done from Red Hat's and the collector's documentation, not on a running OpenShift; every claim in it that is not about
this code is marked **to confirm** and is listed in the PR as a live check owed.

OpenShift does not let an operator set kube-apiserver flags, so the audit webhook backend of the [collector page](collector.md) cannot be
configured. The platform's own route to the same events is OpenShift Logging: a `ClusterLogForwarder` with an `audit` input reads the
kube-apiserver and openshift-apiserver audit logs on the control-plane nodes and sends them on. observe-k8s is the receiver at the
other end of an `http` output.

### Research record

| Question | Finding | Status |
| --- | --- | --- |
| Can the forwarder send the `audit` input's `kubeAPI` and `openshiftAPI` sources to an `http` output with only the collector installed, no log store? | Yes by design: a `ClusterLogForwarder` (`observability.openshift.io/v1`, Logging 6) needs only the Red Hat OpenShift Logging operator and a service account bound to the `collect-audit-logs` cluster role; the `http` output type is one of the supported sinks, and no `LokiStack` or other store is required. | **To confirm** on the test cluster's version |
| Payload | One JSON object per record; a batch is JSON lines, or an array, depending on the output's format setting. Each record is the audit event with fields the collector adds (a timestamp, hostname, `log_type: audit`, `log_source`, cluster id); some versions put the event under `message`. | **To confirm.** The receiver reads all of these: lines, an array, the event itself, or an envelope with the event in `message` as a string or an object. It does not read the envelope's fields |
| TLS and auth | The output takes a server CA and a client certificate and key from Secrets (`tls.ca`, `tls.certificate`, `tls.key`), and can send a bearer token. | **To confirm.** The receiver requires the client certificate (mutual TLS) and checks its name; a bearer token is not built. If the version cannot send a client certificate, a projected-token receiver is the fallback, and it is a separate change |
| Delivery | At least once with retries; the collector buffers in memory or on the node's disk (a `deliveryMode` of `AtLeastOnce` keeps a disk buffer). While the receiver is down the collector retries and buffers up to its limit; past the limit, and for the node-local log rotating away first, events are lost. | **To confirm** the limits. The receiver cannot see what never arrived: a stopped output shows as no heartbeat, which is a `blind` health state, not a clean window |
| Do request bodies reach the log? | The `WriteRequestBodies` audit profile on the `APIServer` resource records request bodies of write requests, and keeps Secrets, Routes and OAuth objects at `Metadata`. `AllRequestBodies` adds reads and is not needed. The `Default` profile is `Metadata` only, so no diff. | **To confirm** that a ConfigMap and a Deployment patch carry `requestObject` |

If the forwarder cannot do this on the test cluster's version, stop: a node-level reader of `/var/log/kube-apiserver/audit.log`
is the fallback, and it is the owner's decision.

### What the receiver does

`--receiver-format forwarder` (chart `webhook.format: forwarder`) changes the body that POST `/audit` takes and three behaviours; the
rest of the collector is unchanged.

- **The body.** JSON lines, a JSON array, or one record. A record that holds no audit event (no `auditID`) is refused with 400 for
  the whole batch, so a forwarder pointed at the wrong input is seen at once, not acknowledged and ignored.
- **Authentication.** Mutual TLS, as for the webhook: a client certificate that chains to the CA in `ca.crt` of `webhook.tls.existingSecret`
  and names an entry of `webhook.allowedClients` (its common name or a DNS SAN). A client with no certificate fails the handshake; one
  with a certificate that chains but names another identity gets 403.
- **Acknowledged after durable.** 200 only after the fsynced append, 503 and `Retry-After` otherwise, as for the webhook.
- **De-duplicated by event.** The last `webhook.dedupWindow` [event ids](design.md#event-id) (100000) are remembered; an event already queued is
  acknowledged and not queued again. An id is remembered only after its append returned, so a failed batch is retried in full. The
  memory is lost on restart, and the core's de-duplication on `source.event_id` (the same id) is the backstop.
- **A request to an aggregated API is two observations**, and one of them can be [a false exception](#aggregated-apis).
- **The Secret rule holds.** Secret bodies are cut before the queue, whatever the forwarder sent (`webhook`'s layers 2 to 4).
- **`sourceVerified` is `false`.** With the webhook the sender is the API server, authenticated by its own certificate. Here the
  sender is the log collector, which relays a file it read; the hop is authenticated but the API server does not vouch for the event,
  and whoever holds the forwarder's certificate could post one. Each observation says so, with `integrity.method` `openshift log
  forwarder (relayed kube-apiserver audit event)`, and `source.name` is `k8s-audit-openshift-forwarder`. A statement counts these as
  unverified, which is what they are.
- **Blind, not clean.** The collector's heartbeat (a ConfigMap patch) and canary (a Secret patch) come back through the forwarder
  like any other write. With the forwarder's output stopped, or its audit input removed, no heartbeat arrives and the health record is
  `blind`.

### Install

1. Set the audit profile (the policy of the API servers; one resource covers kube-apiserver and openshift-apiserver):

```yaml
apiVersion: config.openshift.io/v1
kind: APIServer
metadata:
  name: cluster
spec:
  audit:
    profile: WriteRequestBodies
```

2. Install observe-k8s with the forwarder values (a Secret `clearance-observe-k8s-tls` holds `tls.crt` and `tls.key` for the
   receiver's Service name, and `ca.crt` for the CA that signs the forwarder's client certificate):

```yaml
cluster: <the cluster's name>
coreURL: https://<the core>
protectedNamespaces: [<the protected namespaces>]
productDomain: clearancehq.dev
domainMigration: {step: 3}   # for a new install; an existing one keeps its own step
podSecurity: {ids: platform}
webhook:
  format: forwarder
  allowedClients: [clearance-log-forwarder]   # the common name of the forwarder's client certificate
networkPolicy:
  enabled: true
  controlPlaneCIDRs: [<the pod network CIDR: the forwarder runs in openshift-logging, on the pod network>]
  apiServerCIDRs: [<the API server's addresses>]
  clearanceCIDRs: [<the core's addresses>]   # for a core in this cluster, use clearancePeers and its pods' port instead
```

   The chart refuses an empty list. [The other charts' egress to the core](../install/values-workloads.md#the-other-charts-egress-to-the-core)
   says how to find the addresses, and has the values for a core in this cluster.

3. Create the forwarder (names to adapt; the service account needs the `collect-audit-logs` cluster role, and the Secret
   `clearance-forwarder-tls` holds the client certificate, its key and the CA that signs the receiver's certificate):

```yaml
apiVersion: observability.openshift.io/v1
kind: ClusterLogForwarder
metadata:
  name: clearance-audit
  namespace: openshift-logging
spec:
  serviceAccount:
    name: clearance-log-forwarder
  inputs:
    - name: api-audit
      type: audit
      audit:
        sources: [kubeAPI, openshiftAPI]
  outputs:
    - name: clearance
      type: http
      http:
        url: https://clearance-observe-k8s.<namespace>.svc:8443/audit
      tls:
        ca:   {secretName: clearance-forwarder-tls, key: ca.crt}
        certificate: {secretName: clearance-forwarder-tls, key: tls.crt}
        key:  {secretName: clearance-forwarder-tls, key: tls.key}
  pipelines:
    - name: audit-to-clearance
      inputRefs: [api-audit]
      outputRefs: [clearance]
```

**The CA of the forwarder's client certificate.** When one of these is wrong, the receiver refuses the sender and no audit event arrives:

- **The CA** is an X.509 version 3 certificate with `basicConstraints` `CA:TRUE`. A version 3 certificate without it is refused, and
  `openssl x509 -req -signkey` without an extension file makes no CA of this kind.
- **The client certificate's signature** uses SHA-256 or stronger. SHA-1 is refused.
- **The client certificate's use**: when it has an `extendedKeyUsage`, that must include `clientAuth` or `anyExtendedKeyUsage`.
- **Its name**: the common name, or a DNS name in it, is in `webhook.allowedClients`.

This makes a CA and a client certificate that fit:

```shell
cat > forwarder.cnf <<'EOF'
[req]
distinguished_name = dn
x509_extensions = ca
prompt = no
[dn]
CN = clearance-forwarder-ca
[ca]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign
subjectKeyIdentifier = hash
[client]
basicConstraints = CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = clientAuth
EOF
openssl req -x509 -newkey rsa:3072 -nodes -sha256 -days 730 -config forwarder.cnf -keyout client-ca.key -out client-ca.crt
openssl req -new -newkey rsa:3072 -nodes -subj /CN=clearance-log-forwarder -keyout client.key -out client.csr
openssl x509 -req -in client.csr -CA client-ca.crt -CAkey client-ca.key -CAcreateserial -sha256 -days 365 \
  -extfile forwarder.cnf -extensions client -out client.crt
```

`client-ca.crt` is the `ca.crt` of `clearance-observe-k8s-tls`. `client.crt` and `client.key` are the `tls.crt` and `tls.key` of
`clearance-forwarder-tls`. Keep `client-ca.key` out of the cluster. To check a CA that you already have, look for `Version: 3` and
`CA:TRUE` in `openssl x509 -in client-ca.crt -noout -text`.

The audit input at `WriteRequestBodies` is every write on the cluster; the pipeline's noise rules, scopes and the policy filter
what is assessed, as for any source. The input's field names above are from the Logging 6 documentation and **to confirm**.

### A request to an aggregated API is reported twice {#aggregated-apis}

OpenShift serves some kinds, such as `Route` and `DeploymentConfig`, from an API server of its own. The kube-apiserver passes such a request on. With
the sources `kubeAPI` and `openshiftAPI`, both report it, and from 0.82.0 on each report is an observation.

**Known, and to be corrected:** the kube-apiserver does not see the object it passes on, so its observation has none, and no grant can be found for
it. Each write of Argo CD that a grant covers, in a protected namespace, then gives:

- an observation with the object, cleared by the grant;
- an observation without an object, with an `out-of-band` exception of severity high. The [surge alert](collector.md#metrics) counts it.

**How to recognise the pair.** Both observations have the same audit id at the start of `source.event_id`, and the same user, verb and
object name. In the audit log of the two servers, the request URI is the same too. If one of the two is cleared and the other one
shows no object after the change (`state_change.after`), the exception is this one.

**Do not silence `out-of-band` exceptions for it**, neither for Argo CD's account nor for these kinds: that hides the real ones. An
exception without such a partner is real. Two observations with one audit id are no proof by themselves:
compare the other fields too.

### Limits

- A write the audit profile drops is invisible here, as for any source; the watch cache and the audit-gap check still report a
  change to watched desired state with no audit event.
- Audit reaches the collector after the node's log is read and the forwarder batches it: seconds to a minute under load, within
  the two minutes the card allows, **to confirm**. `--gap-grace` (3 minutes) is longer.
- A forwarder certificate that is stolen can post forged events; they are `sourceVerified: false`, but they are recorded. Rotate it
  like any client certificate.
