- `source.event_id` of a Kubernetes observation is the audit id, `~` and a hash of what identifies the event, so each event is one observation
  also when two carry the same audit id. Whoever searches by the exact audit id must search by its beginning
  ([upgrading](docs/observe-k8s/design.md#event-id-upgrade)). Known, and to be corrected: on OpenShift with the log forwarder, a write to an
  aggregated API that a grant covers is two observations, and the one without the object is an `out-of-band` exception
  ([how to recognise it](docs/observe-k8s/openshift.md#aggregated-apis)). `clearance_observe_shared_audit_ids_total` counts the writes that share an audit id.
