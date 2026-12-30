- With `tls.plainHttp: false` the chart refused every Ingress, HTTPRoute and `edge` Route, so the web UI and clearance-slack could not
  be exposed. It now refuses them for the core and the api only, which can still have a `reencrypt` Route. The web UI and
  clearance-slack always serve plain http, so the hop from the router or the gateway to these two stays plain inside the cluster.
