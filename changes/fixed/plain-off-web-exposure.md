- With `tls.plainHttp: false` the chart refused every Route, Ingress and HTTPRoute, so the web UI and clearance-slack could not be
  exposed. It now refuses them for the core and the api only. The web UI and clearance-slack always serve plain http, so the hop
  from the router or the gateway to these two stays plain inside the cluster.
