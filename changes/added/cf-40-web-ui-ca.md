- `web.tls.caConfigMap` and `web.tls.caKey` in the `clearance` chart: a CA for the web UI's calls to the core and the api,
  mounted and read as `CLEARANCE_CA_FILE` (`clearance web` trusts it for those two calls only). With `tls.plainHttp: false`
  the web UI now calls them over https on `tls.port` and the chart requires the CA, as for slack; clearance-grc keeps its
  refusal. Default empty: the renders are as before.
