- `PUT /v1/grant-reports/{cluster}`: `asked` in the answer lists replaced changes whose use the core does not know, and `in_use` in the
  report says for each whether live objects carry its tree. The Go client has them as `GrantReportResult.Asked` and
  `GrantReportRequest.InUse`. A reporter that leaves `in_use` out is not asked. The core's contract is at revision 1.10.0.
