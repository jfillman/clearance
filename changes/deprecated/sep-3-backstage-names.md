- `BACKSTAGE_URL` and `BACKSTAGE_TOKEN_FILE` (`D-backstage-env`), replaced by `CLEARANCE_DIRECTORY_URL` and
  `CLEARANCE_DIRECTORY_TOKEN_FILE`, and the clearance chart's `backstage.url`, `backstage.tokenAudience` and
  `backstage.tokenExpirationSeconds` (`D-backstage-values`), replaced by `directory.backstage.url`,
  `directory.backstage.tokenAudience` and `directory.backstage.tokenExpirationSeconds`. The new name
  wins when both are set; the old names log one warning at start (the env) or carry a comment in the render (the chart
  values). Earliest removal: 0.74.0, and not before 2027-03-16 ([docs/deprecations.md](docs/deprecations.md)).
