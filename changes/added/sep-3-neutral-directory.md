- Neutral group directory settings: `CLEARANCE_DIRECTORY_KIND` (`backstage`, `file`, or unset: taken from the settings
  that are set) and, for the `backstage` kind, `CLEARANCE_DIRECTORY_URL`, `CLEARANCE_DIRECTORY_TOKEN_FILE` and
  `CLEARANCE_DIRECTORY_TOKEN_AUDIENCE` in the core and the api; in the clearance chart `directory.kind`,
  `directory.backstage.url`, `directory.backstage.tokenFile` (a token file you mount instead of the projected one) and
  `directory.backstage.tokenAudience` and `directory.backstage.tokenExpirationSeconds` ([docs/directory.md](docs/directory.md#kinds-and-settings)). An install that sets
  only the old names renders and runs as before.
