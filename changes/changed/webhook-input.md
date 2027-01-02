- The GitHub App's webhook (`POST /v1/github/webhook`) checks more before it keeps a message. A request without a well-formed
  `X-Hub-Signature-256` header is a 401, and its body is not read. The bodies that are read at once have a limit in memory: over it the
  answer is a 503 at once. Messages under 64 KiB, which are almost all of GitHub's, have a part of it that larger ones cannot use. A webhook
  secret file that is empty or blank is now an error like an unreadable one: each delivery is a 500, and the core logs
  `no webhook secret` at its start, with the setting's name. The core still starts, and a corrected file needs no restart
  ([how a PR is checked](docs/provenance-app.md#how-a-pr-is-checked)).
