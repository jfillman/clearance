- The Argo CD plugin refuses an answer of the core about another app, environment, cluster, repository or tree than it asked
  about (`CMP-REFUSED-ANSWER`). While the core is unreachable it serves a remembered tree only at tiers 0 and 1, also where
  the outage policy says `allow-and-record` for a higher tier, and nothing the core last confirmed more than 24 hours ago.
