- The agent-definition schema accepts trigger types it does not know: a trigger whose `type` is a lower-case word other
  than `manual`, `interval`, `alert` and `event` may carry any other fields, and the core passes it through unread
  (`GET /v1/definitions` returns it as written). Any change to such a trigger counts as a change in authority: a
  definition review tiers adding it, or changing any of its fields (`maxPerHour` included, up or down), as tier 2, and
  removing it as tier 1. The four known types stay closed, so a misspelled field on one is still refused, and every
  definition accepted before parses and tiers as before. An unknown type used to be refused: a platform that wants its
  trigger types checked validates its definitions against a stricter schema of its own.
