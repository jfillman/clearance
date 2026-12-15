- Empty policy lists are now `[]` in API responses, not `null`. A held change's `requirement.outsideGroups`, when the
  policy names no outside groups, and the effective policy's empty lists (such as `outsideGroups`,
  `trustedRegistries` and the tier path lists) used to come back as `null`. The schema says these are lists, and the
  strict Python client refused the response (`list expected, not null`). Clients that handled `null` keep working.
