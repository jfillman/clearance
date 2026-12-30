- The Argo CD plugin no longer holds an application at once in an outage of the core when the version that runs was cleared more
  than 7 days ago. With a trusted key it now serves such a version until its clearance token ends, at tiers 0 and 1, as it does for
  a younger one. Without one it serves it for `CLEARANCE_CMP_CACHE_TTL` (2 minutes by default) after the core last confirmed it.
  While the core is up, the plugin's caches work for these versions again, so a render that did not change is not made again.
