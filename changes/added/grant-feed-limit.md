- **The size of a cluster's grant feed is visible** (Beta): `clearance_grant_feed_entries{cluster}` and
  `clearance_grant_feed_max_entries` on the core's metrics, and with `core.alerts.enabled` the warning
  `ClearanceGrantFeedNearLimit` above 80 percent of the limit. Over it the core stops signing the feed.
