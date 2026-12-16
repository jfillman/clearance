- Change records: the old and new model values of an `InferenceService` (`objects[].values`), which `clearance register` has
  sent since 0.64.0 (the Argo CD plugin does not send them in any release yet), were stored as the client sent them and
  returned by the API and the gate as stored. The reason of a model-change hold quotes the same address and was
  stored too. In 0.64.0 to 0.73.0 the reason hid a login only up to its first `@` (so the rest of a password that
  contains `@` stayed readable) and hid no signed link (`?sig=...`); the values hid nothing. Everyone allowed to read the
  change could read them. Now `clearance register`, the plugin and the core replace, in every URL of a value, the login
  (up to the last `@` before the first `/`) with `REDACTED@` and every query value with `REDACTED`, keeping the keys (a
  query key with no `=` and a fragment stay visible; an address with an `@` before any `/` loses its host from the shown
  value, on purpose), before a value is cut to 512 bytes. The core does it again on a request, and the gate and the API
  do it on every read, for the values and for the quoted addresses of model-change reasons, so a change stored earlier is
  shown redacted. The database rows written before this release still hold the original text: the API no longer returns
  it, but the database does. Copies made outside the database stay as they were: Slack messages posted earlier (they
  quote the first reasons of a change), terminal output and CI logs of `clearance` commands that printed a change, and
  anything else that read a change through the API before this release. Upgrade `clearance register` and the plugin as
  well as the core: the core cannot repair a value an older client already cut. A field whose only difference is hidden
  still holds at the same tier, and its reason says that only a part of the address that is not shown differs. A value
  over 4096 bytes that holds a URL is shown as `REDACTED`. Change any password or signed link that was used in a model address.
