- Change records: the old and new model values of an `InferenceService` (`objects[].values`, sent by `clearance register` since
  0.64.0 and by the Argo CD plugin since 0.73.0) were stored as the client sent them, and returned by the API and the
  gate as stored. A login in a model address (`user:pass@`) or a signed query (`?sig=...`) was therefore readable by
  everyone allowed to read the change, in 0.64.0 to 0.73.0, although the reason already hid the login. Now
  `clearance register`, the plugin and the core replace, in every URL of a value, the login (up to the last `@` before
  the first `/`) with `REDACTED@` and every query value with `REDACTED`, keeping the keys (a query key with no `=` and a
  fragment stay visible; an address with an `@` before any `/` loses its host from the shown value, on purpose), before a value is cut to 512 bytes; the core does it again on a
  request, and the gate and the API do it on every read, so a change stored earlier is shown redacted. The database
  rows written before this release still hold the value: the API no longer returns it, but the database does. Upgrade
  `clearance register` and the plugin as well as the core: the core cannot repair a value an older client already
  cut. A field whose only difference is hidden still holds at the same tier, and its reason says that only the hidden
  part of the address differs. Change any password or signed link that was used in a model address.
