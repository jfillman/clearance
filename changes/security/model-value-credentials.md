- Change records: the old and new model values of an `InferenceService` (`objects[].values`) were stored, and returned
  when a change is read, exactly as the verifier sent them, so a URL's credentials (`user:pass@`) in a `storageUri`
  were kept even though the reason already hid them. `clearance register` has sent these values since 0.64.0. The core
  now replaces a URL's credentials with `REDACTED@` when it reads a request, `clearance register` and the Argo CD
  plugin do so before sending (and before a value is cut to 512 bytes), and a change stored earlier is shown redacted
  when read, by the core and by the API's change list and change views; stored rows are not rewritten. If a password was used in such an address, change it: rows stored before
  this release still hold it.
