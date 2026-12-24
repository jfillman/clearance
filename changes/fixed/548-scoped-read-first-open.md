- A scoped evidence read of a few records (a page, one record, one task or session) by a person or a session reader
  looks up the first `session.open` of those records' tasks only, instead of first listing the first open of every
  task on the chain. It no longer grows slower with every session ever opened. Counts over more than one task or
  session, and the Map, work as before.
