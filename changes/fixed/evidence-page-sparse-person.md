- A page of `GET /v1/evidence` for a person who sees little no longer reads the whole chain. The store now starts from
  the person's own tasks, agents and apps, so the time follows what the person sees and not the length of the chain. On
  a test chain of 40,000 records, a page for a person with 5 tasks reads about 2,100 records instead of 80,000. Who may
  see what, the order and the page cursors are unchanged. After the upgrade the core builds four new indexes on the
  evidence table in the background. Until they are ready, these pages are as slow as before. The indexes add about 8% to
  the size of the table in our measurement ([docs/core/store.md](docs/core/store.md#coverage-reads-and-the-background-indexes)).
