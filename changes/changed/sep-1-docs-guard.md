- The name guard (`internal/tools/namecheck`) now covers the docs: every file under `docs/` and `README.md` has a
  per-file line count in `allow-docs.txt`, which may only shrink, like `allow.txt` for the code. Either list fails when
  a count is higher than the file's real count or names a file that is gone. CI prints both totals.
