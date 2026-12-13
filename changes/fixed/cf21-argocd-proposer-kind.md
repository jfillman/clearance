- The Argo CD plugin no longer records a person as the proposer of every change it registers: it sees a pushed commit,
  not who pushed it, and now registers with proposer kind `system` (was `person`; the proposer stays `system:argocd-cmp`).
  No decision changes; only the recorded kind does.
