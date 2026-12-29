- Argo CD agent chart: with `gate.enforce: true`, Argo CD can compare an application with server-side diff while its change is held. The
  admission policy refused that comparison, which is a dry run by Argo CD's controller. So the application was `Unknown`, no sync started,
  and no wait Job came, until the change was approved; after a denial, until Git changed. Nothing got through. Argo CD 3.6 turns
  server-side diff on for every application with `ServerSideApply=true`. The policies `clearance-protected-writes` and
  `clearance-argocd-limits` and the grant-expiry webhook now let a dry run through, which stores nothing. If you render the admission
  policy yourself, render it again. A test with `--dry-run=server` as Argo CD's controller no longer shows what the gate refuses: test
  with a real write.
