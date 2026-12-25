- All five charts render as a dependency of a chart that keeps its own values under `global`. Helm passes a parent's whole
  `global` to every dependency, and the charts refused each key there that was not `imageRegistry` or `imagePullSecrets`.
  Other keys are now ignored; those two are checked as before.
