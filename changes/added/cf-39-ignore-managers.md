- `exceptions.ignoreManagers` in the Argo CD agent chart (the agent's `--ignore-manager`, repeated): field managers whose
  writes the exception scan does not report as out-of-band, such as OpenShift's own controllers. Default empty: the scan
  reports every writer without a grant, as before. The scan's log line counts the objects it skipped. The OpenShift example
  sets the two managers seen in a first run.
