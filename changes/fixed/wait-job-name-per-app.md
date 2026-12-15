- The Argo CD plugin's PreSync wait Job is named `clearance-awaiting-approval-<h>`, `<h>` the first 10 hex characters of
  the SHA-256 of the Application's app, environment and cluster, instead of `clearance-awaiting-approval` for every
  Application. With one shared name and the hook's `BeforeHookCreation` delete policy, two gated Applications held at
  once in one namespace deleted each other's wait Job and one release lost its wait. The hook's name in Argo CD's UI and
  sync history changes: update anything that looks for the old name. The agent's out-of-band scan and grant-expiry's
  replay accept the old name too for one release, so a wait Job still running during the upgrade is not reported.
