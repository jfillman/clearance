- A change's identifier now covers its application, environment and cluster as well as its repository, pull
  request and commit, so each Argo CD Application, environment and cluster rendered from one commit is its own
  change. The core refuses a re-registration that does not match the change stored under its identifier
  (`DG-CHANGE-MISMATCH`, 409), and a holding change registered again with another tree now takes that tree, with the approvals given for the
  previous tree set aside. On upgrade, changes registered before keep their identifiers; a change cleared for its own
  application stays cleared, matched by tree; an application that was only covered by another application's change is
  held for review; a change denied before the upgrade is not returned to the same request, which opens a new change
  that must be decided again; hard-refresh each protected Application once ([docs/upgrade.md](docs/upgrade.md)).
