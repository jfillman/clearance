- **A running version keeps its grant past 7 days** (#691): the 7 days limit how long a cleared change may wait to be
  deployed, but the core also ended the token of a version that was already running. In `Deny` its namespace then refused
  every matched write until the next release. Now the version an application runs keeps its token until another one is
  applied, also after a failed sync. Running versions that had lost their token get it back after the upgrade.
