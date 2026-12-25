- `clearance-extauthz` keeps serving for 5 seconds after it is told to stop. Before, it closed its listener at once, while the
  Service could still route a gateway to it, so a restart or an upgrade could deny a few calls (3 of 1,873 in a test with three
  rolling restarts). None was let through (#675).
