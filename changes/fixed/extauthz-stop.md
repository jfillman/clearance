- `clearance-extauthz` keeps serving for 5 seconds after it is told to stop. Before, it closed its listener at once, while the
  Service could still route a gateway to it, so a restart or an upgrade could deny a few calls (3 of 1,873 in a test with three
  rolling restarts). None was let through (#675).
  When all adapter pods stop at once, the gateway still denies every call, but for about 11 seconds a caller can wait for the
  gateway's whole request timeout, where the denial came at once before (#694).
