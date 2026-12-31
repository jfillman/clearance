- **`CLEARANCE_FRESH_AUTH_TOKEN_TIME` (chart: `gate.freshAuthTokenTime`) left empty now means `refuse`; it was `accept`.** This changes
  something only when a limit on the sign-in's age is set (`gate.freshAuthTier2`, `gate.freshAuthTier3Breakglass`) and the identity
  provider sends no `auth_time`, such as Dex without sessions. A person's own token then clears no change that the limit applies to, and
  with the break-glass limit set nobody can open or close break-glass with one. To keep the old behaviour, set `accept` **before** the
  upgrade. [How to see whether your install is affected](docs/upgrade/notes-by-release.md#sign-in-time-refused).
  While a limit is set and the setting is not `accept`, the core logs one warning at every start, with a link to
  [the check with a real sign-in](docs/core/tokens.md#sign-in-time-check). The warning for each write is gone.
