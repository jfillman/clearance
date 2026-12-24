- `sdk/gate` (Beta): a verified `Grant` carries the tier from the signed clearance token, and `Run` refuses a cleared
  change whose answered tier differs from it. `VerifyToken`, and with it `clearance gate`, also refuses a token for
  another repository than the description's (compared without case).
