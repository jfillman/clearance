- **`business_ref` is a keyed hash (evidence revision 13).** With `core.correlation.businessKey`, the value is recorded
  as its HMAC-SHA-256 under a key you provide (`CLEARANCE_CORRELATION_HMAC_KEY_FILE`, chart
  `core.correlation.hmacKey.existingSecret` and `.key`), with `business_ref_key` naming the key.
  `GET /v1/evidence?business=<value>` and `clearance evidence --business <value>` find records by the raw value under the
  current key. `clearance-api.json` is revision 1.2.0.
  **Upgrade note:** an install that set `businessKey` on 0.76.x must add the Secret before upgrading; without it the
  chart does not render and the core does not start ([docs/upgrade.md](docs/upgrade.md)).
