- Redacting a URL is idempotent again for a value just under the 4096-byte cap: a value that redaction lengthens past
  the cap is now hidden whole on the first pass, so the client, the core and the API show the same text (#486).
