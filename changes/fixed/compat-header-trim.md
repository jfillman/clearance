- The `Clearance-Provider` header is now checked after the same trim it is read with: a value with leading or
  trailing whitespace is parsed and its provider version checked, where before it was treated as not sent.
