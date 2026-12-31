- Policy bundles, `documents`: a `tighten` field can no longer be loosened in two steps, by way of a value that the rule could not compare
  (for example `2` to `2.0` to `0`). Such a change is now refused: numbers are compared by value, a new `null` is refused unless the
  rule's own order ranks it, and a change
  from a value that is not on the rule's order needs a person. An old `null` counts as an unset field.
- Policy bundles, `documents`: a key that is in a keyed list more than once is refused unless its items stay as they are, and a counted
  item whose field is `null` no longer meets `is_not`. In `equals`, `true` and `1` are two values.
