- A held change's `requirement.outsideGroups` (and the policy view's lists) is `[]`, not `null`, when the policy names
  no outside groups. The schema and the Python client expect a list; the strict client refused the response.
