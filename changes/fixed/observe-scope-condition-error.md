- Observers: a write is now assessed when the condition (`when`) of a `scope.governed` entry in your own rule set cannot be
  evaluated for it, because the condition reads a key the event does not have or reaches the cost limit. Before, the entry
  was skipped, and the write was counted out of scope if no other entry covered it. The observer logs the error, at most
  once an hour for each entry. An install with such a condition can get more assessments than before. To leave those writes
  out, ask for the key first: `has(event.labels.team) && event.labels.team == "shop"`. The rule sets in the charts have no
  such condition.
