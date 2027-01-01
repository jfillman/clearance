- The Argo CD agent reports both of two syncs of an Application that start in the same second. Before, the second one had no outcome, so the
  version before it kept its grant, and its change did not say that it was applied. A refused sync could go unreported in the same way.
