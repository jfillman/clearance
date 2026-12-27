- Argo CD plugin: the wait Job no longer stays behind when Argo CD renders again between the clear and the end of the Job, after a hard refresh
  for example. The Job kept a finalizer, so deleting the Application with its resources, or the namespace, hung until somebody removed it. A
  cleared render now carries the wait Job for 10 minutes after the hold has ended, and the sync waits for the Job until it ends
  ([#801](https://github.com/jfillman/clearance/issues/801)). A Job that an older version left behind is not removed.
