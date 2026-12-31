- The kind quickstart (`hack/quickstart-kind.sh`) waits long enough for the Application to sync. With 0.81.0 it stopped with `timed out
  waiting for the Application to sync`: a held change has two wait Jobs since then, and without the Argo CD agent each waits two minutes
  after the approval. The docs now say that an approved change syncs after about four minutes where no agent runs.
