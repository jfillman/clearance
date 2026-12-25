- A second prompt for AI assistants, [the production prompt](https://docs.clearancehq.dev/ai/production-prompt/): the assistant
  asks eight questions, writes the Argo CD folder and a runbook on a branch, and checks them without a cluster. People and
  Argo CD change the cluster. The `clearance-operator` skill follows it for a production install. CI installs a folder that
  was made with it.
