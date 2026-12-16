- Docs: `model_version` on a run's records (`session.open`, `run.launch`, `run.finish`, `run.delete`) is the definition's
  first model as the gateway recorded it, not proof of the model the run used. The run's `model.call` outcomes name the
  model that answered ([docs/evidence.md](docs/evidence.md#the-flight-recorder-fields-revision-3-ap-c1-ap-c2)). No
  behaviour changes.
