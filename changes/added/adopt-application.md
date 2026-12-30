- A new Argo CD Application can be held from its first version, with automated sync on (Beta). Create it on the plugin source with
  `adopt: "true"` and its real sources in `sources`: it renders nothing until the Argo CD agent has adopted it, and the agent does that
  only once the core holds its app and environment as protected. Until then the plugin answers `CMP-REFUSED-NOT-ADOPTED`, and it refuses
  `adopt` beside `app`, `env`, `cluster` or `switched`. The agent's status says why an Application is not adopted, and
  `clearance_agent_unadopted_applications{reason}` counts them; the agent chart's alert `ClearanceApplicationNotAdopted` fires when one has
  waited for 10 minutes. Upgrade the agent, then the plugin image, then the templates. Nothing changes for an Application without the parameter
  ([docs/gate/annotation-opt-in.md](docs/gate/annotation-opt-in.md#a-new-application-held-from-its-first-version)).
