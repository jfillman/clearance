- Docs: [the settings to make before production](docs/install/settings.md#level-2-before-production) say that the name a person signs in with
  must be the name that CI sends for the author of a change. With two different names, such as an email address and a Git login, the author
  of a change could approve it, and only `docs/gate/people.md` said so. The production values file has the setting too. Also new there:
  how to narrow the pods' way to the Kubernetes API server.
