- The clearance-argocd-agent chart takes the legacy product domain set by name as it takes an unset one. With
  `admission.enabled` it refused to render unless `domainMigration.step` was 3, and at step 3 it renamed the admission policies.
