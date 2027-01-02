- The HCP Terraform run task reads and computes one plan at a time. A run that waits reports `running` to HCP Terraform, and the core logs
  that it waits. The wait counts toward the 55 minutes a run is held ([Terraform gate](docs/terraform-gate.md)).
