- The upgrade test (`.github/workflows/upgrade.yaml`) now also starts from the latest patch of the minor before the latest
  tag's minor, besides the latest earlier tag (one run when there is no earlier minor): 1.0 criterion 9. The legs come from
  the tags alone (`tools/upgrade-test/plan.sh`), not from `VERSION`, so the release run tests the same two (with the latest
  tag v0.68.2: v0.68.2 and the latest v0.67.x). CI only; no product, chart or artefact change.
