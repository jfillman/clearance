- `clearance verify` checks that each change attestation's signed statement names the commit and the tree or plan
  digest the packet records for that change (`changes[].subject`). A statement that names another commit or tree
  fails; a packet that records no such digest gets a note, and its status is unchanged.
