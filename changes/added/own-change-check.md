- Each approval says whether the approver's name could be compared with the people behind the change, for the rule against
  clearing your own change: `own_change_check` is `compared`, `not-comparable` or `no-person`. It is on the approval in the
  API (contract revisions: core 1.8.0, clearance-api 1.9.0), in the `deploy.clear` record (evidence schema revision 18) and
  in the packet. `clearance changes show` and the packet's PDF print a line when the names were not compared. Who may clear
  does not change, and the clearance token does not have the field. An approval recorded by an older release has none
  ([people.md](docs/gate/people.md#own-change-check)).
