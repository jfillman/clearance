- A packet of a chain that accepted mirrored streams now lists them in `header.mirrored_streams_not_read`, says in the
  coverage statement and the PDF that their records are not in it, and `clearance packet` prints the same on stderr.
  A receiver's packet of the same window therefore has a new id. Packets of other chains are unchanged.
