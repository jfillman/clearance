- A packet now carries the health record that directly precedes, by `seq`, a health record of its window when that one
  is dated before the window. Before, when records were dated out of `seq` order around the window's start,
  `clearance verify` could refuse an honest packet because its coverage statement did not recompute. Make such a packet
  again; packets that verify today still do.
