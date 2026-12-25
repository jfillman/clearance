- A packet now carries the core's monitoring flips that are still in force when its window starts, beside the last
  health record before the window. Before, when a degraded or blind collector record followed a flip before the window,
  `clearance verify` could refuse an honest packet because its coverage statement did not recompute. Make such a packet
  again; packets that verify today still do.
