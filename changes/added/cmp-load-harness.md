- A load harness for the Argo CD plugin (`tools/cmp-load.sh`, run by hand or from the manual `cmp-load` workflow, never in pull-request CI): it renders
  50, 500 or 5000 Applications at a set concurrency against a real core on an in-memory store and prints renders per second, render and
  registration latency percentiles, peak memory of the core and the plugin, cache size and errors by code. Test tooling only.
