- Docs: [Follow along](docs/start/follow-along.md) is one path from nothing to production in nine steps, linked from the top of the
  home page. Each step has the same four parts: what you do, what you should see, what to do if you do not, and one link to read
  more. The files to copy are in `docs/examples/follow-along/`, with a practice database and a practice sign-in service. The
  five-minute pages now open with a step in the same form, and explain after it. The docs check fails when a step lacks one of its
  parts, and a CI job runs the page's own commands on a kind cluster and compares what they print with the page.
