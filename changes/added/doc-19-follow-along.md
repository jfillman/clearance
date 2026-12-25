- Docs: [Follow along](docs/start/follow-along.md) is one path in nine steps on a practice cluster, from nothing to a protected app
  and a first evidence packet, linked from the top of the home page. It says where practice ends and where to go for production. Each step has the same four parts: what you do, what you should see, what to do if you do not, and one link to read
  more. The files to copy are in `docs/examples/follow-along/`, with a practice database and a practice sign-in service. The
  five-minute pages now open with a step in the same form, and explain after it. The docs check fails when a step lacks one of its
  parts, and a workflow of its own (`follow-along.yaml`: weekly, by hand, and when the page or its files change) runs the page's own
  commands on a kind cluster and compares what they print with the page. No release waits for it.
