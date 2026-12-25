- The generic CLI gate can pin the core's token signing key and require a verified clearance token (Beta, off by
  default; [docs/gate/trust-model.md](docs/gate/trust-model.md)). `clearance gate hold`, `release` and `run` take
  `--trusted-key-file`, `--trusted-key-thumbprint` and `--require-token`, or the same environment variables as
  `clearance hold`; the experimental `gate` action takes `trusted-key-file`, `trusted-key-thumbprint` and
  `require-token`. With a pin, a change exits 1 when its token is missing or signed by any other key, even one the core
  serves; `--require-token` alone refuses a change whose token is missing or does not verify; `run` then never starts
  the apply. A `--require-token=false` given beside a pin has no effect, and the command says so. With either option
  `hold --no-wait` checks a cleared change's token too. With neither, the commands behave as before and print one line
  on stderr saying the token is not pinned or required.
