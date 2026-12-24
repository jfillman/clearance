- The generic CLI gate can pin the core's token signing key and require a verified clearance token (Beta, off by
  default; [docs/gate/trust-model.md](docs/gate/trust-model.md)). `clearance gate hold`, `release` and `run` take
  `--trusted-key-file`, `--trusted-key-thumbprint` and `--require-token`, or the same environment variables as
  `clearance hold`; the experimental `gate` action takes `trusted-key-file`, `trusted-key-thumbprint` and
  `require-token`. With a pin, a token from any other key exits 1, even when the core serves that key,
  and so does no token; `--require-token` alone refuses no token or one that does not verify; `run` then never starts the apply. With either option `hold --no-wait` checks a
  cleared change's token too. With neither, the commands behave as before and print one line on stderr saying the token
  is not pinned or required.
