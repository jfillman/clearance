- The `clearance` image may now be up to 50 MB unpacked; the limit, and the README's promise, was 40 MB. The checks on a pull
  request now measure the unpacked size too, so an image over the limit fails there and not in the release run.
