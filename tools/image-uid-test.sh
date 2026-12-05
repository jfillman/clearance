#!/usr/bin/env bash
# Runs each Clearance image the way OpenShift's restricted-v2 SCC runs it: a random UID from a high range, group 0, a read-only
# root filesystem, every capability dropped. Each image must start and print its usage. Every path a process writes is a mounted
# volume (the charts mount them; an image directory that had to be writable would be owned by group 0 and group-writable), so
# this fails if an image needs to write to its own filesystem or to a fixed UID's home.
# Usage: tools/image-uid-test.sh <image> [<image>...]   e.g. ghcr.io/jfillman/clearance:v0.64.0
set -euo pipefail
[ $# -gt 0 ] || { echo "usage: $0 <image>..." >&2; exit 2; }
uid=$(( (RANDOM % 60000) + 1000000000 ))
for image in "$@"; do
  echo "== $image as uid $uid gid 0"
  docker run --rm --user "$uid:0" --read-only --cap-drop ALL --security-opt no-new-privileges "$image" --help >/dev/null 2>&1 ||
    docker run --rm --user "$uid:0" --read-only --cap-drop ALL --security-opt no-new-privileges "$image" help >/dev/null 2>&1 ||
    { echo "FAIL: $image did not start as a random uid with group 0" >&2; exit 1; }
done
echo "ok"
