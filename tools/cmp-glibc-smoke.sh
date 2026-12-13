#!/usr/bin/env bash
# The built clearance-cmp image runs a glibc-linked argocd-cmp-server (CF-30). A config-management plugin sidecar's
# entrypoint is the repo-server image's own argocd-cmp-server, copied into a shared volume: upstream Argo CD ships it
# static, OpenShift GitOps links it against glibc (libc.so.6, libresolv.so.2), and an image without glibc cannot start
# the second. This builds argocd-cmp-server from the Argo CD source that OpenShift GitOps 1.22.6 ships (v3.5.10,
# commit 9f26424e) with cgo on, so it is glibc-linked the same way, starts it as the sidecar's command inside IMAGE (uid
# 999 in group 0, read-only root, a tmpfs /tmp, no capabilities, the plugins directory an empty volume as in a pod), and
# makes the repo-server's discovery call on the plugin's socket (CheckPluginConfiguration).
#
#   tools/cmp-glibc-smoke.sh IMAGE
#
# Environment: ENGINE (docker, default), GO_IMAGE (the Go image to build in, default the Dockerfile's own, which is
# glibc), RUN_USER (default 999:0), KEEP=1 keeps the work directory.
set -euo pipefail

image="${1:?usage: tools/cmp-glibc-smoke.sh IMAGE}"
engine="${ENGINE:-docker}"
run_user="${RUN_USER:-999:0}"
root="$(cd "$(dirname "$0")/.." && pwd)"
argocd_version=v3.5.10
argocd_commit=9f26424eebe5c2e719a1528b576bcd42a018e641
go_image="${GO_IMAGE:-$(sed -n 's/^ARG GO_IMAGE=//p' "$root/providers/argocd/cmp/Dockerfile")}"
[ -n "$go_image" ] || { echo "cannot read GO_IMAGE from the Dockerfile"; exit 2; }

work="$(mktemp -d)"
chmod 755 "$work"
cname="cmp-glibc-smoke-$$"
cleanup() {
  "$engine" rm -f "$cname" >/dev/null 2>&1 || true
  if [ "${KEEP:-}" = 1 ]; then echo "kept $work"; else rm -rf "$work" 2>/dev/null || true; fi
}
trap cleanup EXIT

echo "== argocd-cmp-server ${argocd_version} (${argocd_commit:0:8}), built with cgo in ${go_image%%@*}"
src="$work/argo-cd"
# shellcheck source=tools/retry.sh
. "$root/tools/retry.sh"
retry git -c advice.detachedHead=false clone -q --depth 1 --branch "$argocd_version" https://github.com/argoproj/argo-cd "$src"
got="$(git -C "$src" rev-parse HEAD)"
[ "$got" = "$argocd_commit" ] || { echo "FAIL tag $argocd_version is $got, want $argocd_commit"; exit 1; }

# The server: the argocd multi-call binary's argocd-cmp-server entry point, alone. The client: the repo-server's
# discovery call, over the same generated client the repo-server uses.
mkdir -p "$src/hack/cmp-glibc-smoke/server" "$src/hack/cmp-glibc-smoke/check"
cat > "$src/hack/cmp-glibc-smoke/server/main.go" <<'GO'
package main

import (
	"os"

	"github.com/argoproj/argo-cd/v3/cmd/argocd-cmp-server/commands"
)

func main() {
	if err := commands.NewCommand().Execute(); err != nil {
		os.Exit(1)
	}
}
GO
cat > "$src/hack/cmp-glibc-smoke/check/main.go" <<'GO'
package main

import (
	"context"
	"fmt"
	"os"
	"time"

	"google.golang.org/protobuf/types/known/emptypb"

	"github.com/argoproj/argo-cd/v3/cmpserver/apiclient"
)

func main() {
	closer, client, err := apiclient.NewConfigManagementPluginClientSet(os.Args[1]).NewConfigManagementPluginClient()
	if err != nil {
		fmt.Println("connect:", err)
		os.Exit(1)
	}
	defer closer.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	r, err := client.CheckPluginConfiguration(ctx, &emptypb.Empty{})
	if err != nil {
		fmt.Println("CheckPluginConfiguration:", err)
		os.Exit(1)
	}
	fmt.Printf("CheckPluginConfiguration: isDiscoveryConfigured=%t provideGitCreds=%t\n", r.GetIsDiscoveryConfigured(), r.GetProvideGitCreds())
}
GO
bin="$work/bin"
mkdir -p "$bin"
"$engine" run --rm -v "$src:/src" -v "$bin:/out" -w /src -e CGO_ENABLED=1 -e GOFLAGS=-mod=mod -e GOTOOLCHAIN=local "$go_image" \
  sh -c 'go build -trimpath -buildvcs=false -o /out/argocd-cmp-server ./hack/cmp-glibc-smoke/server && go build -trimpath -buildvcs=false -o /out/cmp-check ./hack/cmp-glibc-smoke/check && chmod 0755 /out/* \
    && readelf -d /out/argocd-cmp-server > /out/dynamic.txt && readelf -l /out/argocd-cmp-server > /out/program.txt' 2>&1 \
  | { grep -v '^go: downloading ' || true; }

# It is the binary this test is for: dynamically linked against glibc, as OpenShift GitOps' is (readelf ran in the
# build image, which has binutils).
needed="$(sed -n 's/.*(NEEDED).*\[\(.*\)\]/\1/p' "$bin/dynamic.txt" | tr '\n' ' ')"
interp="$(sed -n 's/.*Requesting program interpreter: \(.*\)]/\1/p' "$bin/program.txt")"
echo "   NEEDED: $needed; interpreter: $interp"
case " $needed" in *" libc.so.6 "*) ;; *) echo "FAIL argocd-cmp-server does not link libc.so.6"; exit 1;; esac
case "$interp" in /lib*/ld-linux-*) ;; *) echo "FAIL argocd-cmp-server has no glibc interpreter ($interp)"; exit 1;; esac

echo "== the image's user: uid 999 is named argocd"
uname="$("$engine" run --rm --user 999:0 --entrypoint id "$image" -un 2>&1)" || true
[ "$uname" = argocd ] || { echo "FAIL id -un as uid 999 prints '$uname', want argocd"; exit 1; }
echo "ok   id -un as uid 999 prints argocd"

echo "== the sidecar: argocd-cmp-server as the command, inside $image"
"$engine" run -d --name "$cname" --user "$run_user" --read-only --cap-drop ALL --security-opt no-new-privileges \
  --tmpfs /tmp:rw,mode=1777 --tmpfs /home/argocd/cmp-server/plugins:rw,mode=1777 \
  -v "$bin:/var/run/argocd:ro" --entrypoint /var/run/argocd/argocd-cmp-server "$image" >/dev/null
sock=/home/argocd/cmp-server/plugins/clearance.sock
for _ in $(seq 1 60); do
  [ "$("$engine" inspect -f '{{.State.Running}}' "$cname" 2>/dev/null)" = true ] || break
  "$engine" exec "$cname" test -S "$sock" 2>/dev/null && break
  sleep 1
done
if ! "$engine" exec "$cname" test -S "$sock" 2>/dev/null; then
  echo "FAIL argocd-cmp-server did not serve $sock; its output:"
  "$engine" logs "$cname" 2>&1 | tail -20
  exit 1
fi
echo "ok   argocd-cmp-server (glibc) started and serves $sock"

out="$("$engine" exec "$cname" /var/run/argocd/cmp-check "$sock" 2>&1)" || {
  echo "FAIL the discovery call: $out"
  "$engine" logs "$cname" 2>&1 | tail -20
  exit 1
}
echo "$out"
# plugin.yaml has no discover block: the plugin is picked by name, so discovery is reported as not configured.
echo "$out" | grep -q 'isDiscoveryConfigured=false' || { echo "FAIL unexpected answer: $out"; exit 1; }
echo "ok   the plugin answers the repo-server's discovery call"
echo "cmp-glibc-smoke: PASS"
