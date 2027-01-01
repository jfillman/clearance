# shellcheck shell=bash
# shellcheck disable=SC2154,SC2015,SC2016 # the variables are cmp-conformance.sh's; ok and bad do not fail; $values is Argo CD's
# The part of tools/cmp-conformance.sh about helm and kustomize from Argo CD (CLEARANCE_CMP_TOOLS_DIR) and about Argo CD's own
# render (sourced by it, not run; it uses that script's functions and variables):
#
#   tools_fixtures     the sources that need every helm and kustomize command of the plugin, and one that Helm versions render
#                      differently
#   tools_come_from    which programs the sidecar has, and that they are byte for byte those of the Argo CD that runs
#   tools_read_only    a chart that writes into the tools directory cannot, with no sandbox at all
#   compare_renders    the plugin's render against Argo CD's own, of the same source as an ordinary Application
#   upgrade_recipe     the recipe in docs/install-argocd-plugin/operating.md, "Before you upgrade Argo CD", as it stands there
#
# The cases that are compared, and what the plugin runs for each:
#   helm, kustomize, directory   helm template; kustomize build; no program
#   chart       the chart parameters: helm template with value files from another repository
#   pull        a chart from a Helm repository: helm pull
#   package     a file:// dependency: helm package
#   build       a file:// dependency that the plugin leaves to helm dependency build, because charts/ holds a chart whose name
#               starts the same
#   edit        kustomize options of the Application: kustomize edit (set namesuffix, image and replicas, add label and annotation)
#   versions    helm template of a text that ends in blank lines, which Helm 4.3 keeps and Helm 3.19 and 4.2 cut
# Not compared: denied, fault, unlisted, linked, no-token, other-key and other-tree, because the plugin gives no manifests for them,
# and the other trusted and held ones, because they render the same source as chart (and a held one has the wait Job, which
# Argo CD's own render never has).
compared="helm kustomize directory chart pull package build edit versions"
tools_dir=/opt/argocd-tools

case_sources() { # NAME: the Application's sources, as the plugin's `sources` parameter carries them
  case "$1" in
    helm) git_source helm/app '"helm":{"valueFiles":["values-ci.yaml"]}' ;;
    kustomize) git_source kustomize/app ;;
    directory) git_source directory ;;
    pull) printf '[{"repoURL":"%s","chart":"pulled","targetRevision":"0.0.1","helm":{}}]' "$helm_url" ;;
    package) git_source helm/package '"helm":{}' ;;
    build) git_source helm/build '"helm":{}' ;;
    edit) git_source kustomize/edit '"kustomize":{"nameSuffix":"-edited","images":["registry.example.test/none:v2"],"replicas":[{"name":"none","count":0}],"commonLabels":{"team":"a"},"commonAnnotations":{"note":"b"}}' ;;
    versions) git_source helm/versions '"helm":{}' ;;
    linked) printf '[{"repoURL":"%s","path":"chart","targetRevision":"main","helm":{}}]' "$linked_url" ;;
    # What the chart parameters say, written as an ordinary Application.
    chart) printf '[{"repoURL":"%s","path":"charts/app","targetRevision":"v0.0.1","helm":{"valueFiles":["$values/cluster-a/base.yaml","$values/cluster-a/ci/values.yaml"]}},{"repoURL":"%s","targetRevision":"main","ref":"values"}]' "$charts_url" "$gitops_url" ;;
  esac
}
git_source() { # PATH [MORE_JSON]
  printf '[{"repoURL":"%s","path":"%s","targetRevision":"main"%s}]' "$gitops_url" "$1" "${2:+,$2}"
}

dependent_chart() { # DIR NAME: a chart whose only object comes from ../library
  write "$1/Chart.yaml" <<Y
apiVersion: v2
name: $2
version: 0.0.1
dependencies: [{name: library, version: 0.0.1, repository: "file://../library"}]
Y
  write "$1/values.yaml" <<Y
library: {greeting: from-the-$2-chart}
Y
}

tools_fixtures() { # SRC REPOS: into the gitops repository's files, the Helm repository and the repository of the linked chart
  local gitops="$1/gitops"
  chart_files "$gitops/helm/library"
  sed 's/^name: .*/name: library/' "$gitops/helm/library/Chart.yaml" > "$1/chart.yaml" && mv "$1/chart.yaml" "$gitops/helm/library/Chart.yaml"
  dependent_chart "$gitops/helm/package" package
  dependent_chart "$gitops/helm/build" build
  write "$gitops/helm/build/charts/library-notes/Chart.yaml" <<'Y'
apiVersion: v2
name: library-notes
version: 0.0.1
Y
  write "$gitops/helm/versions/Chart.yaml" <<'Y'
apiVersion: v2
name: versions
version: 0.0.1
Y
  write "$gitops/helm/versions/templates/configmaps.yaml" <<'Y'
apiVersion: v1
kind: ConfigMap
metadata:
  name: {{ .Release.Name }}-config
data:
  greeting: from-the-versions-chart
  text: |+
    two blank lines follow


---
apiVersion: v1
kind: ConfigMap
metadata:
  name: {{ .Release.Name }}-second
data: {greeting: second}
Y
  write "$gitops/kustomize/edit/kustomization.yaml" <<'Y'
resources: [objects.yaml]
Y
  write "$gitops/kustomize/edit/objects.yaml" <<'Y'
apiVersion: v1
kind: ConfigMap
metadata: {name: config}
data: {greeting: from-the-edited-kustomization}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: none}
spec:
  replicas: 1
  selector: {matchLabels: {app: none}}
  template:
    metadata: {labels: {app: none}}
    spec:
      containers: [{name: none, image: "registry.example.test/none:v1"}]
Y
  chart_files "$1/pulled"
  sed -i.bak -e 's/^name: .*/name: pulled/' "$1/pulled/Chart.yaml" && rm "$1/pulled/Chart.yaml.bak"
  write "$1/pulled/values.yaml" <<'Y'
greeting: from-a-pulled-chart
env: unset
Y
  mkdir -p "$2/helm" && helm package "$1/pulled" --destination "$2/helm" > /dev/null && helm repo index "$2/helm" || return 1
  # In a repository of its own: Argo CD refuses every path of a repository that holds a link out of it.
  dependent_chart "$1/linked/chart" linked
  chart_files "$1/linked/library"
  sed 's/^name: .*/name: library/' "$1/linked/library/Chart.yaml" > "$1/chart.yaml" && mv "$1/chart.yaml" "$1/linked/library/Chart.yaml"
  ln -s "$tools_dir" "$1/linked/chart/charts"
}

in_sidecar() { kubectl -n "$ns_argo" exec -i deploy/argocd-repo-server -c clearance-cmp -- "$@"; }
in_repo_server() { kubectl -n "$ns_argo" exec deploy/argocd-repo-server -c repo-server -- "$@"; }

tools_come_from() { # uses $doctor, the last doctor run
  local t theirs ours have where="$tools_dir"
  [ "$tools" = argocd ] || where=/usr/local/bin
  for t in helm kustomize; do
    if [ "$t" = helm ]; then set -- version --short; else set -- version; fi
    theirs="$(in_repo_server "$t" "$@" 2>&1)"
    ours="$(in_sidecar "$where/$t" "$@" 2>&1)"
    echo "     $t: Argo CD's $theirs, the plugin's $ours ($where/$t)"
    echo "$doctor" | grep -Eq "^ok +$t +$where/$t " && ok "doctor: $t is $where/$t" || bad "doctor does not name $where/$t"
    [ "$tools" = argocd ] || continue
    [ -n "$ours" ] && [ "$ours" = "$theirs" ] && ok "$t has the version of this Argo CD" || bad "$t is not the version of this Argo CD"
    theirs="$(in_repo_server sha256sum "/usr/local/bin/$t" | cut -d' ' -f1)"
    ours="$(in_sidecar sha256sum "$tools_dir/$t" | cut -d' ' -f1)"
    [ "${#ours}" = 64 ] && [ "$ours" = "$theirs" ] && ok "$t is the file of the repo-server's image" || bad "$t is not the file of the repo-server's image: $ours, $theirs"
  done
  if [ "$tools" != argocd ]; then
    echo "$doctor" | grep -Eq '^[a-z]+ +tools-dir ' && bad "doctor checks a tools directory that is not set" || ok "doctor: no tools directory"
    return
  fi
  have="$(in_sidecar ls -A "$tools_dir" | sort | tr '\n' ' ')"
  [ "$have" = "argocd-version helm kustomize " ] && ok "$tools_dir holds the two programs and the version file, nothing else" || bad "$tools_dir holds: $have"
  echo "     argocd-version: $(in_sidecar cat "$tools_dir/argocd-version")"
  # One line, ok: another one says that the versions differ, or that the sidecar can write there.
  [ "$(echo "$doctor" | grep -Ec '^[a-z]+ +tools-dir ')" = 1 ] && echo "$doctor" | grep -Eq '^ok +tools-dir .*the version that runs' &&
    ok "doctor: tools-dir is ok, so the versions match and the mount is read-only" || bad "doctor: tools-dir is not ok"
  # The two programs are most of what the pod's request for ephemeral storage stands for.
  echo "     size: $(in_sidecar du -sk "$tools_dir" | cut -f1) KiB"
}

# The chart `linked` has a link in the place of its charts/ directory, so `helm dependency build` writes the dependency's package
# through it. The plugin refuses such a chart before it starts helm. Here Argo CD's helm runs on it directly, as the sidecar's user
# and without the plugin: no filesystem sandbox, so the read-only mount is all that is left. The same chart with a link to a
# directory in /tmp shows that the write works where it may.
tools_read_only() {
  local out before after
  before="$(in_sidecar sh -c "cd $tools_dir && sha256sum * && ls -lA")"
  write "$work/write-test.sh" <<S
set -u
t=$tools_dir
w=\$(mktemp -d) && cd "\$w" && mkdir library open to-open to-tools || exit 1
export HOME="\$w" HELM_CACHE_HOME="\$w/cache" HELM_CONFIG_HOME="\$w/config" HELM_DATA_HOME="\$w/data"
printf 'apiVersion: v2\nname: library\nversion: 0.0.1\n' > library/Chart.yaml
ln -s "\$w/open" to-open/charts
ln -s \$t to-tools/charts
for c in to-open to-tools; do
  printf 'apiVersion: v2\nname: linked\nversion: 0.0.1\ndependencies: [{name: library, version: 0.0.1, repository: "file://../library"}]\n' > \$c/Chart.yaml
  echo 'charts/*' > \$c/.helmignore # else helm reads the files behind the link as charts, and stops before it writes
  \$t/helm dependency build \$c 2>&1 | sed "s/^/\$c: /" # it ends with 0 also when it could not write the package
done
[ -f open/library-0.0.1.tgz ] && echo "the open directory has the package"
[ -e \$t/library-0.0.1.tgz ] && echo "THE TOOLS DIRECTORY has the package"
{ cp /bin/sh \$t/helm; } 2>&1 && echo "THE PROGRAM was replaced"
{ rm -f \$t/kustomize; } 2>&1 && echo "THE PROGRAM was deleted"
S
  out="$(in_sidecar sh -s < "$work/write-test.sh" 2>&1)"
  echo "$out" | sed 's/^/     /'
  echo "$out" | grep -qx 'the open directory has the package' && ok "the chart writes through its link where the sidecar may write" || bad "the chart does not write at all, so this test shows nothing"
  echo "$out" | grep -qi '^to-tools: .*read-only file system' && ok "it cannot write into the tools directory: read-only file system" || bad "the write into the tools directory was not refused as read-only"
  echo "$out" | grep -q 'THE [TP]' && bad "the tools directory was changed" || ok "a program can be neither replaced nor deleted"
  after="$(in_sidecar sh -c "cd $tools_dir && sha256sum * && ls -lA")"
  [ -n "$before" ] && [ "$before" = "$after" ] && ok "the tools directory is as it was" || bad "the tools directory changed: $before / $after"
}

# argocd --core on this machine, with the CLI of the Argo CD that runs, out of its image.
argocd_cli() {
  local c
  retry docker pull -q "$repo_image" > /dev/null || return 1
  c="$(docker create "$repo_image")" && docker cp -q "$c:/usr/local/bin/argocd" "$work/argocd" && docker rm "$c" > /dev/null || return 1
  kubectl config view --raw --minify > "$work/kubeconfig" && chmod 600 "$work/kubeconfig" &&
    KUBECONFIG="$work/kubeconfig" kubectl config set-context --current --namespace "$ns_argo" > /dev/null
}
manifests() { # APP REVISION...: what the repo-server gives for it. More than one revision: one for each source, in order.
  local app="$1" n=0 r args=()
  shift
  if [ $# = 1 ]; then args=(--revision "$1"); else for r in "$@"; do n=$((n + 1)); args+=(--revisions "$r" --source-positions "$n"); done; fi
  KUBECONFIG="$work/kubeconfig" "$work/argocd" --core app manifests "$app" --source git "${args[@]}" < /dev/null
}

# argocd --core picks a free local port and then listens on it. Another program can take the port in between: only then it runs again.
manifests_to() { # OUT ERR APP REVISION...: manifests into the file OUT, its errors into ERR, at most three tries
  local out="$1" err="$2" try; shift 2
  for try in 1 2 3; do
    manifests "$@" > "$out" 2> "$err" && return 0
    grep -q "address already in use" "$err" || return 1
    echo "     $1: the argocd command found its local port in use (try $try of 3)"
  done
  return 1
}

ordinary() { # CASE: the same source as an ordinary Application that is never synced, with the gated one's release name and namespace
  case_sources "$1" | jq -c --arg name "$1" --arg ns "$ns_argo" 'map(if .helm then .helm.releaseName = $name else . end) as $s
    | {apiVersion: "argoproj.io/v1alpha1", kind: "Application", metadata: {name: ("argo-" + $name), namespace: $ns},
       spec: ({project: "default", destination: {server: "https://kubernetes.default.svc", namespace: ("conf-" + $name)}}
         + if ($s | length) == 1 then {source: $s[0]} else {sources: $s} end)}'
}

compare_renders() {
  local a revisions code out
  argocd_cli || { bad "cannot get the argocd command out of $repo_image"; return; }
  for a in $compared; do ordinary "$a"; done > "$work/ordinary.json"
  kubectl apply -f "$work/ordinary.json" > /dev/null || { bad "cannot create the ordinary Applications"; return; }
  for a in $compared; do
    revisions="$(case_sources "$a" | jq -r '.[].targetRevision')"
    # shellcheck disable=SC2086 # one word for each source
    manifests_to "$work/$a.argo.yaml" "$work/$a.err" "argo-$a" $revisions || { bad "$a: Argo CD does not render the ordinary Application"; tail -n 3 "$work/$a.err"; continue; }
    manifests_to "$work/$a.plugin.yaml" "$work/$a.err" "$a" main || { bad "$a: no manifests from the plugin"; tail -n 3 "$work/$a.err"; continue; }
    out="$(python3 "$root/tools/cmp-compare.py" "$work/$a.argo.yaml" "$work/$a.plugin.yaml" "$domain" "conf-$a")"; code=$?
    echo "$out" | sed "s/^/     $a: /"
    # Without Argo CD's programs, `versions` must differ where Argo CD's Helm is another one: the comparison can fail.
    if [ "$a" = versions ] && [ "$tools" != argocd ]; then
      if [ "$(in_repo_server helm version --short)" = "$(in_sidecar helm version --short)" ]; then ok "$a: the image's Helm is Argo CD's, nothing to tell apart"
      elif [ "$code" = 1 ]; then ok "$a: with the image's own Helm the render differs from Argo CD's, and the comparison sees it"
      else bad "$a: with another Helm than Argo CD's the comparison shows no difference (exit $code)"; fi
    elif [ "$code" = 0 ]; then ok "$a: the plugin's render is Argo CD's own"
    else bad "$a: the plugin's render is not Argo CD's own (exit $code)"; fi
  done
  kubectl delete -f "$work/ordinary.json" > /dev/null || bad "cannot delete the ordinary Applications"
}

# The commands of the page, as they stand there: the block under the heading that runs parity.
recipe_text() {
  awk '/^### Before you upgrade Argo CD/ {on = 1; next} !on {next}
    /^```/ {if (code && block ~ /clearance-cmp parity/) {printf "%s", block; found = 1; exit} code = !code; block = ""; next}
    code {block = block $0 "\n"} !code && /^##/ {exit}
    END {exit !found}' "$root/docs/install-argocd-plugin/operating.md"
}
recipe() { # NEW: the page's commands with this cluster's values, in a directory of their own; parity's exit code
  mkdir "$work/recipe-$1" || return 2
  (cd "$work/recipe-$1" && RUNS="${repo_image##*:}" NEW="$1" PLUGIN="$image" DOMAIN="$domain" NAMESPACE="$ns_argo" KUBECONFIG="$work/kubeconfig" \
    bash -euo pipefail "$work/recipe.sh") > "$work/recipe.out" 2>&1
}
# upgrade_recipe NEXT: with the programs of the Argo CD that runs, parity finds nothing; with those of NEXT it shows what an upgrade
# changes. The plugin runs on this machine there, so the double needs its name and port here: this changes /etc/hosts and lets a
# user listen on port 80, with sudo. For a CI runner.
upgrade_recipe() {
  local next="$1" code pf host="cmp-double.$ns_double.svc.cluster.local" gated="helm kustomize directory pull package build edit" a
  recipe_text > "$work/recipe.sh" || { bad "operating.md has no parity recipe"; return; }
  retry docker pull -q "${repo_image%:*}:$next" > /dev/null || { bad "cannot pull Argo CD $next"; return; }
  echo "127.0.0.1 $host" | sudo tee -a /etc/hosts > /dev/null && sudo sysctl -qw net.ipv4.ip_unprivileged_port_start=80 || { bad "cannot name the double on this machine"; return; }
  kubectl -n "$ns_double" port-forward --address 127.0.0.1 svc/cmp-double 80:80 > "$work/port-forward.log" 2>&1 &
  pf=$!
  for _ in $(seq 30); do curl -fsS "http://$host/healthz" > /dev/null 2>&1 && break; sleep 1; done

  recipe "${repo_image##*:}"; code=$?
  sed 's/^/     same: /' "$work/recipe.out"; cp "$work/recipe.out" "$work/recipe-same.out"
  [ "$code" = 0 ] && grep -q '^8 Applications: identical 8, differs 0,' "$work/recipe.out" && ok "with the programs of the Argo CD that runs, parity finds no difference" || bad "with the programs of the Argo CD that runs, parity ends with $code"
  recipe "$next"; code=$?
  sed "s/^/     $next: /" "$work/recipe.out"
  [ "$code" = 1 ] && grep -q '^differs .*versions: ' "$work/recipe.out" && ok "with the programs of $next it names the Application that will render differently" || bad "with the programs of $next parity does not name the Application versions (exit $code)"
  for a in $gated; do grep -Eq "^(differs|error|unsupported) .*/$a: " "$work/recipe.out" && bad "$a: not the same with the programs of $next"; done
  kill "$pf"; wait "$pf" 2> /dev/null
}
