{{- define "observe.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- define "observe.fullname" -}}
{{- if .Values.fullnameOverride -}}{{ .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}{{- else -}}{{ include "observe.name" . }}{{- end -}}
{{- end -}}
{{- define "observe.labels" -}}
app.kubernetes.io/name: {{ include "observe.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}
{{- define "observe.selector" -}}
app.kubernetes.io/name: {{ include "observe.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}
{{/* the namespaces the namespaced watches cover: the protected ones, the Argo CD namespace, where the platform GitOps instances keep their Applications, and watch.extraNamespaces */}}
{{- define "observe.watchNamespaces" -}}
{{- $ns := concat .Values.protectedNamespaces (list (include "observe.argoNS" .)) .Values.rules.platformGitops.namespaces .Values.watch.extraNamespaces | uniq -}}
{{- join "," $ns -}}
{{- end -}}

{{- /* the namespaces the audit policy must record with their content: the protected ones and the Argo CD namespace. Not the other governed
       or watched ones: the operator chooses whether the policy records those with bodies. */}}
{{- define "observe.detailNamespaces" -}}
{{- concat .Values.protectedNamespaces (list (include "observe.argoNS" .)) | uniq | join "," -}}
{{- end -}}

{{- /* podSecurity.ids: "fixed" (the default) pins uid and gid 65532; "platform" omits runAsUser, runAsGroup and fsGroup so the platform (OpenShift's restricted-v2 SCC)
       assigns them from the namespace's range. Everything else in the contexts is the same in both modes. Renders "true" for fixed, nothing for platform. */}}
{{- define "observe-k8s.fixedIDs" -}}
{{- $m := (.Values.podSecurity | default dict).ids | default "fixed" -}}
{{- if not (has $m (list "fixed" "platform")) }}{{ fail (printf "podSecurity.ids must be fixed or platform, got %q" $m) }}{{ end -}}
{{- if eq $m "fixed" }}true{{ end -}}
{{- end -}}

{{- /* OS-7: one registry for every image. global.imageRegistry replaces the registry part of an image this chart renders; a
       per-image repository, when set, is used as written. global.imagePullSecrets are added to the chart's imagePullSecrets. */ -}}
{{- define "observe.repo" -}}
{{- $reg := trimSuffix "/" ((.ctx.Values.global | default dict).imageRegistry | default "") -}}
{{- if .repo -}}{{ .repo }}{{- else -}}{{ default "ghcr.io" $reg }}/jfillman/{{ .name }}{{- end -}}
{{- end -}}
{{- /* A full image reference with its registry replaced by global.imageRegistry (unchanged when that is empty). */ -}}
{{- define "observe.mirrorRef" -}}
{{- $reg := trimSuffix "/" ((.ctx.Values.global | default dict).imageRegistry | default "") -}}
{{- if and $reg .ref -}}
{{- $path := regexReplaceAll "^([^/]*[.:][^/]*|localhost)/" .ref "" -}}
{{ $reg }}/{{ $path }}
{{- else -}}{{ .ref }}{{- end -}}
{{- end -}}
{{- define "observe.pullSecrets" -}}
{{- $g := (.Values.global | default dict) -}}
{{- toYaml (concat ($g.imagePullSecrets | default list) (.Values.imagePullSecrets | default list)) -}}
{{- end -}}

{{- /* N-7: grantAPI as written ("" by default), checked. */ -}}
{{- define "observe.grantAPIRaw" -}}
{{- $g := trim (toString (.Values.grantAPI | default "")) -}}
{{- if and $g (not (regexMatch "^[a-z0-9]([-a-z0-9.]*[a-z0-9])?/[a-z0-9]([-a-z0-9]*[a-z0-9])?$" $g)) -}}{{ fail (printf "grantAPI %q is not <group>/<version>, for example grants.example.com/v1 (leave it empty for the product domain's group)" $g) }}{{- end -}}
{{- $g -}}
{{- end -}}
{{- /* The group the gate's names start from: grantAPI's group, or the legacy domain when grantAPI is empty. */ -}}
{{- define "observe.legacyGroup" -}}{{ (split "/" (include "observe.grantAPIRaw" .))._0 | default (include "observe.legacyDomain" .) }}{{- end -}}
{{- /* N-7, SEP-5: the product domain: productDomain when set; with none, the group of a grantAPI of the install's own (it
keeps that group's names). With neither the chart refuses to render: no default is taken. */ -}}
{{- define "observe.domain" -}}
{{- $d := trim (toString (.Values.productDomain | default "")) -}}
{{- if $d -}}
{{- if or (not (regexMatch "^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?(\\.[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?)+$" $d)) (gt (len $d) 200) -}}{{ fail (printf "productDomain %q is not a lower-case DNS name of two or more labels, each at most 63 characters, at most 200 in all" $d) }}{{- end -}}
{{- $d -}}
{{- else if ne (include "observe.legacyGroup" .) (include "observe.legacyDomain" .) -}}{{ include "observe.legacyGroup" . }}
{{- else -}}
{{- fail (printf "\n\nproductDomain is not set. The collector reads the ClearanceGrant group and the gate's annotations under it, and no default is taken in its place (docs/product-domain.md).\nAdd one line to this chart's values:\n  a new install:        productDomain: clearancehq.dev\n  an existing install:  productDomain: %s   (keeps the names it has today; docs/upgrade.md)\nSet the same domain on the clearance and clearance-argocd-agent charts. An install whose grantAPI names a ClearanceGrant group of its own needs no productDomain." (include "observe.legacyDomain" .)) -}}
{{- end -}}
{{- end -}}
{{- /* SEP-18: the step observe-k8s's own annotations (observe-k8s.<domain>/beat, /body-stripped, /body-dropped-oversize)
follow, with a product domain other than the legacy one and the group of a grantAPI of the install's own: "" otherwise
(the legacy names, no step). As on the agent chart there is no default: an empty step with a new domain refuses to render,
saying which to write. It is this chart's own: it may differ from the agent chart's, because every reader takes both. */ -}}
{{- define "observe.domainStep" -}}
{{- $d := trim (toString (.Values.productDomain | default "")) -}}
{{- if and $d (ne $d (include "observe.legacyDomain" .)) (ne $d (include "observe.legacyGroup" .)) -}}
{{- $raw := trim (toString (.Values.domainMigration | default dict).step) -}}
{{- if or (eq $raw "") (eq $raw "<nil>") -}}
{{- fail (printf "\n\ndomainMigration.step is not set, and productDomain names a new domain (%s). There is no default step. Write it in this chart's values:\n  a new install:                   domainMigration: {step: 3}   (only the new names)\n  moving an existing one:          domainMigration: {step: 1}, then 2, then 3 (docs/product-domain.md)\nThe step is this chart's own: it may differ from the clearance-argocd-agent chart's." $d) -}}
{{- end -}}
{{- if not (has $raw (list "1" "2" "3")) -}}{{ fail "domainMigration.step is 1, 2 or 3" }}{{- end -}}
{{- $raw -}}
{{- end -}}
{{- end -}}
{{- /* The ClearanceGrant group/version the collector reads: with productDomain set, the domain's group at grantAPI's version
(v1 when grantAPI is empty), as the Argo CD agent chart reads the domain from migration step 2; with none, grantAPI as written. */ -}}
{{- define "observe.grantAPI" -}}
{{- $raw := include "observe.grantAPIRaw" . -}}
{{- if trim (toString (.Values.productDomain | default "")) -}}{{ include "observe.domain" . }}/{{ (split "/" $raw)._1 | default "v1" }}{{- else -}}{{ $_ := include "observe.domain" . }}{{ $raw }}{{- end -}}
{{- end -}}

{{- /* Argo CD's application controller (argocd.applicationControllerServiceAccount, <namespace>/<name>; the Argo CD agent chart's
       admission policy reads the same value): the identity the API server names, and the namespace its Applications live in. */ -}}
{{- define "observe.argoSA" -}}
{{- $sa := .Values.argocd.applicationControllerServiceAccount | default "" -}}
{{- if not $sa }}{{ fail "argocd.applicationControllerServiceAccount must be <namespace>/<name> (default argocd/argocd-application-controller, upstream Argo CD; OpenShift GitOps: openshift-gitops/openshift-gitops-argocd-application-controller)" }}{{ end -}}
{{- if not (regexMatch "^[a-z0-9]([-a-z0-9.]*[a-z0-9])?/[a-z0-9]([-a-z0-9.]*[a-z0-9])?$" $sa) }}{{ fail "argocd.applicationControllerServiceAccount must be <namespace>/<name>" }}{{ end -}}
{{- $sa -}}
{{- end -}}
{{- /* rules.argoControllerSubject is a deprecated alias, read until the next major version of the chart, and at least until the date in docs/deprecations.md: when set it wins (NOTES.txt says so). */ -}}
{{- define "observe.argoSubject" -}}
{{- if .Values.rules.argoControllerSubject -}}{{ .Values.rules.argoControllerSubject }}
{{- else -}}{{ $p := splitList "/" (include "observe.argoSA" .) }}system:serviceaccount:{{ index $p 0 }}:{{ index $p 1 }}{{- end -}}
{{- end -}}
{{- /* The namespace is written unquoted into the rule file (as the old chart did, byte for byte), so a name YAML reads as another type is refused. */ -}}
{{- define "observe.argoNS" -}}
{{- $ns := "" -}}
{{- if .Values.argocd.namespace -}}{{ $ns = .Values.argocd.namespace }}
{{- else if .Values.rules.argoControllerSubject -}}{{ $ns = index (splitList ":" .Values.rules.argoControllerSubject) 2 }}
{{- else -}}{{ $ns = index (splitList "/" (include "observe.argoSA" .)) 0 }}{{- end -}}
{{- if has (lower (toString $ns)) (list "null" "true" "false" "yes" "no" "on" "off" "~") }}{{ fail (printf "the Argo CD namespace %q reads as a YAML value, not a name; set argocd.namespace to the real namespace" $ns) }}{{ end -}}
{{- $ns -}}
{{- end -}}

{{- /* rules.extraNoise (the deployment's own noise rules). An item is a map (rendered as YAML) or a string (a rule's text, written
       as it is to appear under noise:, starting "  - name:"). An item is placed after a rule of this chart when it names it:
       a map with `after: <rule>`, a string whose first line is `# after: <rule>`. The places are applicationset-status,
       crossplane-owned-crds and clearance-argocd-agent-grants; an item with none is written at the end, in list order. */ -}}
{{- define "observe.noiseAfterNames" -}}applicationset-status crossplane-owned-crds clearance-argocd-agent-grants{{- end -}}
{{- define "observe.noiseAfter" -}}
{{- $name := .name -}}
{{- range .ctx.Values.rules.extraNoise -}}
{{- if kindIs "string" . -}}
{{- if hasPrefix (printf "# after: %s\n" $name) . -}}
{{ "\n" }}{{ trimSuffix "\n" (trimPrefix (printf "# after: %s\n" $name) .) }}
{{- end -}}
{{- else if eq (.after | default "") $name -}}
{{ "\n" }}{{ toYaml (list (omit . "after")) | indent 2 }}
{{- end -}}
{{- end -}}
{{- end -}}
{{- define "observe.noiseUnplaced" -}}
{{- $parts := list -}}
{{- range .Values.rules.extraNoise -}}
{{- if kindIs "string" . -}}
{{- if not (hasPrefix "# after: " .) -}}{{ $parts = append $parts (trimSuffix "\n" .) }}{{- end -}}
{{- else if not .after -}}{{ $parts = append $parts (toYaml (list (omit . "after")) | indent 2) }}{{- end -}}
{{- end -}}
{{- join "\n" $parts -}}
{{- end -}}

{{/* The port of metricsListen, as a decimal number: the value ends in ":<port>" with a numeric port from 1 to 65535 (a named port
cannot be declared as a containerPort or a NetworkPolicy port) that is not one the pod already listens on. */}}
{{- define "observe.metricsPort" -}}
{{- $v := toString .Values.metricsListen -}}
{{- if not (regexMatch ":[0-9]{1,5}$" $v) }}{{ fail (printf "metricsListen %q must end in a numeric port such as :9102 (a named port cannot be declared on the container or the NetworkPolicy)" $v) }}{{ end -}}
{{- $p := regexFind "[0-9]+$" $v | atoi -}}
{{- if or (lt $p 1) (gt $p 65535) }}{{ fail (printf "metricsListen %q: the port must be from 1 to 65535" $v) }}{{ end -}}
{{- if or (eq $p 8080) (eq $p (int .Values.webhook.port)) }}{{ fail (printf "metricsListen %q: the port is already the pod's health port (8080) or webhook.port (%d)" $v (int .Values.webhook.port)) }}{{ end -}}
{{- $p -}}
{{- end -}}
{{- /* The image: by image.digest when set, else by tag (which may itself carry a digest). */ -}}
{{- define "observe-k8s.image" -}}
{{- $repo := include "observe.repo" (dict "ctx" . "repo" .Values.image.repository "name" "clearance-observe-k8s") -}}
{{- if .Values.image.digest -}}
{{- if not (regexMatch "^sha256:[0-9a-f]{64}$" .Values.image.digest) -}}{{- fail "image.digest is sha256:<64 hex>" -}}{{- end -}}
{{- printf "%s@%s" $repo .Values.image.digest -}}
{{- else -}}
{{- printf "%s:%s" $repo (toString (.Values.image.tag | default (printf "v%s" .Chart.AppVersion))) -}}
{{- end -}}
{{- end -}}
