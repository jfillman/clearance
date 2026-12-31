{{- define "agent.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- define "agent.fullname" -}}
{{- if .Values.fullnameOverride -}}{{ .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}{{- else -}}{{ include "agent.name" . }}{{- end -}}
{{- end -}}
{{- define "agent.labels" -}}
app.kubernetes.io/name: {{ include "agent.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}
{{- define "agent.selector" -}}
app.kubernetes.io/name: {{ include "agent.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}
{{- /* I-44: the grant-expiry webhook's names and the rules that tie the gate's mode to it. */ -}}
{{- define "agent.ge.name" -}}{{ .Values.grantExpiry.name | trunc 63 | trimSuffix "-" }}{{- end -}}
{{- define "agent.ge.selector" -}}
app.kubernetes.io/name: {{ include "agent.ge.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}
{{- define "agent.ge.labels" -}}
{{ include "agent.ge.selector" . }}
app.kubernetes.io/part-of: clearance
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}
{{- /* The labels without anything derived from the app version, for the one object an Argo CD upgrade must not patch:
       the ValidatingWebhookConfiguration. A label change alone is a write to a live admission webhook. */ -}}
{{- define "agent.ge.labelsStable" -}}
{{ include "agent.ge.selector" . }}
app.kubernetes.io/part-of: clearance
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}
{{- define "agent.ge.mode" -}}{{ if .Values.grantExpiry.enforce }}enforce{{ else }}audit{{ end }}{{- end -}}
{{- /* Argo CD's application controller as the API server names it: argocd.applicationControllerServiceAccount
       (<namespace>/<name>) when set, else the default account in argocd.namespace. */ -}}
{{- define "agent.argocdUser" -}}
{{- with .Values.argocd.applicationControllerServiceAccount -}}
{{- printf "system:serviceaccount:%s" (replace "/" ":" .) -}}
{{- else -}}
{{- printf "system:serviceaccount:%s:argocd-application-controller" .Values.argocd.namespace -}}
{{- end -}}
{{- end -}}
{{- define "agent.ge.argocdUser" -}}
{{- .Values.grantExpiry.argocdUser | default (include "agent.argocdUser" .) -}}
{{- end -}}
{{- /* CF-46: the usernames of argocd.additionalApplicationControllers, comma-separated ("" for none): every entry, or with
       "gated" true only those with requireGrant: true. agent.controllers.guards, run first (the order templates render in
       is Helm's), holds each to <namespace>/<name>, so none carries a quote or a comma. */ -}}
{{- define "agent.additionalUsers" -}}
{{- include "agent.controllers.guards" .ctx -}}
{{- $gated := .gated -}}
{{- $users := list -}}
{{- range (default list .ctx.Values.argocd.additionalApplicationControllers) -}}
{{- if or (not $gated) .requireGrant -}}{{- $users = append $users (printf "system:serviceaccount:%s" (replace "/" ":" .serviceAccount)) -}}{{- end -}}
{{- end -}}
{{- join "," $users -}}
{{- end -}}
{{- /* The right-hand side of a match condition's username test: == 'first' alone, or in ['first', ...] with "more" (comma-separated). */ -}}
{{- define "agent.userTest" -}}
{{- if .more -}}in ['{{ .first }}', '{{ join "', '" (splitList "," .more) }}']{{- else -}}== '{{ .first }}'{{- end -}}
{{- end -}}
{{- /* CF-46: what argocd.additionalApplicationControllers refuses. In the templates and not only in values.schema.json, so an
       install that skips the schema still cannot render an entry that is read as less than it says. */ -}}
{{- define "agent.controllers.guards" -}}
{{- $v := "argocd.additionalApplicationControllers" -}}
{{- $entries := default list .Values.argocd.additionalApplicationControllers -}}
{{- $ge := .Values.grantExpiry -}}
{{- if and $entries (not .Values.admission.enabled) -}}
{{- fail (printf "%s needs admission.enabled: true: the entries are matched by the admission policies this chart renders, and without them nothing limits those controllers" $v) -}}
{{- end -}}
{{- $gated := include "agent.argocdUser" . -}}
{{- $agent := printf "system:serviceaccount:%s:%s" .Release.Namespace .Values.serviceAccount.name -}}
{{- $seen := list -}}
{{- $needsList := false -}}
{{- range $i, $e := $entries -}}
{{- if not (kindIs "map" $e) -}}{{ fail (printf "%s[%d] must be {serviceAccount: <namespace>/<name>, requireGrant: true or false}" $v $i) }}{{- end -}}
{{- with keys (omit $e "serviceAccount" "requireGrant") -}}{{ fail (printf "%s[%d] has an unknown key %q (serviceAccount and requireGrant are the two it takes)" $v $i (first .)) }}{{- end -}}
{{- if not (regexMatch "^[a-z0-9]([-a-z0-9.]*[a-z0-9])?/[a-z0-9]([-a-z0-9.]*[a-z0-9])?$" (toString $e.serviceAccount)) -}}
{{- fail (printf "%s[%d].serviceAccount must be <namespace>/<name>, got %q" $v $i (toString $e.serviceAccount)) -}}
{{- end -}}
{{- if and (hasKey $e "requireGrant") (not (kindIs "bool" $e.requireGrant)) -}}{{ fail (printf "%s[%d].requireGrant must be true or false" $v $i) }}{{- end -}}
{{- $user := printf "system:serviceaccount:%s" (replace "/" ":" $e.serviceAccount) -}}
{{- if eq $user $gated -}}{{ fail (printf "%s[%d]: %s is the gated controller (argocd.applicationControllerServiceAccount), which every policy already matches" $v $i $e.serviceAccount) }}{{- end -}}
{{- if and $ge.enabled (eq $user (include "agent.ge.argocdUser" $)) -}}{{ fail (printf "%s[%d]: %s is the gated controller the grant-expiry webhook is given (grantExpiry.argocdUser)" $v $i $e.serviceAccount) }}{{- end -}}
{{- if eq $user $agent -}}{{ fail (printf "%s[%d]: %s is the agent's own service account, which writes the grants" $v $i $e.serviceAccount) }}{{- end -}}
{{- if has $user $seen -}}{{ fail (printf "%s[%d]: %s is listed twice" $v $i $e.serviceAccount) }}{{- end -}}
{{- $seen = append $seen $user -}}
{{- if $e.requireGrant -}}{{- $needsList = true -}}{{- end -}}
{{- end -}}
{{- /* An agent image before 0.77.0 reads --argocd-user as one name, so with a list its webhook matches nobody and checks no expiry, the
       gated controller's writes included. Only an image.tag that is a version ([v]X.Y or [v]X.Y.Z, with or without a -suffix) says
       which release it is; any other tag, or one with a digest, is taken as the operator's own. An empty tag is this chart's release. */ -}}
{{- $tag := toString (default "" .Values.image.tag) -}}
{{- if and $ge.enabled $needsList (not .Values.image.digest) (regexMatch "^v?[0-9]+[.][0-9]+([.][0-9]+)?(-[0-9A-Za-z.-]+)?$" $tag) -}}
{{- $part := splitList "." (first (splitList "-" (trimPrefix "v" $tag))) -}}
{{- if and (eq (atoi (index $part 0)) 0) (lt (atoi (index $part 1)) 77) -}}
{{- fail (printf "%s: requireGrant: true with grantExpiry.enabled needs the agent image of 0.77.0 or later, and image.tag is %s: that webhook reads the list of controllers as one name, matches none of them and checks no expiry. Leave image.tag empty (the chart's own release) or raise it" $v $tag) -}}
{{- end -}}
{{- end -}}
{{- /* The webhook reads --argocd-user as a comma-separated list, and its match condition quotes the name: a name with one of these
       would be one identity to the API server and another to the webhook (which would then allow it), or break the expression. */ -}}
{{- if and $ge.enabled (regexMatch "[,'\\\\\r\n]" (toString $ge.argocdUser)) -}}{{ fail "grantExpiry.argocdUser is one username: it cannot hold a comma, a quote, a backslash or a line break (list further controllers in argocd.additionalApplicationControllers)" }}{{- end -}}
{{- end -}}
{{- /* What the admission policy refuses to render without (OS-2). */ -}}
{{- define "agent.admission.guards" -}}
{{- if not .Values.argocd.applicationControllerServiceAccount -}}
{{- fail "admission.enabled: true needs argocd.applicationControllerServiceAccount (<namespace>/<name>): the policy holds that identity's writes to the cleared grants, and the chart will not guess it (OpenShift GitOps' is typically openshift-gitops/openshift-gitops-argocd-application-controller, upstream Argo CD's argocd/argocd-application-controller)" -}}
{{- end -}}
{{- if not (regexMatch "^[a-z0-9]([-a-z0-9.]*[a-z0-9])?/[a-z0-9]([-a-z0-9.]*[a-z0-9])?$" .Values.argocd.applicationControllerServiceAccount) -}}
{{- fail "argocd.applicationControllerServiceAccount must be <namespace>/<name>" -}}
{{- end -}}
{{- range $k, $v := dict "waitJob.image" .Values.waitJob.image "waitJob.previousImage" .Values.waitJob.previousImage "waitJob.url" .Values.waitJob.url "waitJob.statusURL" .Values.waitJob.statusURL "waitJob.previousURL" .Values.waitJob.previousURL "waitJob.caConfigMap" .Values.waitJob.caConfigMap "waitJob.hostAlias" .Values.waitJob.hostAlias "coreURL" .Values.coreURL -}}
{{- if not (regexMatch "^[A-Za-z0-9._:/@=,+-]*$" (toString $v)) -}}{{ fail (printf "%s has a character the admission policy will not embed in an expression (allowed: letters, digits and . _ : / @ = , + -)" $k) }}{{- end -}}
{{- end -}}
{{- if and .Values.waitJob.image (not (or .Values.waitJob.url .Values.coreURL)) -}}{{ fail "admission.enabled with waitJob.image needs waitJob.url or coreURL: the policy pins the wait Job's CLEARANCE_URL" }}{{- end -}}
{{- if and (include "agent.domain" .) (ne (include "agent.domainStep" .) "3") -}}
{{- fail "admission.enabled with productDomain renders the domain's policy alone, which is step 3 of the migration (domainMigration.step: 3). For steps 1 and 2 the policies run beside the legacy ones: render them with `clearance product-domain policy` (docs/product-domain.md)" -}}
{{- end -}}
{{- end -}}
{{- define "agent.ge.issuerName" -}}
{{- if .Values.grantExpiry.tls.certManager.issuerRef.name -}}{{ .Values.grantExpiry.tls.certManager.issuerRef.name }}{{- else -}}{{ include "agent.ge.name" . }}-ca{{- end -}}
{{- end -}}
{{- define "agent.ge.secret" -}}
{{- if .Values.grantExpiry.tls.certManager.enabled -}}{{ include "agent.ge.name" . }}-tls{{- else -}}{{ .Values.grantExpiry.tls.existingSecret }}{{- end -}}
{{- end -}}
{{- /* What the chart refuses. gate.enforce is the mode the installer runs the admission policy in: Deny only with the
       webhook enabled AND enforcing (or the recorded override), which also refuses the webhook leaving enforce while the
       policy still denies. */ -}}
{{- define "agent.guards" -}}
{{- $ge := .Values.grantExpiry -}}
{{- include "agent.controllers.guards" . -}}
{{- if and .Values.gate.enforce (not (and $ge.enabled $ge.enforce)) (not $ge.acceptResidualRisk) -}}
{{- fail "gate.enforce: true (the admission policy denies) needs grantExpiry.enabled: true and grantExpiry.enforce: true: the policy has no clock, so without an enforcing grant-expiry webhook an expired grant admits writes while the agent is stalled (I-44). Turn the webhook to enforce first, the policy to Deny after it; leave in reverse order (gate.enforce: false first, grantExpiry.enforce: false in a later change). The only override is grantExpiry.acceptResidualRisk: true (docs/gate.md, The grant-expiry webhook)" -}}
{{- end -}}
{{- if and $ge.enforce (not $ge.enabled) -}}{{ fail "grantExpiry.enforce needs grantExpiry.enabled" }}{{- end -}}
{{- if $ge.enabled -}}
{{- if and $ge.enforce (lt (int $ge.replicas) 2) -}}{{ fail "grantExpiry.enforce needs grantExpiry.replicas of 2 or more: under failurePolicy Fail one pod is one restart away from refusing every protected write" }}{{- end -}}
{{- if lt (int $ge.replicas) 1 -}}{{ fail "grantExpiry.replicas must be at least 1" }}{{- end -}}
{{- if or (lt (int $ge.timeoutSeconds) 1) (gt (int $ge.timeoutSeconds) 30) -}}{{ fail "grantExpiry.timeoutSeconds must be 1 to 30" }}{{- end -}}
{{- if hasPrefix "-" (toString $ge.skew) -}}{{ fail "grantExpiry.skew cannot be negative" }}{{- end -}}
{{- if and (not $ge.tls.certManager.enabled) (or (not $ge.tls.existingSecret) (not $ge.tls.caBundle)) -}}{{ fail "grantExpiry.tls.certManager.enabled: false needs grantExpiry.tls.existingSecret and grantExpiry.tls.caBundle" }}{{- end -}}
{{- if le (int (include "agent.seconds" $ge.maxCacheAge)) 330 -}}{{ fail "grantExpiry.maxCacheAge must be above 330s (5m30s): a healthy watch can stay silent for its whole length (the server's 300 s, the client's 330 s)" }}{{- end -}}
{{- if not (and $ge.syncWaves.certificate $ge.syncWaves.deployment $ge.syncWaves.webhook) -}}{{ fail "grantExpiry.syncWaves needs certificate, deployment and webhook" }}{{- end -}}
{{- if not (and (lt (int $ge.syncWaves.certificate) (int $ge.syncWaves.deployment)) (lt (int $ge.syncWaves.deployment) (int $ge.syncWaves.webhook))) -}}{{ fail "grantExpiry.syncWaves must order certificate < deployment < webhook" }}{{- end -}}
{{- if and .Values.waitJob.image (not (or .Values.waitJob.url .Values.coreURL)) -}}{{ fail "grantExpiry with waitJob.image needs waitJob.url or coreURL" }}{{- end -}}
{{- end -}}
{{- with .Values.gateRule -}}
{{- if not $.Values.optIn.enabled -}}{{ fail "gateRule needs optIn.enabled: the rule switches Applications as the opt-in does (docs/gate.md, The gate rule)" }}{{- end -}}
{{- if ne (int (default 0 .version)) 1 -}}{{ fail "gateRule.version must be 1" }}{{- end -}}
{{- $names := list -}}
{{- range $i, $e := (default list .select) -}}
{{- if not (regexMatch "^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$" (toString (default "" $e.name))) -}}{{ fail (printf "gateRule.select[%d] needs a name, a DNS label" $i) }}{{- end -}}
{{- if has $e.name $names -}}{{ fail (printf "gateRule.select %q is named twice" $e.name) }}{{- end -}}
{{- $names = append $names $e.name -}}
{{- if not (or $e.projects $e.namespaces $e.labels) -}}{{ fail (printf "gateRule.select %q names none of projects, namespaces and labels: it would match everything (write projects: [\"*\"] to mean that)" $e.name) }}{{- end -}}
{{- range $g := concat (default list $e.projects) (default list $e.namespaces) -}}
{{- if or (not (kindIs "string" $g)) (eq (trim $g) "") (gt (len $g) 253) -}}{{ fail (printf "gateRule.select %q has an empty, over-long or non-string glob" $e.name) }}{{- end -}}
{{- end -}}
{{- range $k, $v := (default dict $e.labels) -}}
{{- if or (eq (trim $k) "") (gt (len $k) 317) (gt (len (toString $v)) 63) -}}{{ fail (printf "gateRule.select %q has a label that is not key: value" $e.name) }}{{- end -}}
{{- end -}}
{{- end -}}
{{- range $i, $e := (default list .exempt) -}}
{{- if not (and $e.application $e.reason $e.expires) -}}{{ fail (printf "gateRule.exempt[%d] needs application, reason and expires" $i) }}{{- end -}}
{{- $n := len (splitList "" (toString $e.reason)) -}}{{- /* characters, as the agent counts them, not bytes */ -}}
{{- if or (lt $n 10) (gt $n 500) -}}{{ fail (printf "gateRule.exempt[%d].reason is 10 to 500 characters" $i) }}{{- end -}}
{{- end -}}
{{- end -}}
{{- if .Values.ha.enabled -}}
{{- if lt (int .Values.ha.replicas) 2 -}}{{ fail "ha.enabled needs ha.replicas of 2 or more" }}{{- end -}}
{{- end -}}
{{- if .Values.alerts.enabled -}}
{{- if not $ge.enabled -}}{{ fail "alerts.enabled needs grantExpiry.enabled: the grant-expiry pods export the grant times the alerts read (a stalled agent cannot report itself)" }}{{- end -}}
{{- if not .Values.statusHeartbeat -}}{{ fail "alerts.enabled needs statusHeartbeat (e.g. 5m): without it status.checkedAt is written only when valid changes, and its age says nothing" }}{{- end -}}
{{- /* agent.seconds refuses a zero or multi-unit duration: the agent refreshes checkedAt only with a positive heartbeat. */ -}}
{{- $hb := int (include "agent.seconds" .Values.statusHeartbeat) -}}
{{- if le (int (include "agent.seconds" .Values.alerts.checkedAtStaleAfter)) $hb -}}{{ fail "alerts.checkedAtStaleAfter must be greater than statusHeartbeat: a healthy grant's checkedAt ages up to statusHeartbeat before each refresh" }}{{- end -}}
{{- end -}}
{{- end -}}

{{- /* A duration of one unit (90s, 15m, 1h) in seconds, for a PromQL comparison. atoi reads the number as a decimal, as Go's
duration does; int would read 010 as octal. At most 9 digits, so the product cannot wrap. */ -}}
{{- define "agent.seconds" -}}
{{- $d := toString . -}}
{{- $n := 0 -}}
{{- if regexMatch "^[0-9]{1,9}h$" $d }}{{ $n = mul (trimSuffix "h" $d | atoi) 3600 }}
{{- else if regexMatch "^[0-9]{1,9}m$" $d }}{{ $n = mul (trimSuffix "m" $d | atoi) 60 }}
{{- else if regexMatch "^[0-9]{1,9}s$" $d }}{{ $n = trimSuffix "s" $d | atoi }}
{{- else }}{{ fail (printf "%q is not a duration of one unit, a number of at most 9 digits and h, m or s: write it as 90s, 15m or 1h" $d) }}{{ end -}}
{{- if le (int $n) 0 }}{{ fail (printf "%q must be above zero" $d) }}{{ end -}}
{{- $n -}}
{{- end -}}

{{- /* The gate rule file (W-42): the gateRule value as YAML. */ -}}
{{- define "agent.gateRuleFile" -}}{{ toYaml .Values.gateRule }}{{- end -}}

{{- /* N-7 (docs/product-domain.md): the product domain and the migration step. agent.domain is "" with no migration
(productDomain the legacy domain by name, or the group of a custom grantAPI), so every product-domain template renders
nothing. The legacy domain is the group of the CRD the chart ships (agent.shippedGroup); the group the migration starts
from is the one grantAPI names, the shipped group when grantAPI is empty (agent.legacyGroup).

SEP-5: no default is taken. With productDomain empty the chart refuses to render, unless grantAPI names a ClearanceGrant
group of the install's own (agent.customGrants), which keeps that group's names. With a new domain, domainMigration.step
must be written: an empty step refuses to render too (agent.domainStep). */ -}}
{{- define "agent.shippedGroup" -}}{{ (.Files.Get "files/clearancegrant-crd.yaml" | fromYaml).spec.group }}{{- end -}}
{{- /* The ClearanceGrant group/version the agent and the webhook start from (--grant-api): grantAPI as written, or empty
(the default) the shipped group at v1. */ -}}
{{- define "agent.grantAPI" -}}
{{- $g := trim (toString (.Values.grantAPI | default "")) -}}
{{- if $g -}}
{{- if not (regexMatch "^[a-z0-9]([-a-z0-9.]*[a-z0-9])?/[a-z0-9]([-a-z0-9]*[a-z0-9])?$" $g) -}}{{ fail (printf "grantAPI %q is not <group>/<version>, for example grants.example.com/v1 (leave it empty for the product domain's group)" $g) }}{{- end -}}
{{- $g -}}
{{- else -}}{{ include "agent.shippedGroup" . }}/v1{{- end -}}
{{- end -}}
{{- define "agent.legacyGroup" -}}{{ (split "/" (include "agent.grantAPI" .))._0 }}{{- end -}}
{{- /* "true" when grantAPI names a group other than the shipped one: the install keeps that group's names. */ -}}
{{- define "agent.customGrants" -}}{{ if ne (include "agent.legacyGroup" .) (include "agent.shippedGroup" .) }}true{{ end }}{{- end -}}
{{- define "agent.domain" -}}
{{- $d := trim (toString (.Values.productDomain | default "")) -}}
{{- if not (or $d (include "agent.customGrants" .)) -}}
{{- fail (printf "\n\nproductDomain is not set. The agent, the grant-expiry webhook and the admission policies take their names from it, and no default is taken in its place (docs/product-domain.md).\nAdd to this chart's values:\n  a new install:        productDomain: clearancehq.dev\n                        domainMigration: {step: 3}\n  an existing install:  productDomain: %s   (keeps the names it has today; docs/upgrade.md)\nSet the same domain on the clearance and clearance-observe-k8s charts and on the plugin sidecar (CLEARANCE_PRODUCT_DOMAIN). An install whose grantAPI names a ClearanceGrant group of its own needs no productDomain." (include "agent.shippedGroup" .)) -}}
{{- end -}}
{{- if and $d (ne $d (include "agent.legacyGroup" .)) (ne $d (include "agent.shippedGroup" .)) -}}
{{- if or (not (regexMatch "^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?(\\.[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?)+$" $d)) (gt (len $d) 200) -}}{{ fail (printf "productDomain %q is not a lower-case DNS name of two or more labels, each at most 63 characters, at most 200 in all" $d) }}{{- end -}}
{{- $d -}}
{{- end -}}
{{- end -}}
{{- /* What --product-domain is given: the domain, or the legacy domain set by name, which the programs take as no migration.
"" with a custom grantAPI and no domain (or the custom group itself as the domain), which the programs take as that
group's names. */ -}}
{{- define "agent.domainFlag" -}}
{{- $d := trim (toString (.Values.productDomain | default "")) -}}
{{- if eq $d (include "agent.shippedGroup" .) -}}{{ $d }}{{- else -}}{{ include "agent.domain" . }}{{- end -}}
{{- end -}}
{{- /* The migration step, with a domain only. No default: an empty step is refused, saying which to write. */ -}}
{{- define "agent.domainStep" -}}
{{- $raw := trim (toString (.Values.domainMigration | default dict).step) -}}
{{- if or (eq $raw "") (eq $raw "<nil>") -}}
{{- fail (printf "\n\ndomainMigration.step is not set, and productDomain names a new domain (%s). There is no default step. Write it in this chart's values:\n  a new install:                   domainMigration: {step: 3}   (only the new names)\n  starting to move an existing one: domainMigration: {step: 1}   (the legacy names still govern; docs/product-domain.md)\nAn install that ran step 1 as the old default writes step: 1." (include "agent.domain" .)) -}}
{{- end -}}
{{- if not (has $raw (list "1" "2" "3")) -}}{{ fail "domainMigration.step is 1, 2 or 3" }}{{- end -}}
{{- $raw -}}
{{- end -}}
{{- /* SEP-18 (docs/product-domain.md): the prefixes the gate's own labels and annotations (the namespace labels, the
Application annotations, the wait Job's label, the pod's gate-rule checksum) are written under, space-separated: the
legacy domain with no migration and at step 1, both at step 2 (the domain's first), the domain's alone at step 3. Readers
take both at every step. The legacy prefix is the shipped group's, whatever grantAPI names: the agent's code and the
plugin name these keys under it. */ -}}
{{- define "agent.writePrefixes" -}}
{{- $d := include "agent.domain" . -}}
{{- $old := include "agent.shippedGroup" . -}}
{{- if not $d -}}{{ $old }}
{{- else if eq (include "agent.domainStep" .) "1" -}}{{ $old }}
{{- else if eq (include "agent.domainStep" .) "2" -}}{{ $d }} {{ $old }}
{{- else -}}{{ $d }}{{- end -}}
{{- end -}}
{{- /* The group the agent's passes and the grant-expiry webhook read: the legacy group until step 2. */ -}}
{{- define "agent.primaryGroup" -}}
{{- if and (include "agent.domain" .) (ge (int (include "agent.domainStep" .)) 2) -}}{{ include "agent.domain" . }}{{- else -}}{{ include "agent.legacyGroup" . }}{{- end -}}
{{- end -}}

{{- /* podSecurity.ids: "fixed" (the default) pins uid and gid 65532; "platform" omits runAsUser, runAsGroup and fsGroup so the platform (OpenShift's restricted-v2 SCC)
       assigns them from the namespace's range. Everything else in the contexts is the same in both modes. Renders "true" for fixed, nothing for platform. */}}
{{- define "agent.fixedIDs" -}}
{{- $m := (.Values.podSecurity | default dict).ids | default "fixed" -}}
{{- if not (has $m (list "fixed" "platform")) }}{{ fail (printf "podSecurity.ids must be fixed or platform, got %q" $m) }}{{ end -}}
{{- if eq $m "fixed" }}true{{ end -}}
{{- end -}}

{{- /* OS-7: one registry for every image. global.imageRegistry replaces the registry part of an image this chart renders; a
       per-image repository, when set, is used as written. global.imagePullSecrets are added to the chart's imagePullSecrets. */ -}}
{{- define "agent.repo" -}}
{{- $reg := trimSuffix "/" ((.ctx.Values.global | default dict).imageRegistry | default "") -}}
{{- if .repo -}}{{ .repo }}{{- else -}}{{ default "ghcr.io" $reg }}/jfillman/{{ .name }}{{- end -}}
{{- end -}}
{{- /* A full image reference with its registry replaced by global.imageRegistry (unchanged when that is empty). */ -}}
{{- define "agent.mirrorRef" -}}
{{- $reg := trimSuffix "/" ((.ctx.Values.global | default dict).imageRegistry | default "") -}}
{{- if and $reg .ref -}}
{{- $path := regexReplaceAll "^([^/]*[.:][^/]*|localhost)/" .ref "" -}}
{{ $reg }}/{{ $path }}
{{- else -}}{{ .ref }}{{- end -}}
{{- end -}}
{{- define "agent.pullSecrets" -}}
{{- $g := (.Values.global | default dict) -}}
{{- toYaml (concat ($g.imagePullSecrets | default list) (.Values.imagePullSecrets | default list)) -}}
{{- end -}}
{{- /* The plugin's and the wait Job's image references for NOTES: (dict "ctx" $ "image" .Values.notes.cmpImage "name" "clearance-cmp") */ -}}
{{- define "agent.extraImage" -}}
{{- $r := include "agent.repo" (dict "ctx" .ctx "repo" .image.repository "name" .name) -}}
{{- if .image.digest -}}{{ $r }}@{{ .image.digest }}{{- else -}}{{ $r }}:{{ .image.tag | default (printf "v%s" .ctx.Chart.AppVersion) }}{{- end -}}
{{- end -}}

{{/* The port of metricsListen, as a decimal number: the value ends in ":<port>" with a numeric port from 1 to 65535 (a named port
     cannot be declared on the container). */}}
{{- define "agent.metricsPort" -}}
{{- $v := toString .Values.metricsListen -}}
{{- if not (regexMatch ":[0-9]{1,5}$" $v) }}{{ fail (printf "metricsListen %q must end in a numeric port such as :9103" $v) }}{{ end -}}
{{- $p := regexFind "[0-9]+$" $v | atoi -}}
{{- if or (lt $p 1) (gt $p 65535) }}{{ fail (printf "metricsListen %q: the port must be from 1 to 65535" $v) }}{{ end -}}
{{- $p -}}
{{- end -}}
{{- /* The image: by image.digest when set, else by tag (which may itself carry a digest). */ -}}
{{- define "agent.image" -}}
{{- $repo := include "agent.repo" (dict "ctx" . "repo" .Values.image.repository "name" "clearance-argocd-agent") -}}
{{- if .Values.image.digest -}}
{{- if not (regexMatch "^sha256:[0-9a-f]{64}$" .Values.image.digest) -}}{{- fail "image.digest is sha256:<64 hex>" -}}{{- end -}}
{{- printf "%s@%s" $repo .Values.image.digest -}}
{{- else -}}
{{- printf "%s:%s" $repo (toString (.Values.image.tag | default (printf "v%s" .Chart.AppVersion))) -}}
{{- end -}}
{{- end -}}
