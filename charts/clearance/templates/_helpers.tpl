{{/* Names */}}
{{- define "clearance.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "clearance.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 50 | trimSuffix "-" -}}
{{- else -}}
{{- $name := default .Chart.Name .Values.nameOverride -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 50 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 50 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "clearance.coreName" -}}{{ include "clearance.fullname" . }}-core{{- end -}}
{{- define "clearance.apiName" -}}{{ include "clearance.fullname" . }}-api{{- end -}}
{{- define "clearance.webName" -}}{{ include "clearance.fullname" . }}-web{{- end -}}
{{- define "clearance.slackName" -}}{{ include "clearance.fullname" . }}-slack{{- end -}}
{{- define "clearance.grcName" -}}{{ include "clearance.fullname" . }}-grc{{- end -}}
{{- define "clearance.extauthzName" -}}{{ include "clearance.fullname" . }}-extauthz{{- end -}}
{{- define "clearance.otelName" -}}{{ include "clearance.fullname" . }}-otel{{- end -}}
{{- define "clearance.pgName" -}}{{ include "clearance.fullname" . }}-pg{{- end -}}

{{- define "clearance.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
app.kubernetes.io/name: {{ include "clearance.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/part-of: clearance
{{- with .Values.commonLabels }}
{{ toYaml . }}
{{- end }}
{{- end -}}

{{/* selector labels: (dict "ctx" $ "component" "core") */}}
{{- define "clearance.selector" -}}
app.kubernetes.io/name: {{ include "clearance.name" .ctx }}
app.kubernetes.io/instance: {{ .ctx.Release.Name }}
app.kubernetes.io/component: {{ .component }}
{{- end -}}

{{- define "clearance.coreSA" -}}
{{- if .Values.core.serviceAccount.create -}}{{ default (include "clearance.coreName" .) .Values.core.serviceAccount.name }}{{- else -}}{{ required "core.serviceAccount.name is required when core.serviceAccount.create is false" .Values.core.serviceAccount.name }}{{- end -}}
{{- end -}}
{{- define "clearance.apiSA" -}}
{{- if .Values.api.serviceAccount.create -}}{{ default (include "clearance.apiName" .) .Values.api.serviceAccount.name }}{{- else -}}{{ required "api.serviceAccount.name is required when api.serviceAccount.create is false" .Values.api.serviceAccount.name }}{{- end -}}
{{- end -}}

{{- define "clearance.webSA" -}}
{{- if .Values.web.serviceAccount.create -}}{{ default (include "clearance.webName" .) .Values.web.serviceAccount.name }}{{- else -}}{{ required "web.serviceAccount.name is required when web.serviceAccount.create is false" .Values.web.serviceAccount.name }}{{- end -}}
{{- end -}}

{{- define "clearance.slackSA" -}}
{{- if .Values.slack.serviceAccount.create -}}{{ default (include "clearance.slackName" .) .Values.slack.serviceAccount.name }}{{- else -}}{{ required "slack.serviceAccount.name is required when slack.serviceAccount.create is false" .Values.slack.serviceAccount.name }}{{- end -}}
{{- end -}}
{{/* The service's principal at the core and the api: <namespace>/<service account>. */}}
{{- define "clearance.slackPrincipal" -}}{{ .Release.Namespace }}/{{ include "clearance.slackSA" . }}{{- end -}}
{{/* A principal list with clearance-slack added when it is on: (dict "ctx" $ "list" .Values.delegates) */}}
{{- define "clearance.withSlack" -}}
{{- $l := .list | default list -}}
{{- if .ctx.Values.slack.enabled }}{{ $l = append $l (include "clearance.slackPrincipal" .ctx) }}{{ end -}}
{{- join "," $l -}}
{{- end -}}

{{- define "clearance.slackImage" -}}
{{- $repo := include "clearance.repo" (dict "ctx" . "repo" .Values.slack.image.repository "name" "clearance-slack") -}}
{{- if .Values.slack.image.digest -}}
{{- if not (regexMatch "^sha256:[0-9a-f]{64}$" .Values.slack.image.digest) -}}{{- fail "slack.image.digest is sha256:<64 hex>" -}}{{- end -}}
{{- printf "%s@%s" $repo .Values.slack.image.digest -}}
{{- else -}}
{{- printf "%s:%s" $repo (default (printf "v%s" .Chart.AppVersion) .Values.slack.image.tag) -}}
{{- end -}}
{{- end -}}

{{- define "clearance.image" -}}
{{- $repo := include "clearance.repo" (dict "ctx" . "repo" .Values.image.repository "name" "clearance") -}}
{{- if .Values.image.digest -}}
{{- if not (regexMatch "^sha256:[0-9a-f]{64}$" .Values.image.digest) -}}{{- fail "image.digest is sha256:<64 hex>" -}}{{- end -}}
{{- printf "%s@%s" $repo .Values.image.digest -}}
{{- else -}}
{{- printf "%s:%s" $repo (default (printf "v%s" .Chart.AppVersion) .Values.image.tag) -}}
{{- end -}}
{{- end -}}

{{/* The core's DSN Secret: (list name key) */}}
{{- define "clearance.dbSecretName" -}}
{{- if .Values.database.existingSecret -}}{{ .Values.database.existingSecret }}
{{- else if .Values.cnpg.enabled -}}{{ include "clearance.pgName" . }}-app
{{- else if and .Values.externalSecrets.enabled .Values.externalSecrets.database.dsn.key -}}{{ include "clearance.fullname" . }}-db
{{- else -}}{{ fail "the core needs a database: set database.existingSecret, cnpg.enabled, or externalSecrets.database.dsn" }}
{{- end -}}
{{- end -}}
{{- define "clearance.dbSecretKey" -}}
{{- if or .Values.database.existingSecret (not .Values.cnpg.enabled) -}}{{ .Values.database.key }}{{- else -}}uri{{- end -}}
{{- end -}}

{{/* The api's read-only DSN Secret */}}
{{- define "clearance.readerSecretName" -}}
{{- if .Values.database.reader.existingSecret -}}{{ .Values.database.reader.existingSecret }}
{{- else if and .Values.cnpg.enabled .Values.cnpg.reader.enabled -}}{{ default (printf "%s-reader" (include "clearance.pgName" .)) .Values.cnpg.reader.passwordSecret }}
{{- else -}}{{ include "clearance.dbSecretName" . }}
{{- end -}}
{{- end -}}
{{- define "clearance.readerSecretKey" -}}
{{- if .Values.database.reader.existingSecret -}}{{ .Values.database.reader.key }}
{{- else if and .Values.cnpg.enabled .Values.cnpg.reader.enabled -}}uri
{{- else -}}{{ include "clearance.dbSecretKey" . }}
{{- end -}}
{{- end -}}

{{/* database.auth (C-18). "true" when the pools mint IAM tokens; the default (password) renders what it always has. */}}
{{- define "clearance.dbIAM" -}}
{{- $a := default "password" .Values.database.auth -}}
{{- if not (has $a (list "password" "iam")) -}}{{- fail "database.auth is password or iam" -}}{{- end -}}
{{- if eq $a "iam" -}}true{{- end -}}
{{- end -}}
{{/* Everything iam mode refuses at render time (the core refuses the DSN again at start). */}}
{{- define "clearance.dbGuards" -}}
{{- if include "clearance.dbIAM" . -}}
{{- if .Values.database.existingSecret }}{{ fail "database.auth=iam: database.existingSecret is a stored DSN; iam builds the DSN from database.connection (no secret holds a password)" }}{{ end -}}
{{- if .Values.cnpg.enabled }}{{ fail "database.auth=iam: cnpg.enabled makes a password-bearing DSN Secret; use an IAM-capable database and database.connection" }}{{ end -}}
{{- if .Values.externalSecrets.database.dsn.key }}{{ fail "database.auth=iam: externalSecrets.database.dsn would store a DSN with a password; iam builds the DSN from database.connection" }}{{ end -}}
{{- if .Values.database.reader.existingSecret }}{{ fail "database.auth=iam: database.reader.existingSecret is a stored DSN; set database.connection.readerUser" }}{{ end -}}
{{- $c := .Values.database.connection -}}
{{- if not $c.host }}{{ fail "database.auth=iam needs database.connection.host" }}{{ end -}}
{{- if not $c.name }}{{ fail "database.auth=iam needs database.connection.name" }}{{ end -}}
{{- if not $c.user }}{{ fail "database.auth=iam needs database.connection.user (the core's database role)" }}{{ end -}}
{{- if and .Values.api.enabled (not $c.readerUser) }}{{ fail "database.auth=iam needs database.connection.readerUser (the api's read-only role) while api.enabled" }}{{ end -}}
{{- if not .Values.database.tls.caConfigMap }}{{ fail "database.auth=iam needs database.tls.caConfigMap (a ConfigMap with the database's CA bundle under ca.pem): the CA is pinned, the system trust store is not used" }}{{ end -}}
{{- end -}}
{{- end -}}
{{/* The DSN of a role in iam mode: no password, verify-full. (dict "ctx" . "user" name) */}}
{{- define "clearance.dbDSN" -}}
{{- $c := .ctx.Values.database.connection -}}
{{- printf "postgresql://%s@%s:%v/%s?sslmode=verify-full" (urlquery .user | replace "+" "%20") $c.host $c.port (urlquery $c.name | replace "+" "%20") -}}
{{- end -}}
{{/* The env that selects iam mode, for the core, the api and clearance-slack. */}}
{{- define "clearance.dbAuthEnv" -}}
- {name: CLEARANCE_DB_AUTH, value: "iam"}
- {name: CLEARANCE_DB_IAM_PROVIDER, value: {{ .Values.database.iam.provider | quote }}}
{{- with .Values.database.iam.region }}
- {name: CLEARANCE_DB_IAM_REGION, value: {{ . | quote }}}
{{- end }}
- {name: CLEARANCE_DB_SSL_ROOT_CERT_FILE, value: /etc/clearance/db-ca/ca.pem}
{{- end -}}
{{- define "clearance.dbCAMount" -}}
- name: db-ca
  mountPath: /etc/clearance/db-ca
  readOnly: true
{{- end -}}
{{- define "clearance.dbCAVolume" -}}
- name: db-ca
  configMap:
    name: {{ .Values.database.tls.caConfigMap }}
    items:
      - {key: ca.pem, path: ca.pem}
{{- end -}}

{{- define "clearance.githubAppSecret" -}}
{{- if .Values.githubApp.existingSecret -}}{{ .Values.githubApp.existingSecret }}
{{- else if and .Values.externalSecrets.enabled .Values.externalSecrets.githubApp.privateKey.key -}}{{ include "clearance.fullname" . }}-github-app
{{- else -}}{{ fail "githubApp.enabled needs githubApp.existingSecret or externalSecrets.githubApp" }}
{{- end -}}
{{- end -}}

{{- define "clearance.csv" -}}{{ join "," . }}{{- end -}}

{{/* api.feedReaders as CLEARANCE_API_FEED_READERS: <principal>=<cluster>, comma-separated. */}}
{{- define "clearance.feedReaders" -}}
{{- $out := list -}}
{{- range . -}}
{{- $out = append $out (printf "%s=%s" (required "api.feedReaders[].principal is required" .principal) (required "api.feedReaders[].cluster is required" .cluster)) -}}
{{- end -}}
{{- join "," $out -}}
{{- end -}}

{{/* The port of a metricsListen value, as a decimal number: the value ends in ":<port>" with a numeric port from 1 to 65535. A named
port (":http") passes the binary's address check but cannot be declared as a containerPort or a NetworkPolicy port, so it is
refused here. Called with a dict of v (the value) and name (its path, for messages). */}}
{{- define "clearance.metricsPort" -}}
{{- if not (regexMatch ":[0-9]{1,5}$" .v) }}{{ fail (printf "%s %q must end in a numeric port such as :9102 (a named port cannot be declared on the container or the NetworkPolicy)" .name .v) }}{{ end -}}
{{- $p := regexFind "[0-9]+$" .v | atoi -}}
{{- if or (lt $p 1) (gt $p 65535) }}{{ fail (printf "%s %q: the port must be from 1 to 65535" .name .v) }}{{ end -}}
{{- $p -}}
{{- end -}}

{{/* A duration setting in seconds: h, m and s parts in that order ("1h", "45m", "1h30m"), between min and max seconds. Called with
a dict of v (the value), def (what null or "" mean), name (the value's path, for messages), min and max. Only null and ""
mean the default: any other non-string (a numeric 0 included, which Sprig's default would replace) is refused. Each part has at
most 5 digits, so the sum below cannot wrap in Sprig's unchecked 64-bit arithmetic. */}}
{{- define "clearance.durationSeconds" -}}
{{- $age := .v -}}
{{- if or (kindIs "invalid" $age) (and (kindIs "string" $age) (eq $age "")) }}{{ $age = .def }}{{ end -}}
{{- if not (kindIs "string" $age) }}{{ fail (printf "%s %v must be a string such as 1h, 45m or 1h30m" .name $age) }}{{ end -}}
{{- if not (regexMatch "^([0-9]{1,5}h)?([0-9]{1,5}m)?([0-9]{1,5}s)?$" $age) }}{{ fail (printf "%s %q is not hours, minutes and seconds (up to 5 digits each) such as 1h, 45m or 1h30m" .name $age) }}{{ end -}}
{{- $secs := 0 -}}
{{- range regexFindAll "[0-9]+[hms]" $age -1 -}}
{{- $n := atoi (regexFind "[0-9]+" .) -}}
{{- $unit := regexFind "[hms]" . -}}
{{- if eq $unit "h" }}{{ $secs = add $secs (mul $n 3600) }}{{ else if eq $unit "m" }}{{ $secs = add $secs (mul $n 60) }}{{ else }}{{ $secs = add $secs $n }}{{ end -}}
{{- end -}}
{{- if or (lt $secs (int .min)) (gt $secs (int .max)) }}{{ fail (printf "%s %q must be from %d to %d seconds" .name $age (int .min) (int .max)) }}{{ end -}}
{{- $secs -}}
{{- end -}}

{{/* A duration of one unit (90s, 15m, 50h) in seconds, for a PromQL comparison and a comparison with another duration. (dict "v" value "name" "path.of.value") */}}
{{- define "clearance.alertSeconds" -}}
{{- $d := toString .v -}}
{{- if not (regexMatch "^[0-9]{1,6}[hms]$" $d) }}{{ fail (printf "%s %q is not a duration of one unit: write it in a single unit, such as 90m rather than 1h30m (or 90s, 50h)" .name $d) }}{{ end -}}
{{- $n := atoi (regexFind "^[0-9]+" $d) -}}
{{- if eq $n 0 }}{{ fail (printf "%s %q must be above zero" .name $d) }}{{ end -}}
{{- if hasSuffix "h" $d }}{{ mul $n 3600 }}{{ else if hasSuffix "m" $d }}{{ mul $n 60 }}{{ else }}{{ $n }}{{ end -}}
{{- end -}}

{{/* auth.workload.maxTokenAge in seconds: above 0 and up to 24h; empty is the core's default, 1h. The longest token lifetime the core
accepts with jwks. */}}
{{- define "clearance.workloadMaxAgeSeconds" -}}
{{- include "clearance.durationSeconds" (dict "v" .Values.auth.workload.maxTokenAge "def" "1h" "name" "auth.workload.maxTokenAge" "min" 1 "max" 86400) -}}
{{- end -}}

{{/* A setting of the signing key cache is set (neither null nor ""). */}}
{{- define "clearance.workloadSet" -}}
{{- if not (or (kindIs "invalid" .) (and (kindIs "string" .) (eq . ""))) }}true{{ end -}}
{{- end -}}

{{/* The key settings of one signing key set (people's OIDC, GitHub Actions, another cluster): called with a dict of path (the
values' name, for messages), on (the set is configured: bool), refresh and stale (the values). Refused when the set is not
configured but a setting is; otherwise checked like auth.workload.keyRefresh and keyMaxStale: type, size, bounds (refresh 1m
to 1h, default 5m; stale refresh to 24h, default 1h), stale not below refresh. Prints nothing. */}}
{{- define "clearance.keySetPolicy" -}}
{{- if not .on -}}
{{- if or (include "clearance.workloadSet" .refresh) (include "clearance.workloadSet" .stale) }}{{ fail (printf "%s.keyRefresh and %s.keyMaxStale need %s" .path .path .need) }}{{ end -}}
{{- else -}}
{{- $r := int (include "clearance.durationSeconds" (dict "v" .refresh "def" "5m" "name" (printf "%s.keyRefresh" .path) "min" 60 "max" 3600)) -}}
{{- $s := int (include "clearance.durationSeconds" (dict "v" .stale "def" "1h" "name" (printf "%s.keyMaxStale" .path) "min" 60 "max" 86400)) -}}
{{- if lt $s $r }}{{ fail (printf "%s.keyMaxStale (%d s) is shorter than %s.keyRefresh (%d s): the keys would expire before they are fetched again" .path $s .path $r) }}{{ end -}}
{{- end -}}
{{- end -}}

{{/* auth.workload.mode: tokenreview (default) or jwks, checked once for every use. jwks needs the pinned issuer; the issuer and
the age mean nothing without it, so they are refused then rather than ignored. */}}
{{- define "clearance.workloadMode" -}}
{{- $w := .Values.auth.workload -}}
{{- $mode := $w.mode | default "tokenreview" -}}
{{- if not (has $mode (list "tokenreview" "jwks")) }}{{ fail (printf "auth.workload.mode is tokenreview or jwks, not %q" $mode) }}{{ end -}}
{{- if eq $mode "jwks" -}}
{{- $secs := int (include "clearance.workloadMaxAgeSeconds" .) -}}
{{- /* The chart's own callers (grc, slack, extauthz) project tokens of 3600 s: a lower limit would refuse them. */ -}}
{{- if and (lt $secs 3600) (or .Values.grc.enabled .Values.slack.enabled .Values.extauthz.enabled .Values.otelExport.enabled) }}{{ fail (printf "auth.workload.maxTokenAge %q is below 1h, the lifetime of the tokens grc, slack and extauthz project to the core and otelExport to the api; raise it to at least 1h or turn those off" $w.maxTokenAge) }}{{ end -}}
{{- /* The signing key cache: refreshed every keyRefresh (1m to 1h, default 5m), trusted at most keyMaxStale (keyRefresh to 24h, default 1h) after the last fetch. */ -}}
{{- $refresh := int (include "clearance.durationSeconds" (dict "v" $w.keyRefresh "def" "5m" "name" "auth.workload.keyRefresh" "min" 60 "max" 3600)) -}}
{{- $stale := int (include "clearance.durationSeconds" (dict "v" $w.keyMaxStale "def" "1h" "name" "auth.workload.keyMaxStale" "min" 60 "max" 86400)) -}}
{{- if lt $stale $refresh }}{{ fail (printf "auth.workload.keyMaxStale (%d s) is shorter than auth.workload.keyRefresh (%d s): the keys would expire before they are fetched again" $stale $refresh) }}{{ end -}}
{{- if not (hasPrefix "https://" ($w.issuer | default "")) }}{{ fail "auth.workload.issuer is required with auth.workload.mode=jwks and must be an https URL: this cluster's service-account issuer, exactly as its tokens carry it (kubectl get --raw /.well-known/openid-configuration)" }}{{ end -}}
{{- else if or $w.issuer (include "clearance.workloadSet" $w.maxTokenAge) (include "clearance.workloadSet" $w.keyRefresh) (include "clearance.workloadSet" $w.keyMaxStale) }}{{ fail "auth.workload.issuer, maxTokenAge, keyRefresh and keyMaxStale need auth.workload.mode=jwks" }}{{ end -}}
{{- $mode -}}
{{- end -}}

{{/* "true" when the chart binds the core's and the api's service accounts to system:auth-delegator (a ClusterRoleBinding):
auth.workload.authDelegator unset (null) is true with tokenreview and false with jwks, which verifies callers' tokens locally and
needs no cluster-scoped object; an explicit true with jwks is refused so the grant cannot be left behind. */}}
{{- define "clearance.authDelegator" -}}
{{- $v := .Values.auth.workload.authDelegator -}}
{{- if eq (include "clearance.workloadMode" .) "jwks" -}}
{{- if and (kindIs "bool" $v) $v }}{{ fail "auth.workload.authDelegator=true with auth.workload.mode=jwks: jwks needs no ClusterRoleBinding; leave auth.workload.authDelegator unset or false" }}{{ end -}}
{{- else if or (kindIs "invalid" $v) $v -}}true
{{- end -}}
{{- end -}}

{{/* env entries shared by the core and the api: identity, Backstage, definitions. Empty values are omitted. */}}
{{- define "clearance.sharedEnv" -}}
- name: CLEARANCE_LISTEN
  value: {{ if include "clearance.plainOff" . }}"off"{{ else }}":8080"{{ end }}
- name: CLEARANCE_AUDIENCE
  value: {{ .Values.auth.workload.audience | quote }}
{{- if eq (include "clearance.workloadMode" .) "jwks" }}
- name: CLEARANCE_WORKLOAD_AUTH
  value: "jwks"
- name: CLEARANCE_WORKLOAD_ISSUER
  value: {{ .Values.auth.workload.issuer | quote }}
{{- with .Values.auth.workload.maxTokenAge }}
- name: CLEARANCE_WORKLOAD_MAX_TOKEN_AGE
  value: {{ . | quote }}
{{- end }}
{{- with .Values.auth.workload.keyRefresh }}
- name: CLEARANCE_WORKLOAD_KEY_REFRESH
  value: {{ . | quote }}
{{- end }}
{{- with .Values.auth.workload.keyMaxStale }}
- name: CLEARANCE_WORKLOAD_KEY_MAX_STALE
  value: {{ . | quote }}
{{- end }}
{{- end }}
{{- $delegates := include "clearance.withSlack" (dict "ctx" $ "list" .Values.delegates) }}
{{- if $delegates }}
- name: CLEARANCE_DELEGATES
  value: {{ $delegates | quote }}
{{- end }}
{{- with .Values.admins }}
- name: CLEARANCE_ADMINS
  value: {{ include "clearance.csv" . | quote }}
{{- end }}
{{- with .Values.policy.bundles }}
- name: CLEARANCE_BUNDLES
  value: {{ include "clearance.bundleFiles" $ | quote }}
{{- end }}
{{- with .Values.policy.sources }}
- name: CLEARANCE_BUNDLE_SOURCES
  value: {{ include "clearance.bundleSources" $ | quote }}
{{- end }}
{{- with .Values.policy.sourceWait }}
- name: CLEARANCE_BUNDLE_SOURCE_WAIT
  value: {{ . | quote }}
{{- end }}
{{- range $k, $env := dict "lowerNames" "CLEARANCE_ENV_LOWER_NAMES" "lowerPrefixes" "CLEARANCE_ENV_LOWER_PREFIXES" "lowerProjectSuffixes" "CLEARANCE_ENV_LOWER_PROJECT_SUFFIXES" "upperRepoPrefixes" "CLEARANCE_ENV_UPPER_REPO_PREFIXES" }}
{{- with index $.Values.policy.environments $k }}
- name: {{ $env }}
  value: {{ include "clearance.csv" . | quote }}
{{- end }}
{{- end }}
{{- /* In the order of the variables before some settings moved from vocabulary to gate. */}}
{{- $g := .Values.gate }}
{{- $v := .Values.vocabulary }}
{{- range $e := list (list $g "ownerFallback" "CLEARANCE_GATE_OWNER_FALLBACK") (list $v "onBehalfOfHeader" "CLEARANCE_ON_BEHALF_OF_HEADER") (list $v "runIdentityNamespace" "CLEARANCE_RUN_IDENTITY_NAMESPACE") (list $v "trailerPrefix" "CLEARANCE_TRAILER_PREFIX") (list $v "v0Provider" "CLEARANCE_V0_PROVIDER") }}
{{- with index (index $e 0) (index $e 1) }}
- name: {{ index $e 2 }}
  value: {{ . | quote }}
{{- end }}
{{- end }}
{{- /* vocabulary.aiCoauthors: unset (null) keeps the core's default matchers; a list, even an empty one, is set
     (empty: "none", the check is off). */}}
{{- if kindIs "slice" .Values.vocabulary.aiCoauthors }}
- name: CLEARANCE_AI_COAUTHORS
  value: {{ (empty .Values.vocabulary.aiCoauthors | ternary "none" (include "clearance.csv" .Values.vocabulary.aiCoauthors)) | quote }}
{{- end }}
{{- with .Values.gate.approverAliases }}
- name: CLEARANCE_APPROVER_ALIASES
  value: {{ join ";" . | quote }}
{{- end }}
{{- range $e := list (list $g "automationIssuers" "CLEARANCE_AUTOMATION_ISSUERS") (list $g "automationSubjects" "CLEARANCE_AUTOMATION_SUBJECTS") (list $v "baselineDenyFields" "CLEARANCE_BASELINE_DENY_FIELDS") (list $v "baselineDenyPaths" "CLEARANCE_BASELINE_DENY_PATHS") (list $g "outsideGroups" "CLEARANCE_GATE_OUTSIDE_GROUPS") (list $g "releaseStamps" "CLEARANCE_GATE_RELEASE_STAMPS") (list $v "monitoringProtectionOps" "CLEARANCE_MONITORING_PROTECTION_OPS") }}
{{- with index (index $e 0) (index $e 1) }}
- name: {{ index $e 2 }}
  value: {{ include "clearance.csv" . | quote }}
{{- end }}
{{- end }}
{{- with .Values.gate.runtimeImagesExtra }}
- name: RUNTIME_IMAGES_EXTRA
  value: {{ include "clearance.csv" . | quote }}
{{- end }}
{{- /* N-7 (docs/product-domain.md): the product domain, required (clearance.productDomain refuses a render without one). */}}
- name: CLEARANCE_PRODUCT_DOMAIN
  value: {{ include "clearance.productDomain" . | quote }}
{{- with .Values.gate.trustedRegistries }}
- name: CLEARANCE_TRUSTED_REGISTRIES
  value: {{ include "clearance.csv" . | quote }}
{{- end }}
{{- if eq (int .Values.gate.unknownClusterScopedTier) 3 }}
- name: CLEARANCE_UNKNOWN_CLUSTER_TIER
  value: "3"
{{- end }}
{{- with .Values.gate.protectedEnvironments }}
- name: CLEARANCE_PROTECTED_ENVIRONMENTS
  value: {{ include "clearance.csv" . | quote }}
{{- end }}
{{- with .Values.gate.breakglassMaxTTL }}
- name: CLEARANCE_BREAKGLASS_MAX_TTL
  value: {{ . | quote }}
{{- end }}
{{- with .Values.gate.freshAuthTier2 }}
- name: CLEARANCE_FRESH_AUTH_TIER2
  value: {{ . | quote }}
{{- end }}
{{- with .Values.gate.freshAuthTier3Breakglass }}
- name: CLEARANCE_FRESH_AUTH_TIER3_BREAKGLASS
  value: {{ . | quote }}
{{- end }}
{{- with .Values.gate.freshAuthDelegates }}
- name: CLEARANCE_FRESH_AUTH_DELEGATES
  value: {{ . | quote }}
{{- end }}
{{- with .Values.gate.freshAuthTokenTime }}
- name: CLEARANCE_FRESH_AUTH_TOKEN_TIME
  value: {{ . | quote }}
{{- end }}
{{- with .Values.gate.delegatePersonAllowed }}
- name: CLEARANCE_DELEGATE_PERSON_ALLOWED
  value: {{ include "clearance.csv" . | quote }}
{{- end }}
{{- with .Values.gate.viasExtra }}
- name: CLEARANCE_VIAS_EXTRA
  value: {{ include "clearance.csv" . | quote }}
{{- end }}
{{- with .Values.gate.unboundTree }}
- name: CLEARANCE_GATE_UNBOUND_TREE
  value: {{ . | quote }}
{{- end }}
{{- with .Values.gate.verifierAppBinding }}
- name: CLEARANCE_VERIFIER_APP_BINDING
  value: {{ . | quote }}
{{- end }}
{{- if .Values.agentDefinitions.configMap }}
- name: CLEARANCE_AGENTS_DIR
  value: /etc/clearance/agents
{{- end }}
{{- if or .Values.oidc.issuer .Values.oidc.audience }}
- name: CLEARANCE_OIDC_ISSUER
  value: {{ required "oidc.issuer is set together with oidc.audience" .Values.oidc.issuer | quote }}
- name: CLEARANCE_OIDC_AUDIENCE
  value: {{ required "oidc.audience is set together with oidc.issuer" .Values.oidc.audience | quote }}
- name: CLEARANCE_OIDC_ALLOWED_USERS
  value: {{ required "oidc.allowedUsers is required with an issuer (an issuer that federates GitHub signs in anyone)" (include "clearance.csv" .Values.oidc.allowedUsers) | quote }}
{{- with .Values.oidc.jwksURL }}
- name: CLEARANCE_OIDC_JWKS_URL
  value: {{ . | quote }}
{{- end }}
{{- with .Values.oidc.userClaim }}
- name: CLEARANCE_OIDC_USER_CLAIM
  value: {{ . | quote }}
{{- end }}
{{- end }}
{{- if .Values.oidc.caConfigMap }}
- name: CLEARANCE_OIDC_CA_FILE
  value: {{ include "clearance.oidcCAFile" . | quote }}
{{- end }}
{{- $_ := include "clearance.keySetPolicy" (dict "path" "oidc" "on" .Values.oidc.issuer "need" "oidc.issuer" "refresh" .Values.oidc.keyRefresh "stale" .Values.oidc.keyMaxStale) }}
{{- with .Values.oidc.keyRefresh }}
- name: CLEARANCE_OIDC_KEY_REFRESH
  value: {{ . | quote }}
{{- end }}
{{- with .Values.oidc.keyMaxStale }}
- name: CLEARANCE_OIDC_KEY_MAX_STALE
  value: {{ . | quote }}
{{- end }}
{{- if .Values.foreignCluster.issuer }}
- name: CLEARANCE_FOREIGN_ISSUER
  value: {{ .Values.foreignCluster.issuer | quote }}
- name: CLEARANCE_FOREIGN_CLUSTER
  value: {{ required "foreignCluster.cluster is required with foreignCluster.issuer" .Values.foreignCluster.cluster | quote }}
- name: CLEARANCE_FOREIGN_SERVICE_ACCOUNTS
  value: {{ required "foreignCluster.serviceAccounts is required with foreignCluster.issuer" (include "clearance.csv" .Values.foreignCluster.serviceAccounts) | quote }}
{{- with .Values.foreignCluster.jwksURL }}
- name: CLEARANCE_FOREIGN_JWKS_URL
  value: {{ . | quote }}
{{- end }}
{{- end }}
{{- $_ := include "clearance.keySetPolicy" (dict "path" "foreignCluster" "on" .Values.foreignCluster.issuer "need" "foreignCluster.issuer" "refresh" .Values.foreignCluster.keyRefresh "stale" .Values.foreignCluster.keyMaxStale) }}
{{- with .Values.foreignCluster.keyRefresh }}
- name: CLEARANCE_FOREIGN_KEY_REFRESH
  value: {{ . | quote }}
{{- end }}
{{- with .Values.foreignCluster.keyMaxStale }}
- name: CLEARANCE_FOREIGN_KEY_MAX_STALE
  value: {{ . | quote }}
{{- end }}
{{- with .Values.foreignClusters }}
{{- range $i, $c := . }}
{{- if not $c.cluster }}{{ fail (printf "foreignClusters[%d].cluster is required" $i) }}{{ end }}
{{- if not $c.issuer }}{{ fail (printf "foreignClusters[%d].issuer is required" $i) }}{{ end }}
{{- if not (hasPrefix "https://" $c.issuer) }}{{ fail (printf "foreignClusters[%d].issuer must be an https URL" $i) }}{{ end }}
{{- if not $c.serviceAccounts }}{{ fail (printf "foreignClusters[%d].serviceAccounts is required" $i) }}{{ end }}
{{- $_ := include "clearance.keySetPolicy" (dict "path" (printf "foreignClusters[%d]" $i) "on" true "need" "" "refresh" $c.keyRefresh "stale" $c.keyMaxStale) }}
{{- end }}
- name: CLEARANCE_FOREIGN_CLUSTERS
  value: {{ toJson . | quote }}
{{- end }}
{{- with .Values.githubActions.audience }}
- name: CLEARANCE_GITHUB_OIDC_AUDIENCE
  value: {{ . | quote }}
{{- end }}
{{- $_ := include "clearance.keySetPolicy" (dict "path" "githubActions" "on" .Values.githubActions.audience "need" "githubActions.audience" "refresh" .Values.githubActions.keyRefresh "stale" .Values.githubActions.keyMaxStale) }}
{{- with .Values.githubActions.keyRefresh }}
- name: CLEARANCE_GITHUB_OIDC_KEY_REFRESH
  value: {{ . | quote }}
{{- end }}
{{- with .Values.githubActions.keyMaxStale }}
- name: CLEARANCE_GITHUB_OIDC_KEY_MAX_STALE
  value: {{ . | quote }}
{{- end }}
{{- with .Values.githubActions.allowed }}
- name: CLEARANCE_GITHUB_OIDC_ALLOWED
  value: {{ include "clearance.csv" . | quote }}
{{- end }}
{{- with .Values.ciIssuers }}
{{- range $i, $c := . }}
{{- if not $c.name }}{{ fail (printf "ciIssuers[%d].name is required" $i) }}{{ end }}
{{- if not $c.issuer }}{{ fail (printf "ciIssuers[%d].issuer is required" $i) }}{{ end }}
{{- if not (hasPrefix "https://" $c.issuer) }}{{ fail (printf "ciIssuers[%d].issuer must be an https URL" $i) }}{{ end }}
{{- if not $c.audience }}{{ fail (printf "ciIssuers[%d].audience is required" $i) }}{{ end }}
{{- if not $c.allowed }}{{ fail (printf "ciIssuers[%d].allowed is required: an issuer signs a token for every project on its host" $i) }}{{ end }}
{{- $_ := include "clearance.keySetPolicy" (dict "path" (printf "ciIssuers[%d]" $i) "on" true "need" "" "refresh" $c.keyRefresh "stale" $c.keyMaxStale) }}
{{- end }}
- name: CLEARANCE_CI_ISSUERS
  value: {{ toJson . | quote }}
{{- end }}
{{- with .Values.directory.kind }}
- name: CLEARANCE_DIRECTORY_KIND
  value: {{ . | quote }}
{{- end }}
{{- if include "clearance.backstageDeprecated" . }}
# DEPRECATED (D-backstage-values): backstage.url and backstage.tokenAudience; use directory.backstage.url and directory.backstage.tokenAudience
{{- end }}
{{- $bs := include "clearance.backstage" . | fromYaml }}
{{- if and $bs.url $bs.neutral }}
- name: CLEARANCE_DIRECTORY_URL
  value: {{ $bs.url | quote }}
- name: CLEARANCE_DIRECTORY_TOKEN_FILE
  value: {{ $bs.tokenFile | quote }}
{{- if $bs.project }}
- name: CLEARANCE_DIRECTORY_TOKEN_AUDIENCE
  value: {{ $bs.tokenAudience | quote }}
{{- end }}
{{- else if $bs.url }}
- name: BACKSTAGE_URL
  value: {{ $bs.url | quote }}
- name: BACKSTAGE_TOKEN_FILE
  value: /var/run/clearance/backstage-token
{{- end }}
{{- if include "clearance.directoryOn" . }}
- name: CLEARANCE_DIRECTORY_FILE
  value: /etc/clearance/directory/directory.yaml
{{- with .Values.directory.pollSeconds }}
- name: CLEARANCE_DIRECTORY_POLL_SECONDS
  value: {{ . | quote }}
{{- end }}
{{- end }}
{{- end -}}

{{/* The backstage kind of group directory (SEP-3), as YAML: url, tokenFile, tokenAudience, project (a service-account
     token is projected for it) and neutral (the CLEARANCE_DIRECTORY_* env is rendered: directory.kind or a
     directory.backstage value is set). Each directory.backstage value wins over its deprecated alias under backstage; with
     only the aliases set, the render is the one before directory.backstage existed (BACKSTAGE_URL, BACKSTAGE_TOKEN_FILE).
     It also checks directory.kind against the settings. */}}
{{- define "clearance.backstage" -}}
{{- $d := .Values.directory | default dict -}}
{{- $n := $d.backstage | default dict -}}
{{- $old := .Values.backstage | default dict -}}
{{- $url := $n.url | default $old.url -}}
{{- $kind := $d.kind | default "" -}}
{{- $file := or $d.groups $d.apps $d.existingConfigMap -}}
{{- if not (has $kind (list "" "backstage" "file")) }}{{ fail (printf "directory.kind is %q: backstage, file or empty" $kind) }}{{ end -}}
{{- if and (eq $kind "backstage") (not $url) }}{{ fail "directory.kind is backstage: set directory.backstage.url" }}{{ end -}}
{{- if and (eq $kind "file") (not $file) }}{{ fail "directory.kind is file: set directory.groups/apps or directory.existingConfigMap" }}{{ end -}}
{{- $neutral := or $kind $n.url $n.tokenFile $n.tokenAudience -}}
{{- $tokenFile := $n.tokenFile | default "/var/run/clearance/backstage-token" -}}
url: {{ $url | quote }}
tokenFile: {{ $tokenFile | quote }}
tokenAudience: {{ $n.tokenAudience | default $old.tokenAudience | quote }}
tokenExpirationSeconds: {{ int ($n.tokenExpirationSeconds | default $old.tokenExpirationSeconds | default 3600) }}
project: {{ if and $url (not $n.tokenFile) }}true{{ else }}false{{ end }}
neutral: {{ if $neutral }}true{{ else }}false{{ end }}
{{- end -}}

{{/* Non-empty when any deprecated backstage.* value is set: the url, or a token setting that is not the chart's default. */}}
{{- define "clearance.backstageDeprecated" -}}
{{- $old := .Values.backstage | default dict -}}
{{- if or $old.url (ne ($old.tokenAudience | default "backstage") "backstage") (ne (int ($old.tokenExpirationSeconds | default 3600)) 3600) -}}true{{- end -}}
{{- end -}}

{{/* The file group directory: on when directory.groups, directory.apps or directory.existingConfigMap is set. It replaces
     Backstage, so both is a render error (the core refuses to start with both). */}}
{{- define "clearance.directoryOn" -}}
{{- $d := .Values.directory | default dict -}}
{{- $bs := include "clearance.backstage" . | fromYaml -}}
{{- if or $d.groups $d.apps $d.existingConfigMap -}}
{{- if $bs.url }}{{ fail "directory and backstage.url are both set: name one group directory" }}{{ end -}}
{{- if and $d.existingConfigMap (or $d.groups $d.apps) }}{{ fail "directory.existingConfigMap and directory.groups/apps are both set: name one source" }}{{ end -}}
true
{{- end -}}
{{- end -}}

{{- define "clearance.directoryConfigMap" -}}
{{- .Values.directory.existingConfigMap | default (printf "%s-directory" (include "clearance.fullname" .)) -}}
{{- end -}}

{{/* CLEARANCE_BUNDLES: each bundle's file, mounted from its ConfigMap */}}
{{- define "clearance.bundleFiles" -}}
{{- $out := list -}}
{{- range .Values.policy.bundles -}}
{{- if not (regexMatch "^[a-z0-9][a-z0-9-]{0,40}$" (.name | default "")) }}{{ fail (printf "policy.bundles: name %q must be [a-z0-9-], at most 41 characters" .name) }}{{ end -}}
{{- $_ := required (printf "policy.bundles: %s needs a configMap" .name) .configMap -}}
{{- $out = append $out (printf "/etc/clearance/bundles/%s/%s" .name (.key | default "bundle.json")) -}}
{{- end -}}
{{- join "," $out -}}
{{- end -}}

{{/* CLEARANCE_BUNDLE_SOURCES as JSON: a url (with this pod's projected token when sendToken) or a ConfigMap file */}}
{{- define "clearance.bundleSources" -}}
{{- $out := dict -}}
{{- range $name, $s := .Values.policy.sources -}}
{{- if not (regexMatch "^[a-z0-9][a-z0-9-]{0,40}$" $name) }}{{ fail (printf "policy.sources: name %q must be [a-z0-9-], at most 41 characters" $name) }}{{ end -}}
{{- if and $s.url $s.configMap }}{{ fail (printf "policy.sources.%s: url or configMap, not both" $name) }}{{ end -}}
{{- if $s.url -}}
{{- if $s.sendToken -}}
{{- $_ := set $out $name (dict "url" $s.url "tokenFile" (printf "/var/run/clearance/sources/%s" $name)) -}}
{{- else -}}
{{- $_ := set $out $name (dict "url" $s.url) -}}
{{- end -}}
{{- else if $s.configMap -}}
{{- $_ := set $out $name (dict "file" (printf "/etc/clearance/sources/%s/%s" $name ($s.key | default "contract.json"))) -}}
{{- else -}}
{{- fail (printf "policy.sources.%s: give a url or a configMap" $name) -}}
{{- end -}}
{{- end -}}
{{- toJson $out -}}
{{- end -}}

{{- define "clearance.sourceTokens" -}}
{{- range $name, $s := .Values.policy.sources }}{{ if and $s.url $s.sendToken }}{{ $name }} {{ end }}{{ end -}}
{{- end -}}

{{/* volumes shared by the core and the api */}}
{{- define "clearance.sharedVolumes" -}}
{{- range .Values.policy.bundles }}
- name: bundle-{{ .name }}
  configMap:
    name: {{ .configMap }}
{{- end }}
{{- range $name, $s := .Values.policy.sources }}
{{- if $s.configMap }}
- name: source-{{ $name }}
  configMap:
    name: {{ $s.configMap }}
{{- end }}
{{- end }}
{{- if include "clearance.sourceTokens" . }}
- name: source-tokens
  projected:
    sources:
      {{- range $name, $s := .Values.policy.sources }}
      {{- if and $s.url $s.sendToken }}
      - serviceAccountToken:
          path: {{ $name }}
          {{- with $s.tokenAudience }}
          audience: {{ . | quote }}
          {{- end }}
          expirationSeconds: {{ $s.tokenExpirationSeconds | default 3600 }}
      {{- end }}
      {{- end }}
{{- end }}
{{- $bs := include "clearance.backstage" . | fromYaml }}
{{- if $bs.project }}
- name: backstage-token
  projected:
    sources:
      - serviceAccountToken:
          path: backstage-token
          audience: {{ $bs.tokenAudience | quote }}
          expirationSeconds: {{ $bs.tokenExpirationSeconds }}
{{- end }}
{{- if include "clearance.directoryOn" . }}
- name: directory
  configMap:
    name: {{ include "clearance.directoryConfigMap" . }}
{{- end }}
{{- if .Values.agentDefinitions.configMap }}
- name: agents
  configMap:
    name: {{ .Values.agentDefinitions.configMap }}
{{- end }}
{{- end -}}
{{- define "clearance.sharedMounts" -}}
{{- range .Values.policy.bundles }}
- name: bundle-{{ .name }}
  mountPath: /etc/clearance/bundles/{{ .name }}
  readOnly: true
{{- end }}
{{- range $name, $s := .Values.policy.sources }}
{{- if $s.configMap }}
- name: source-{{ $name }}
  mountPath: /etc/clearance/sources/{{ $name }}
  readOnly: true
{{- end }}
{{- end }}
{{- if include "clearance.sourceTokens" . }}
- name: source-tokens
  mountPath: /var/run/clearance/sources
  readOnly: true
{{- end }}
{{- if (include "clearance.backstage" . | fromYaml).project }}
- name: backstage-token
  mountPath: /var/run/clearance
  readOnly: true
{{- end }}
{{- if include "clearance.directoryOn" . }}
- name: directory
  mountPath: /etc/clearance/directory
  readOnly: true
{{- end }}
{{- if .Values.agentDefinitions.configMap }}
- name: agents
  mountPath: /etc/clearance/agents
  readOnly: true
{{- end }}
{{- end -}}

{{- /* podSecurity.ids: "fixed" (the default) pins uid and gid 65532; "platform" omits runAsUser, runAsGroup and fsGroup so the platform (OpenShift's restricted-v2 SCC)
       assigns them from the namespace's range. Everything else in the contexts is the same in both modes. Renders "true" for fixed, nothing for platform. */}}
{{- define "clearance.fixedIDs" -}}
{{- $m := (.Values.podSecurity | default dict).ids | default "fixed" -}}
{{- if not (has $m (list "fixed" "platform")) }}{{ fail (printf "podSecurity.ids must be fixed or platform, got %q" $m) }}{{ end -}}
{{- if eq $m "fixed" }}true{{ end -}}
{{- end -}}

{{- define "clearance.podSecurityContext" -}}
runAsNonRoot: true
{{- if include "clearance.fixedIDs" . }}
runAsUser: 65532
runAsGroup: 65532
fsGroup: 65532
{{- end }}
seccompProfile:
  type: RuntimeDefault
{{- end -}}
{{- define "clearance.securityContext" -}}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: true
privileged: false
runAsNonRoot: true
{{- if include "clearance.fixedIDs" . }}
runAsUser: 65532
runAsGroup: 65532
{{- end }}
capabilities:
  drop: ["ALL"]
seccompProfile:
  type: RuntimeDefault
{{- end -}}

{{- define "clearance.probes" -}}
{{- /* (dict "startupSeconds" n "tlsOnly" bool): with the plain listener gone the kubelet probes the https port (it does not verify the certificate) */}}
{{- $port := "http" }}{{ if .tlsOnly }}{{ $port = "https, scheme: HTTPS" }}{{ end -}}
startupProbe:
  httpGet: {path: /healthz, port: {{ $port }}}
  periodSeconds: 5
  failureThreshold: {{ max 1 (div .startupSeconds 5) }}
livenessProbe:
  httpGet: {path: /healthz, port: {{ $port }}}
  periodSeconds: 10
  timeoutSeconds: 3
  failureThreshold: 3
readinessProbe:
  httpGet: {path: /readyz, port: {{ $port }}}
  periodSeconds: 5
  timeoutSeconds: 3
  failureThreshold: 3
{{- end -}}

{{/* clearance-grc (P-4): its service account and principal at the core and the api, and its image. */}}
{{- define "clearance.grcSA" -}}
{{- if .Values.grc.serviceAccount.create -}}{{ default (include "clearance.grcName" .) .Values.grc.serviceAccount.name }}{{- else -}}{{ required "grc.serviceAccount.name is required when grc.serviceAccount.create is false" .Values.grc.serviceAccount.name }}{{- end -}}
{{- end -}}
{{- define "clearance.grcPrincipal" -}}{{ .Release.Namespace }}/{{ include "clearance.grcSA" . }}{{- end -}}
{{/* A principal list with clearance-grc added when it is on: (dict "ctx" $ "list" .Values.api.notifiers) */}}
{{- define "clearance.withGRC" -}}
{{- $l := .list | default list -}}
{{- if .ctx.Values.grc.enabled }}{{ $l = append $l (include "clearance.grcPrincipal" .ctx) }}{{ end -}}
{{- join "," $l -}}
{{- end -}}
{{- define "clearance.grcImage" -}}
{{- $repo := include "clearance.repo" (dict "ctx" . "repo" .Values.grc.image.repository "name" "clearance-grc") -}}
{{- if .Values.grc.image.digest -}}
{{- if not (regexMatch "^sha256:[0-9a-f]{64}$" .Values.grc.image.digest) -}}{{- fail "grc.image.digest is sha256:<64 hex>" -}}{{- end -}}
{{- printf "%s@%s" $repo .Values.grc.image.digest -}}
{{- else -}}
{{- printf "%s:%s" $repo (default (printf "v%s" .Chart.AppVersion) .Values.grc.image.tag) -}}
{{- end -}}
{{- end -}}

{{/*
GOMEMLIMIT for a Go container: the soft limit the runtime holds its heap under, so the garbage collector works harder
as the heap nears the container's memory limit instead of waiting for the kernel to OOM-kill the pod. Called with
{ctx: $, resources: <the component's resources>, override: <the component's goMemLimit>}. Renders a list item, or nothing.
- override "off": nothing (the runtime's default, no soft limit).
- override any other text: that value, as given (a Go size: 200MiB, 1GiB, or bytes).
- no override, goMemLimit.enabled: goMemLimit.percent of resources.limits.memory (a whole number with Ki/Mi/Gi/Ti,
  K/M/G/T or no suffix), in bytes. With no memory limit, or one in another form, nothing: GOMEMLIMIT is never guessed.
A GOMEMLIMIT in the component's extraEnv (passed as extraEnv) wins: nothing is rendered here, so the container's env list
names it once. An env list that names a variable twice is refused (clearance.uniqueEnv): Kubernetes and Argo CD patch a
container's env by name, and a repeated name breaks that patch.
*/}}
{{- define "clearance.goMemLimitEnv" -}}
{{- $val := "" -}}
{{- $own := false -}}
{{- range (.extraEnv | default list) -}}{{- if eq (toString .name) "GOMEMLIMIT" -}}{{- $own = true -}}{{- end -}}{{- end -}}
{{- if $own -}}
{{- else if .override -}}
{{- if ne (toString .override) "off" -}}{{- $val = toString .override -}}{{- end -}}
{{- else if .ctx.Values.goMemLimit.enabled -}}
{{- $raw := dig "limits" "memory" "" (.resources | default dict) -}}
{{- /* A bare number from a values file decodes as float64 (268435456 would print as 2.68435456e+08): an integral one is written out in full. */ -}}
{{- $lim := toString $raw -}}
{{- if and (kindIs "float64" $raw) (eq $raw (floor $raw)) -}}{{- $lim = printf "%.0f" $raw -}}{{- end -}}
{{- if regexMatch "^[0-9]+(Ki|Mi|Gi|Ti|K|M|G|T)?$" $lim -}}
{{- $n := int64 (regexFind "^[0-9]+" $lim) -}}
{{- $unit := regexFind "[A-Za-z]+$" $lim -}}
{{- $mult := dict "" 1 "K" 1000 "M" 1000000 "G" 1000000000 "T" 1000000000000 "Ki" 1024 "Mi" 1048576 "Gi" 1073741824 "Ti" 1099511627776 -}}
{{- $pct := int64 .ctx.Values.goMemLimit.percent -}}
{{- $bytes := div (mul (mul $n (int64 (get $mult $unit))) $pct) 100 -}}
{{- if gt $bytes 0 -}}{{- $val = toString $bytes -}}{{- end -}}
{{- end -}}
{{- end -}}
{{- if $val -}}
- name: GOMEMLIMIT
  value: {{ $val | quote }}
{{- end -}}
{{- end -}}
{{/*
A container's rendered env list, refused if it names one variable twice. Called with {component, env: <the YAML list>};
renders the list unchanged. Env entries merge by name in a strategic-merge patch (kubectl apply, Argo CD's server-side
dry run), so a repeated name fails there with "order in patch list ... doesn't match $setElementOrder list", and which of
the two the container sees is not something to rely on. A value set twice is a values mistake: set it in one place.
*/}}
{{- define "clearance.uniqueEnv" -}}
{{- $seen := dict -}}
{{- range (fromYamlArray .env) -}}
{{- if not (kindIs "map" .) -}}{{- fail (printf "%s env: the rendered env list is not a list of entries: %v" $.component .) -}}{{- end -}}
{{- if hasKey $seen (toString .name) -}}{{- fail (printf "%s env: %s is set twice (a chart default and extraEnv, or two settings); set it in one place" $.component .name) -}}{{- end -}}
{{- $_ := set $seen (toString .name) true -}}
{{- end -}}
{{- .env -}}
{{- end -}}
{{/* TLS (I-43): the core and the api serve https on tls.port beside plain http, from a cert-manager Certificate. All of it is
     off unless tls.enabled. tls.plainHttp false drops the plain listener, the last step of a rollout. */}}
{{- define "clearance.tlsOn" -}}{{ if .Values.tls.enabled }}true{{ end }}{{- end -}}
{{- define "clearance.plainOff" -}}{{ if and .Values.tls.enabled (not .Values.tls.plainHttp) }}true{{ end }}{{- end -}}
{{- define "clearance.tlsSecret" -}}{{ include "clearance.fullname" .ctx }}-{{ .component }}-tls{{- end -}}
{{- define "clearance.tlsIssuerName" -}}
{{- if .Values.tls.certManager.issuerRef.name -}}{{ .Values.tls.certManager.issuerRef.name }}{{- else -}}{{ include "clearance.fullname" . }}-ca{{- end -}}
{{- end -}}
{{/* the CA file a client trusts: the ca.crt of the serving Secret, mounted with the certificate */}}
{{- define "clearance.tlsEnv" -}}
{{- if include "clearance.tlsOn" .ctx }}
- {name: CLEARANCE_TLS_LISTEN, value: {{ printf ":%v" .ctx.Values.tls.port | quote }}}
- {name: CLEARANCE_TLS_CERT_FILE, value: /etc/clearance/tls/tls.crt}
- {name: CLEARANCE_TLS_KEY_FILE, value: /etc/clearance/tls/tls.key}
{{- if and .ctx.Values.tls.clientCAConfigMap (eq .component "core") }}
- {name: CLEARANCE_CLIENT_CA_FILE, value: /etc/clearance/client-ca/ca.pem}
{{- end }}
{{- end }}
{{- end -}}
{{- define "clearance.tlsMount" -}}
{{- if include "clearance.tlsOn" .ctx }}
- name: tls
  mountPath: /etc/clearance/tls
  readOnly: true
{{- end }}
{{- end -}}
{{- define "clearance.tlsVolume" -}}
{{- if include "clearance.tlsOn" .ctx }}
- name: tls
  secret:
    secretName: {{ if .ctx.Values.tls.certManager.enabled }}{{ include "clearance.tlsSecret" . }}{{ else }}{{ required "tls.existingSecrets.<component> is required with tls.enabled and tls.certManager.enabled false" (index .ctx.Values.tls.existingSecrets .component) }}{{ end }}
    defaultMode: 0440
    items:
      - {key: tls.crt, path: tls.crt}
      - {key: tls.key, path: tls.key}
{{- end }}
{{- end -}}
{{/* GW-5: the bundle of the CAs whose client certificates the core's https listener accepts, from the ConfigMap tls.clientCAConfigMap (key ca.pem). The core only. */}}
{{- define "clearance.clientCAMount" -}}
{{- if and (include "clearance.tlsOn" .ctx) .ctx.Values.tls.clientCAConfigMap (eq .component "core") }}
- name: client-ca
  mountPath: /etc/clearance/client-ca
  readOnly: true
{{- end }}
{{- end -}}
{{- define "clearance.clientCAVolume" -}}
{{- if and (include "clearance.tlsOn" .ctx) .ctx.Values.tls.clientCAConfigMap (eq .component "core") }}
- name: client-ca
  configMap:
    name: {{ .ctx.Values.tls.clientCAConfigMap }}
    items:
      - {key: ca.pem, path: ca.pem}
{{- end }}
{{- end -}}
{{- define "clearance.tlsPorts" -}}
{{- if not (include "clearance.plainOff" .) }}
- {protocol: TCP, port: 8080}
{{- end }}
{{- if include "clearance.tlsOn" . }}
- {protocol: TCP, port: {{ .Values.tls.port }}}
{{- end }}
{{- end -}}
{{/* What tls refuses. Dropping plain http is only for an install whose every caller is a verifying https client. */}}
{{/* The in-cluster URL of the core or the api for a chart component (component: core | api): https on tls.port when plain http is off, else http on service.port. */}}
{{- define "clearance.internalURL" -}}
{{- $name := include (printf "clearance.%sName" .component) .ctx -}}
{{- if include "clearance.plainOff" .ctx }}{{ printf "https://%s.%s.svc:%v" $name .ctx.Release.Namespace .ctx.Values.tls.port }}{{ else }}{{ printf "http://%s.%s.svc:%v" $name .ctx.Release.Namespace .ctx.Values.service.port }}{{ end -}}
{{- end -}}

{{- define "clearance.tlsGuards" -}}
{{- if and .Values.oidc.caConfigMap (not .Values.oidc.issuer) }}{{ fail "oidc.caConfigMap needs oidc.issuer: it is the CA of the people's identity provider, and nothing else is checked with it" }}{{ end }}
{{- if and .Values.tls.clientCAConfigMap (not .Values.tls.enabled) }}{{ fail "tls.clientCAConfigMap needs tls.enabled: client certificates are read on the core's https listener only" }}{{ end }}
{{- if .Values.tls.enabled }}
{{- if and (not .Values.tls.certManager.enabled) (not (and .Values.tls.existingSecrets.core (or .Values.tls.existingSecrets.api (not .Values.api.enabled)))) }}{{ fail "tls.enabled needs tls.certManager.enabled (cert-manager makes the certificates) or tls.existingSecrets.core and .api (kubernetes.io/tls Secrets you manage)" }}{{ end }}
{{- if eq (int .Values.tls.port) 8080 }}{{ fail "tls.port must differ from the plain port 8080" }}{{ end }}
{{- if and (not (include "clearance.plainOff" .)) (eq (int .Values.tls.port) (int .Values.service.port)) }}{{ fail "tls.port must differ from service.port while plain http is on (two Service ports cannot share a number)" }}{{ end }}
{{- if not .Values.tls.plainHttp }}
{{- if .Values.grc.enabled }}{{ fail "tls.plainHttp false is not supported with grc.enabled: that component calls the core and the api over plain http and has no CA setting yet" }}{{ end }}
{{- if and .Values.web.enabled (not (.Values.web.tls | default dict).caConfigMap) }}{{ fail "tls.plainHttp false with web.enabled needs web.tls.caConfigMap: the name of a ConfigMap in this namespace holding the CA that signed the core's and the api's certificates (docs/tls.md); the web UI calls both over https" }}{{ end }}
{{- if and .Values.extauthz.enabled (not (.Values.extauthz.tls | default dict).caConfigMap) }}{{ fail "tls.plainHttp false with extauthz.enabled needs extauthz.tls.caConfigMap: the name of a ConfigMap in this namespace holding the CA that signed the core's certificate (docs/tls.md); clearance-extauthz calls the core over https" }}{{ end }}
{{- if .Values.otelExport.enabled }}{{ fail "tls.plainHttp false is not supported with otelExport.enabled: the exporter calls the api over plain http and has no CA setting for it (otelExport.caConfigMap is the OTLP receiver's)" }}{{ end }}
{{- if and .Values.slack.enabled (not (.Values.slack.tls | default dict).caConfigMap) }}{{ fail "tls.plainHttp false with slack.enabled needs slack.tls.caConfigMap: the name of a ConfigMap in this namespace holding the CA that signed the core's and the api's certificates (docs/tls.md); clearance-slack calls both over https" }}{{ end }}
{{- /* Not the web UI and clearance-slack: they serve plain http whatever tls.plainHttp says. */}}
{{- range $c := list "core" "api" }}{{ if (index $.Values.httpRoutes $c).enabled }}{{ fail (printf "tls.plainHttp false is not supported with httpRoutes.%s.enabled: the route's backend is the plain port (a BackendTLSPolicy is not rendered)" $c) }}{{ end }}{{ end }}
{{- end }}
{{- end }}
{{- end -}}

{{/*
The CA of the people's identity provider (oidc.caConfigMap), for the four components that call it: core, api, web and slack. It
has a mount of its own, beside clearance-ca, which is the CA of the core and the api.
*/}}
{{- define "clearance.oidcCAFile" -}}/etc/clearance-oidc-ca/{{ .Values.oidc.caKey | default "ca.crt" }}{{- end -}}
{{- define "clearance.oidcCAMount" -}}
- {name: clearance-oidc-ca, mountPath: /etc/clearance-oidc-ca, readOnly: true}
{{- end -}}
{{- define "clearance.oidcCAVolume" -}}
- name: clearance-oidc-ca
  configMap:
    name: {{ .Values.oidc.caConfigMap | quote }}
    items: [{key: {{ .Values.oidc.caKey | default "ca.crt" | quote }}, path: {{ .Values.oidc.caKey | default "ca.crt" | quote }}}]
{{- end -}}

{{/*
The ledger's log key settings as YAML (read with fromYaml). ledger.key is a map (source, existingSecret, item, store,
origin); a plain string is the old form, still accepted until the next major version of the chart,
and at least until the date in docs/deprecations.md: it is the item (file name)
in the Secret that ledger.existingSecret names. ledger.existingSecret is the old name of ledger.key.existingSecret.
*/}}
{{- define "clearance.ledgerKey" -}}
{{- $k := .Values.ledger.key -}}
{{- $legacy := kindIs "string" $k -}}
{{- $m := dict -}}
{{- if and (not $legacy) $k }}{{ $m = $k }}{{ end -}}
legacy: {{ or $legacy (not (empty .Values.ledger.existingSecret)) }}
legacyItem: {{ $legacy }}
source: {{ default "file" (get $m "source") | quote }}
existingSecret: {{ default (default "" .Values.ledger.existingSecret) (get $m "existingSecret") | quote }}
item: {{ if $legacy }}{{ $k | quote }}{{ else }}{{ default "ledger-key" (get $m "item") | quote }}{{ end }}
store: {{ get $m "store" | quote }}
origin: {{ get $m "origin" | quote }}
generations: {{ int (default 0 (get $m "generations")) }}
denyTokenSecrets: {{ default false (get $m "denyTokenSecrets") }}
rotationLead: {{ get $m "rotationLead" | default "" | quote }}
maxAge: {{ get $m "maxAge" | default "" | quote }}
{{- end -}}

{{/* The sync sender's refusals (C-26): values that would silently do nothing, and the ones it cannot run without. */}}
{{- define "clearance.syncSendGuards" -}}
{{- $s := .Values.sync.send -}}
{{- if not $s.enabled }}
{{- if or $s.url $s.stream $s.audience $s.cursorFile $s.maxRecords $s.maxRecordBytes $s.maxBodyBytes $s.interval $s.maxBackoff $s.egress (ne (toString $s.binding) "checkpoint") (ne (int $s.tokenExpirationSeconds) 3600) }}{{ fail "sync.send.* settings need sync.send.enabled (CLEARANCE_SYNC_SEND_* with the sender off would silently do nothing)" }}{{ end -}}
{{- else }}
{{- if not (and $s.url $s.stream $s.audience) }}{{ fail "sync.send.enabled needs sync.send.url, sync.send.stream and sync.send.audience (the receiver's CLEARANCE_AUDIENCE the projected token is bound to)" }}{{ end -}}
{{- if not (has (toString $s.binding) (list "checkpoint" "none")) }}{{ fail "sync.send.binding is checkpoint or none" }}{{ end -}}
{{- if and (eq (toString $s.binding) "checkpoint") (not .Values.ledger.enabled) }}{{ fail "sync.send.binding checkpoint needs ledger.enabled (a checkpoint stream is bound by the log's signed checkpoint); register the stream with binding none and set sync.send.binding none to send without it" }}{{ end -}}
{{- if or (lt (int $s.tokenExpirationSeconds) 600) (gt (int $s.tokenExpirationSeconds) 86400) }}{{ fail "sync.send.tokenExpirationSeconds is 600 to 86400" }}{{ end -}}
{{- end -}}
{{- end -}}

{{/*
The deployment mode's refusals (C-21): mode is standard (today's behaviour, nothing rendered) or hosted-recorder, a preset that
the core refuses to start without the ledger, with a file log key, without the entries receiver, or with a clearance token
signing key. The chart refuses the same combinations at render time. (--insecure-dev-auth is a command-line flag the chart never
sets, so there is nothing to see here.)
*/}}
{{- define "clearance.modeGuards" -}}
{{- $mode := toString (default "standard" .Values.mode) -}}
{{- if not (has $mode (list "standard" "hosted-recorder")) }}{{ fail "mode is standard or hosted-recorder" }}{{ end -}}
{{- if eq $mode "hosted-recorder" }}
{{- $lk := include "clearance.ledgerKey" . | fromYaml -}}
{{- if not .Values.ledger.enabled }}{{ fail "mode hosted-recorder needs ledger.enabled: a recorder without a log records nothing verifiable" }}{{ end -}}
{{- if ne $lk.source "minted" }}{{ fail "mode hosted-recorder needs ledger.key.source minted: the operator never holds a recorder's log key, so a key file is refused" }}{{ end -}}
{{- if not .Values.sync.receive.enabled }}{{ fail "mode hosted-recorder needs sync.receive.enabled: the entries receiver is how records arrive" }}{{ end -}}
{{- if .Values.githubApp.enabled }}{{ fail "mode hosted-recorder does not run the GitHub App: leave githubApp.enabled false (it registers changes and decides on them)" }}{{ end -}}
{{- if .Values.hcpRunTask.enabled }}{{ fail "mode hosted-recorder does not run the HCP Terraform run task: leave hcpRunTask.enabled false (it registers changes)" }}{{ end -}}
{{- if .Values.token.signingKey.existingSecret }}{{ fail "mode hosted-recorder does not sign clearance tokens: leave token.signingKey.existingSecret empty" }}{{ end -}}
{{- end -}}
{{- end -}}

{{/* The sync receiver's refusals (C-24): values that would silently do nothing, and a receiver nobody could use (writes are never public). */}}
{{- define "clearance.syncReceiveGuards" -}}
{{- $r := .Values.sync.receive -}}
{{- if not $r.enabled }}
{{- if or $r.limits.maxEntries $r.limits.maxBodyBytes $r.limits.maxRecords $r.limits.maxStreamBodyBytes $r.rate.requestsPerSecond $r.rate.bytesPerSecond $r.maxQueue $r.refusalInterval $r.witness.keys $r.witness.min $r.registrars }}{{ fail "sync.receive.* settings need sync.receive.enabled (CLEARANCE_SYNC_* with the receiver off would silently do nothing)" }}{{ end -}}
{{- else }}
{{- if and $r.witness.min (not $r.witness.keys) }}{{ fail "sync.receive.witness.min needs sync.receive.witness.keys (CLEARANCE_SYNC_WITNESS_MIN without keys would silently do nothing)" }}{{ end -}}
{{- $appender := false -}}
{{- range .Values.providers | default list }}{{ if has "sync.entries" (.routes | default list) }}{{ $appender = true }}{{ end }}{{ end -}}
{{- if not (or $appender .Values.admins $r.registrars) }}{{ fail "sync.receive.enabled needs a provider whose routes list sync.entries (with kinds [audit.event]) in providers, admins or sync.receive.registrars: with none of them, no one could use the receiver" }}{{ end -}}
{{- range $r.registrars }}{{ if regexMatch "^([*?]|\\[!?\\]?[^\\]]*\\])*$" (toString . | trim) }}{{ fail (printf "sync.receive.registrars: %q is empty or wildcards only: name who may register streams" (toString .)) }}{{ end }}{{ end -}}
{{- if or (and $r.rate.requestsPerSecond (not $r.rate.bytesPerSecond)) (and $r.rate.bytesPerSecond (not $r.rate.requestsPerSecond)) }}{{ fail "sync.receive.rate needs requestsPerSecond and bytesPerSecond together" }}{{ end -}}
{{- end -}}
{{- end -}}

{{/* The ledger key's refusals: values that would silently do nothing, and the two sources mixed. */}}
{{- define "clearance.ledgerKeyGuards" -}}
{{- $lk := include "clearance.ledgerKey" . | fromYaml -}}
{{- if not (has $lk.source (list "file" "minted")) }}{{ fail "ledger.key.source is file or minted" }}{{ end -}}
{{- if not .Values.ledger.enabled }}
{{- if or (ne $lk.source "file") $lk.store $lk.origin (ne (int $lk.generations) 0) $lk.denyTokenSecrets $lk.rotationLead $lk.maxAge }}{{ fail "ledger.key.source, store, origin, generations, denyTokenSecrets, rotationLead and maxAge need ledger.enabled (CLEARANCE_LEDGER_KEY_* with the ledger off would silently do nothing)" }}{{ end -}}
{{- end -}}
{{- if and .Values.ledger.enabled (eq $lk.source "minted") }}
{{- if or $lk.existingSecret .Values.ledger.retiredKeys $lk.legacyItem }}{{ fail "ledger.key.source minted makes the key in the core: it takes no ledger.key.existingSecret, ledger.existingSecret, ledger.key item or ledger.retiredKeys (the key table is the one source of truth)" }}{{ end -}}
{{- if and $lk.store (ne $lk.store "secret") }}{{ fail "ledger.key.store is secret" }}{{ end -}}
{{- if and (ne (int $lk.generations) 0) (or (lt (int $lk.generations) 1) (gt (int $lk.generations) 1000)) }}{{ fail "ledger.key.generations is 1 to 1000" }}{{ end -}}
{{- end -}}
{{- if and .Values.ledger.enabled (eq $lk.source "file") }}
{{- if or $lk.store $lk.origin (ne (int $lk.generations) 0) $lk.denyTokenSecrets $lk.rotationLead $lk.maxAge }}{{ fail "ledger.key.store, ledger.key.origin, ledger.key.generations, ledger.key.denyTokenSecrets, ledger.key.rotationLead and ledger.key.maxAge go with ledger.key.source minted (the key file names the log, and a key read from a file is rotated by hand)" }}{{ end -}}
{{- if not $lk.existingSecret }}{{ fail "ledger.enabled needs ledger.key.existingSecret (formerly ledger.existingSecret; the log's signing key: make it with `clearance ledger keygen`), or ledger.key.source minted" }}{{ end -}}
{{- end -}}
{{- end -}}

{{/* The name prefix of the minted ledger key's Secrets (generation N is <prefix>-N) and of the Role that lets the core make them. */}}
{{- define "clearance.ledgerKeyPrefix" -}}{{ include "clearance.fullname" . }}-ledger-key{{- end -}}

{{/*
The name of the cluster-scoped token-Secret policy and its binding: namespace and release in the name, then a short hash of
"<namespace>/<release>" ("/" is in neither, so the encoding is unambiguous), so pairs such as team-prod/service and
team/prod-service cannot collide. At most 63 characters.
*/}}
{{- define "clearance.denyTokenPolicyName" -}}
{{- $h := printf "%s/%s" .Release.Namespace .Release.Name | sha256sum | trunc 8 -}}
{{- printf "%s-%s-%s" (printf "%s-%s" .Release.Namespace (include "clearance.fullname" .) | trunc 40 | trimSuffix "-") $h "deny-tokens" -}}
{{- end -}}

{{/* A whole number from min to max, given as a number or as text, rendered as written. Sprig's int and int64 read "0100" as octal
and give 0 for "08" and for a text too long to hold, so text is checked before it is read. Called with a dict of v, name (its
path, for messages), min and max. */}}
{{- define "clearance.count" -}}
{{- $v := .v -}}
{{- if not (kindIs "string" $v) }}{{ $v = int64 $v | toString }}{{ end -}}
{{- $range := printf "a whole number from %d to %d" (int64 .min) (int64 .max) -}}
{{- if not (regexMatch "^-?[0-9]+$" $v) }}{{ fail (printf "%s %q is not a whole number: write %s" .name $v $range) }}{{ end -}}
{{- if regexMatch "^0[0-9]" $v }}{{ fail (printf "%s %q starts with a zero: write %s (%s)" .name $v (regexReplaceAll "^0+" $v "" | default "0") $range) }}{{ end -}}
{{- if or (hasPrefix "-" $v) (gt (len $v) (len (toString (int64 .max)))) }}{{ fail (printf "%s %q is out of range: write %s" .name $v $range) }}{{ end -}}
{{- if or (lt (atoi $v) (int .min)) (gt (atoi $v) (int .max)) }}{{ fail (printf "%s %q is out of range: write %s" .name $v $range) }}{{ end -}}
{{- $v -}}
{{- end -}}

{{/*
clearance.wholeNumber renders a size from values as a whole number. Helm reads a number in a values file as a float, so
1048576 would otherwise render as 1.048576e+06; a fractional value is refused, not truncated. Call with (list "key" value).
*/}}
{{- define "clearance.wholeNumber" -}}
{{- $k := index . 0 -}}{{- $v := index . 1 -}}
{{- if kindIs "float64" $v -}}
{{- if ne $v (float64 (int64 $v)) -}}{{- fail (printf "%s must be a whole number of bytes or records, not %v" $k $v) -}}{{- end -}}
{{- int64 $v -}}
{{- else -}}{{- $v -}}{{- end -}}
{{- end -}}

{{- /* OS-7: one registry for every image. global.imageRegistry replaces the registry part of an image this chart renders; a
       per-image repository, when set, is used as written. global.imagePullSecrets are added to the chart's imagePullSecrets. */ -}}
{{- define "clearance.repo" -}}
{{- $reg := trimSuffix "/" ((.ctx.Values.global | default dict).imageRegistry | default "") -}}
{{- if .repo -}}{{ .repo }}{{- else -}}{{ default "ghcr.io" $reg }}/jfillman/{{ .name }}{{- end -}}
{{- end -}}
{{- /* A full image reference with its registry replaced by global.imageRegistry (unchanged when that is empty). */ -}}
{{- define "clearance.mirrorRef" -}}
{{- $reg := trimSuffix "/" ((.ctx.Values.global | default dict).imageRegistry | default "") -}}
{{- if and $reg .ref -}}
{{- $path := regexReplaceAll "^([^/]*[.:][^/]*|localhost)/" .ref "" -}}
{{ $reg }}/{{ $path }}
{{- else -}}{{ .ref }}{{- end -}}
{{- end -}}
{{- define "clearance.pullSecrets" -}}
{{- $g := (.Values.global | default dict) -}}
{{- toYaml (concat ($g.imagePullSecrets | default list) (.Values.imagePullSecrets | default list)) -}}
{{- end -}}

{{/* clearance-extauthz (GW-3): its service account and principal at the core, and its image. */}}
{{- define "clearance.extauthzSA" -}}
{{- if .Values.extauthz.serviceAccount.create -}}{{ default (include "clearance.extauthzName" .) .Values.extauthz.serviceAccount.name }}{{- else -}}{{ required "extauthz.serviceAccount.name is required when extauthz.serviceAccount.create is false" .Values.extauthz.serviceAccount.name }}{{- end -}}
{{- end -}}
{{- define "clearance.extauthzPrincipal" -}}{{ .Release.Namespace }}/{{ include "clearance.extauthzSA" . }}{{- end -}}
{{- define "clearance.extauthzImage" -}}
{{- $repo := include "clearance.repo" (dict "ctx" . "repo" .Values.extauthz.image.repository "name" "clearance-extauthz") -}}
{{- if .Values.extauthz.image.digest -}}
{{- if not (regexMatch "^sha256:[0-9a-f]{64}$" .Values.extauthz.image.digest) -}}{{- fail "extauthz.image.digest is sha256:<64 hex>" -}}{{- end -}}
{{- printf "%s@%s" $repo .Values.extauthz.image.digest -}}
{{- else -}}
{{- printf "%s:%s" $repo (default (printf "v%s" .Chart.AppVersion) .Values.extauthz.image.tag) -}}
{{- end -}}
{{- end -}}

{{/* clearance-otel (OC-2): its principal at the api (its service account is <release>-clearance-otel) and its image. */}}
{{- define "clearance.otelPrincipal" -}}{{ .Release.Namespace }}/{{ include "clearance.otelName" . }}{{- end -}}
{{- define "clearance.otelImage" -}}
{{- $repo := include "clearance.repo" (dict "ctx" . "repo" .Values.otelExport.image.repository "name" "clearance-otel") -}}
{{- if .Values.otelExport.image.digest -}}
{{- if not (regexMatch "^sha256:[0-9a-f]{64}$" .Values.otelExport.image.digest) -}}{{- fail "otelExport.image.digest is sha256:<64 hex>" -}}{{- end -}}
{{- printf "%s@%s" $repo .Values.otelExport.image.digest -}}
{{- else -}}
{{- printf "%s:%s" $repo (default (printf "v%s" .Chart.AppVersion) .Values.otelExport.image.tag) -}}
{{- end -}}
{{- end -}}

{{/* OC-3: the business_ref HMAC key, for the core (which hashes) and the api (which hashes a looked-up value). */}}
{{- define "clearance.correlationKeyEnv" -}}
{{- with .Values.core.correlation }}{{- with .hmacKey }}{{- if .existingSecret }}
- name: CLEARANCE_CORRELATION_HMAC_KEY_FILE
  value: /etc/clearance/correlation/{{ .key }}
{{- end }}{{- end }}{{- end }}
{{- end }}
{{- define "clearance.correlationKeyMount" -}}
{{- with .Values.core.correlation }}{{- with .hmacKey }}{{- if .existingSecret }}
- name: correlation-hmac
  mountPath: /etc/clearance/correlation
  readOnly: true
{{- end }}{{- end }}{{- end }}
{{- end }}
{{- define "clearance.correlationKeyVolume" -}}
{{- with .Values.core.correlation }}{{- with .hmacKey }}{{- if .existingSecret }}
- name: correlation-hmac
  secret:
    secretName: {{ .existingSecret | quote }}
    defaultMode: 0400
    items:
      - {key: {{ .key | quote }}, path: {{ .key | quote }}}
{{- end }}{{- end }}{{- end }}
{{- end }}
