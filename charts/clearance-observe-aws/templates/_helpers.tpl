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

{{- /* podSecurity.ids: "fixed" (the default) pins uid and gid 65532; "platform" omits runAsUser, runAsGroup and fsGroup so the platform (OpenShift's restricted-v2 SCC)
       assigns them from the namespace's range. Everything else in the contexts is the same in both modes. Renders "true" for fixed, nothing for platform. */}}
{{- define "observe-aws.fixedIDs" -}}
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

{{- /* A role the collector assumes with its own identity (aws.reader, aws.trailReader): refuses one that could not work, naming the
       setting and never the external id, and renders "true" when it is set. The binary refuses the same at start. */ -}}
{{- define "observe-aws.role" -}}
{{- $n := printf "aws.%s" .key -}}
{{- $r := index .ctx.Values.aws .key | default dict -}}
{{- $arn := $r.roleARN | default "" -}}
{{- $id := $r.externalId | default "" -}}
{{- if and $id (not $arn) }}{{ fail (printf "%s.externalId is set without %s.roleARN" $n $n) }}{{ end -}}
{{- if and $arn (not $id) }}{{ fail (printf "%s.externalId is required with %s.roleARN" $n $n) }}{{ end -}}
{{- if $arn -}}
{{- if or (lt (len $id) 2) (gt (len $id) 1224) (not (regexMatch "^[A-Za-z0-9_+=,.@:/-]+$" $id)) }}{{ fail (printf "%s.externalId must be 2 to 1224 characters of A-Z a-z 0-9 _+=,.@:/-" $n) }}{{ end -}}
{{- if not (regexMatch "^arn:aws(-[a-z]+)*:iam::[0-9]{12}:role/[A-Za-z0-9_+=,.@/-]+$" $arn) }}{{ fail (printf "%s.roleARN is not an IAM role ARN (arn:aws:iam::<account>:role/<name>): %q" $n $arn) }}{{ end -}}
{{- $partition := index (splitList ":" $arn) 1 -}}
{{- if ne $partition "aws" }}{{ fail (printf "%s.roleARN is in the AWS partition %s, which the collector does not support: only aws, the commercial Regions, is" $n $partition) }}{{ end -}}
{{- $in := index (splitList ":" $arn) 4 -}}
{{- if and (eq .key "reader") (ne $in (toString .ctx.Values.account)) }}{{ fail (printf "aws.reader.roleARN is in account %s, not in account %s, the one observed" $in (toString .ctx.Values.account)) }}{{ end -}}
{{- if and (eq .key "trailReader") .ctx.Values.aws.trailRoleARN }}{{ fail "aws.trailReader and aws.trailRoleARN are both set: they are two ways to read the logging account, keep one" }}{{ end -}}
{{- if eq $id $in }}{{ fail (printf "%s.externalId is the account's own id, which anyone can guess: use a random value" $n) }}{{ end -}}
{{- if and (eq .key "trailReader") (not .ctx.Values.trail.bucket) }}{{ fail "aws.trailReader is set without trail.bucket: there is no S3 trail to read with it" }}{{ end -}}
true
{{- end -}}
{{- end -}}
{{- /* The image: by image.digest when set, else by tag (which may itself carry a digest). */ -}}
{{- define "observe-aws.image" -}}
{{- $repo := include "observe.repo" (dict "ctx" . "repo" .Values.image.repository "name" "clearance-observe-aws") -}}
{{- if .Values.image.digest -}}
{{- if not (regexMatch "^sha256:[0-9a-f]{64}$" .Values.image.digest) -}}{{- fail "image.digest is sha256:<64 hex>" -}}{{- end -}}
{{- printf "%s@%s" $repo .Values.image.digest -}}
{{- else -}}
{{- printf "%s:%s" $repo (toString (.Values.image.tag | default (printf "v%s" .Chart.AppVersion))) -}}
{{- end -}}
{{- end -}}
