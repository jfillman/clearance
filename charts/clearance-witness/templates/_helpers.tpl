{{- define "witness.name" -}}{{ default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}{{- end -}}
{{- define "witness.fullname" -}}
{{- if .Values.fullnameOverride -}}{{ .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else -}}{{ printf "%s-%s" .Release.Name (include "witness.name" .) | trunc 63 | trimSuffix "-" }}{{- end -}}
{{- end -}}
{{- /* The claim the Deployment mounts: persistence.existingClaim when set (the chart then renders no claim), else the chart's own. */ -}}
{{- define "witness.claimName" -}}
{{- if .Values.persistence.existingClaim -}}{{ .Values.persistence.existingClaim }}{{- else -}}{{ include "witness.fullname" . }}-state{{- end -}}
{{- end -}}
{{- define "witness.labels" -}}
app.kubernetes.io/name: {{ include "witness.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | quote }}
{{- end -}}
{{- define "witness.selector" -}}
app.kubernetes.io/name: {{ include "witness.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}
{{- define "witness.image" -}}
{{- if .Values.image.digest -}}
{{ include "witness.repo" (dict "ctx" . "repo" .Values.image.repository "name" "clearance-witness") }}@{{ .Values.image.digest }}
{{- else -}}
{{ include "witness.repo" (dict "ctx" . "repo" .Values.image.repository "name" "clearance-witness") }}:{{ default (printf "v%s" .Chart.AppVersion) .Values.image.tag }}
{{- end -}}
{{- end -}}

{{- /* podSecurity.ids: "fixed" (the default) pins uid and gid 65532; "platform" omits runAsUser, runAsGroup and fsGroup so the platform (OpenShift's restricted-v2 SCC)
       assigns them from the namespace's range. Everything else in the contexts is the same in both modes. Renders "true" for fixed, nothing for platform. */}}
{{- define "witness.fixedIDs" -}}
{{- $m := (.Values.podSecurity | default dict).ids | default "fixed" -}}
{{- if not (has $m (list "fixed" "platform")) }}{{ fail (printf "podSecurity.ids must be fixed or platform, got %q" $m) }}{{ end -}}
{{- if eq $m "fixed" }}true{{ end -}}
{{- end -}}

{{- /* OS-7: one registry for every image. global.imageRegistry replaces the registry part of an image this chart renders; a
       per-image repository, when set, is used as written. global.imagePullSecrets are added to the chart's imagePullSecrets. */ -}}
{{- define "witness.repo" -}}
{{- $reg := trimSuffix "/" ((.ctx.Values.global | default dict).imageRegistry | default "") -}}
{{- if .repo -}}{{ .repo }}{{- else -}}{{ default "ghcr.io" $reg }}/jfillman/{{ .name }}{{- end -}}
{{- end -}}
{{- /* A full image reference with its registry replaced by global.imageRegistry (unchanged when that is empty). */ -}}
{{- define "witness.mirrorRef" -}}
{{- $reg := trimSuffix "/" ((.ctx.Values.global | default dict).imageRegistry | default "") -}}
{{- if and $reg .ref -}}
{{- $path := regexReplaceAll "^([^/]*[.:][^/]*|localhost)/" .ref "" -}}
{{ $reg }}/{{ $path }}
{{- else -}}{{ .ref }}{{- end -}}
{{- end -}}
{{- define "witness.pullSecrets" -}}
{{- $g := (.Values.global | default dict) -}}
{{- toYaml (concat ($g.imagePullSecrets | default list) (.Values.imagePullSecrets | default list)) -}}
{{- end -}}
