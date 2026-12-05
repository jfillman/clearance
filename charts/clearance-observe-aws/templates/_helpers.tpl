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
