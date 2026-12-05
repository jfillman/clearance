{{- define "witness.name" -}}{{ default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}{{- end -}}
{{- define "witness.fullname" -}}{{ printf "%s-%s" .Release.Name (include "witness.name" .) | trunc 63 | trimSuffix "-" }}{{- end -}}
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
{{ .Values.image.repository }}@{{ .Values.image.digest }}
{{- else -}}
{{ .Values.image.repository }}:{{ default .Chart.AppVersion .Values.image.tag }}
{{- end -}}
{{- end -}}

{{- /* podSecurity.ids: "fixed" (the default) pins uid and gid 65532; "platform" omits runAsUser, runAsGroup and fsGroup so the platform (OpenShift's restricted-v2 SCC)
       assigns them from the namespace's range. Everything else in the contexts is the same in both modes. Renders "true" for fixed, nothing for platform. */}}
{{- define "witness.fixedIDs" -}}
{{- $m := (.Values.podSecurity | default dict).ids | default "fixed" -}}
{{- if not (has $m (list "fixed" "platform")) }}{{ fail (printf "podSecurity.ids must be fixed or platform, got %q" $m) }}{{ end -}}
{{- if eq $m "fixed" }}true{{ end -}}
{{- end -}}
