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
{{- $ns := concat .Values.protectedNamespaces (list .Values.argocd.namespace) .Values.rules.platformGitops.namespaces .Values.watch.extraNamespaces | uniq -}}
{{- join "," $ns -}}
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
