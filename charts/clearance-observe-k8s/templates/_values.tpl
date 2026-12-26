{{- /*
The old setting names (docs/deprecations.md). "observe-k8s.values" is the first line of every template file and of NOTES.txt: it maps each old
name onto its new one in .Values, so that the templates read the new names only. It is idempotent and prints nothing.
An old name counts when it is present, not null and not its old default: `helm upgrade --reuse-values` brings the old
defaults along, and they change nothing. A new name counts as set when it differs from that same default, and then it
wins. Blocks go member by member, lists and free maps as a whole.
*/ -}}
{{- define "observe-k8s.renames" -}}
- {old: webhook.tlsSecret, new: webhook.tls.existingSecret, default: clearance-observe-k8s-tls}
{{- end -}}

{{- define "observe-k8s.values" -}}
{{- range $r := include "observe-k8s.renames" . | fromYamlArray -}}
{{- $_ := include "observe-k8s.rename" (dict "values" $.Values "r" $r) -}}
{{- end -}}
{{- end -}}

{{- /* The list for NOTES.txt: "old -> new", one line for each old name in use; nothing when none is. */ -}}
{{- define "observe-k8s.renamed" -}}
{{- range $r := include "observe-k8s.renames" . | fromYamlArray -}}
{{- if include "observe-k8s.rename" (dict "values" $.Values "r" $r) }}
  {{ $r.old }} -> {{ $r.new }}
{{- end -}}
{{- end -}}
{{- end -}}

{{- /* One entry of the list, on .Values. Renders something when the old name is in use. */ -}}
{{- define "observe-k8s.rename" -}}
{{- $old := splitList "." .r.old -}}
{{- $src := .values -}}
{{- range initial $old }}{{ $src = index $src . | default dict }}{{ end -}}
{{- $new := splitList "." .r.new -}}
{{- $dst := .values -}}
{{- range initial $new -}}
{{- if not (kindIs "map" (index $dst .)) }}{{ $_ := set $dst . (dict) }}{{ end -}}
{{- $dst = index $dst . -}}
{{- end -}}
{{- include "observe-k8s.move" (dict "src" $src "from" (last $old) "dst" $dst "to" (last $new) "def" .r.default "hasDef" true) -}}
{{- end -}}

{{- /* One setting, or one block member by member: src[from] onto dst[to], with the default def. */ -}}
{{- define "observe-k8s.move" -}}
{{- if and (kindIs "map" .def) .def -}}
{{- $old := index .src .from -}}
{{- if not (kindIs "map" $old) }}{{ $old = dict }}{{ end -}}
{{- if not (kindIs "map" (index .dst .to)) }}{{ $_ := set .dst .to (dict) }}{{ end -}}
{{- $new := index .dst .to -}}
{{- $def := .def -}}
{{- range $k := concat (keys $def) (keys $old) | uniq | sortAlpha -}}
{{- include "observe-k8s.move" (dict "src" $old "from" $k "dst" $new "to" $k "def" (index $def $k) "hasDef" (hasKey $def $k)) -}}
{{- end -}}
{{- else -}}
{{- $inUse := include "observe-k8s.isSet" (dict "map" .src "key" .from "def" .def) -}}
{{- if and $inUse (not (include "observe-k8s.isSet" (dict "map" .dst "key" .to "def" .def))) -}}
{{- $_ := set .dst .to (index .src .from) -}}
{{- else if and .hasDef (not (hasKey .dst .to)) (not (kindIs "invalid" .def)) -}}
{{- $_ := set .dst .to .def -}}
{{- end -}}
{{- $inUse -}}
{{- end -}}
{{- end -}}

{{- /* map[key] is there, is not null and is not def. */ -}}
{{- define "observe-k8s.isSet" -}}
{{- if hasKey .map .key -}}
{{- $v := index .map .key -}}
{{- if not (kindIs "invalid" $v) }}{{ if ne (toJson $v) (toJson .def) }}set{{ end }}{{ end -}}
{{- end -}}
{{- end -}}
