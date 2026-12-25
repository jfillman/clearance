{{- /*
The old setting names (docs/deprecations.md). "agent.values" is the first line of every template file and of NOTES.txt: it maps each old
name onto its new one in .Values, so that the templates read the new names only. It is idempotent and prints nothing.
An old name counts when it is present, not null and not its old default: `helm upgrade --reuse-values` brings the old
defaults along, and they change nothing. A new name counts as set when it differs from that same default, and then it
wins. Blocks go member by member, lists and free maps as a whole.
*/ -}}
{{- define "agent.renames" -}}
- {old: labels, new: applicationLabels, default: {app: "", env: ""}}
- {old: annotations, new: applicationAnnotations, default: {releaseId: ""}}
- {old: issuer, new: tokenIssuer, default: clearance}
- {old: cmpImage, new: notes.cmpImage, default: {repository: "", tag: "", digest: ""}}
- {old: waitImage, new: notes.waitImage, default: {repository: "", tag: "", digest: ""}}
{{- end -}}

{{- define "agent.values" -}}
{{- range $r := include "agent.renames" . | fromYamlArray -}}
{{- $_ := include "agent.rename" (dict "values" $.Values "r" $r) -}}
{{- end -}}
{{- end -}}

{{- /* The list for NOTES.txt: "old -> new", one line for each old name in use; nothing when none is. */ -}}
{{- define "agent.renamed" -}}
{{- range $r := include "agent.renames" . | fromYamlArray -}}
{{- if include "agent.rename" (dict "values" $.Values "r" $r) }}
  {{ $r.old }} -> {{ $r.new }}
{{- end -}}
{{- end -}}
{{- end -}}

{{- /* One entry of the list, on .Values. Renders something when the old name is in use. */ -}}
{{- define "agent.rename" -}}
{{- $old := splitList "." .r.old -}}
{{- $src := .values -}}
{{- range initial $old }}{{ $src = index $src . | default dict }}{{ end -}}
{{- $new := splitList "." .r.new -}}
{{- $dst := .values -}}
{{- range initial $new -}}
{{- if not (kindIs "map" (index $dst .)) }}{{ $_ := set $dst . (dict) }}{{ end -}}
{{- $dst = index $dst . -}}
{{- end -}}
{{- include "agent.move" (dict "src" $src "from" (last $old) "dst" $dst "to" (last $new) "def" .r.default "hasDef" true) -}}
{{- end -}}

{{- /* One setting, or one block member by member: src[from] onto dst[to], with the default def. */ -}}
{{- define "agent.move" -}}
{{- if and (kindIs "map" .def) .def -}}
{{- $old := index .src .from -}}
{{- if not (kindIs "map" $old) }}{{ $old = dict }}{{ end -}}
{{- if not (kindIs "map" (index .dst .to)) }}{{ $_ := set .dst .to (dict) }}{{ end -}}
{{- $new := index .dst .to -}}
{{- $def := .def -}}
{{- range $k := concat (keys $def) (keys $old) | uniq | sortAlpha -}}
{{- include "agent.move" (dict "src" $old "from" $k "dst" $new "to" $k "def" (index $def $k) "hasDef" (hasKey $def $k)) -}}
{{- end -}}
{{- else -}}
{{- $inUse := include "agent.isSet" (dict "map" .src "key" .from "def" .def) -}}
{{- if and $inUse (not (include "agent.isSet" (dict "map" .dst "key" .to "def" .def))) -}}
{{- $_ := set .dst .to (index .src .from) -}}
{{- else if and .hasDef (not (hasKey .dst .to)) (not (kindIs "invalid" .def)) -}}
{{- $_ := set .dst .to .def -}}
{{- end -}}
{{- $inUse -}}
{{- end -}}
{{- end -}}

{{- /* map[key] is there, is not null and is not def. */ -}}
{{- define "agent.isSet" -}}
{{- if hasKey .map .key -}}
{{- $v := index .map .key -}}
{{- if not (kindIs "invalid" $v) }}{{ if ne (toJson $v) (toJson .def) }}set{{ end }}{{ end -}}
{{- end -}}
{{- end -}}
