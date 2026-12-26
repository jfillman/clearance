{{- /*
The old setting names (docs/deprecations.md). "clearance.values" is the first line of every template file and of NOTES.txt: it maps each old
name onto its new one in .Values, so that the templates read the new names only (foreignCluster and backstage are read as they were: see "clearance.rename"). It is idempotent and prints nothing.
An old name counts when it is present, not null and not its old default: `helm upgrade --reuse-values` brings the old
defaults along, and they change nothing. A new name counts as set when it differs from that same default, and then it
wins. Blocks go member by member, lists and free maps as a whole.
*/ -}}
{{- define "clearance.renames" -}}
- {old: audience, new: auth.workload.audience, default: clearance}
- {old: signing, new: token.signingKey, default: {existingSecret: "", key: signing-key.pem}}
- {old: agents, new: agentDefinitions, default: {configMap: ""}}
- {old: foreignCluster, new: foreignClusters, keep: true, default: {issuer: "", cluster: "", serviceAccounts: [], jwksURL: "", keyRefresh: "", keyMaxStale: ""}}
- {old: backstage, new: directory.backstage, keep: true, default: {url: "", tokenAudience: backstage, tokenExpirationSeconds: 3600}}
- {old: authzen, new: core.authzen, default: {publicURL: ""}}
- {old: rbac, member: authDelegator, new: auth.workload.authDelegator, default: null}
- {old: route, new: openshiftRoutes, default: {core: {enabled: false, host: "", path: "", annotations: {}, tls: {termination: edge, insecureEdgeTerminationPolicy: Redirect, certificate: "", key: "", caCertificate: "", destinationCACertificate: "", externalCertificate: ""}}, api: {enabled: false, host: "", path: "", annotations: {}, tls: {termination: edge, insecureEdgeTerminationPolicy: Redirect, certificate: "", key: "", caCertificate: "", destinationCACertificate: "", externalCertificate: ""}}, web: {enabled: false, host: "", path: "", annotations: {}, tls: {termination: edge, insecureEdgeTerminationPolicy: Redirect, certificate: "", key: "", caCertificate: "", destinationCACertificate: "", externalCertificate: ""}}, slack: {enabled: false, host: "", path: "", annotations: {}, tls: {termination: edge, insecureEdgeTerminationPolicy: Redirect, certificate: "", key: "", caCertificate: "", destinationCACertificate: "", externalCertificate: ""}}}}
- {old: vocabulary.gateOutsideGroups, new: gate.outsideGroups, default: []}
- {old: vocabulary.gateOwnerFallback, new: gate.ownerFallback, default: ""}
- {old: vocabulary.gateReleaseStamps, new: gate.releaseStamps, default: []}
- {old: vocabulary.approverAliases, new: gate.approverAliases, default: []}
- {old: vocabulary.automationSubjects, new: gate.automationSubjects, default: []}
- {old: vocabulary.automationIssuers, new: gate.automationIssuers, default: []}
- {old: slack.publicUrl, new: slack.publicURL, default: ""}
- {old: slack.webUrl, new: slack.webURL, default: ""}
- {old: attestation.rekorUrl, new: attestation.rekorURL, default: ""}
- {old: api.attest.rekorUrl, new: api.attest.rekorURL, default: ""}
- {old: attestation.keyless.fulcioUrl, new: attestation.keyless.fulcioURL, default: ""}
- {old: grc.vanta.baseUrl, new: grc.vanta.baseURL, default: "https://api.vanta.com"}
- {old: web.clientID, new: web.clientId, default: clearance-web}
- {old: api.definitionsInterval, new: api.definitionsSeconds, default: 30}
- {old: verifyPage.networkPolicy.from, new: networkPolicy.verifyPage.from, default: []}
- {old: verifyPage.route, new: verifyPage.openshiftRoute, default: {enabled: false, host: "", annotations: {}, tls: {insecureEdgeTerminationPolicy: Redirect, certificate: "", key: "", caCertificate: "", externalCertificate: ""}}}
- {old: sync.send.maxBody, new: sync.send.maxBodyBytes, default: 0}
- {old: sync.receive.limits.maxBody, new: sync.receive.limits.maxBodyBytes, default: 0}
- {old: sync.receive.limits.maxStreamBody, new: sync.receive.limits.maxStreamBodyBytes, default: 0}
- {old: extauthz.tls.secretName, new: extauthz.tls.existingSecret, default: ""}
{{- end -}}

{{- define "clearance.values" -}}
{{- include "clearance.signingNames" . -}}
{{- range $r := include "clearance.renames" . | fromYamlArray -}}
{{- $_ := include "clearance.rename" (dict "values" $.Values "r" $r) -}}
{{- end -}}
{{- end -}}

{{- /* The list for NOTES.txt: "old -> new", one line for each old name in use; nothing when none is. */ -}}
{{- define "clearance.renamed" -}}
{{- range $r := include "clearance.renames" . | fromYamlArray -}}
{{- if include "clearance.rename" (dict "values" $.Values "r" $r) }}
  {{ $r.old }} -> {{ $r.new }}
{{- end -}}
{{- end -}}
{{- end -}}

{{- /* One entry of the list, on .Values. Renders something when the old name is in use. */ -}}
{{- define "clearance.rename" -}}
{{- if .r.keep -}}
{{- /* Not moved: the templates still read the old block, so it gets the defaults values.yaml no longer holds, also when it is null. */ -}}
{{- $name := .r.old -}}
{{- if not (kindIs "map" (index .values $name)) }}{{ $_ := set .values $name (dict) }}{{ end -}}
{{- $block := index .values $name -}}
{{- if kindIs "map" $block -}}
{{- $used := "" -}}
{{- range $k, $def := .r.default -}}
{{- if not (hasKey $block $k) }}{{ $_ := set $block $k $def }}{{ end -}}
{{- if include "clearance.isSet" (dict "map" $block "key" $k "def" $def) }}{{ $used = "set" }}{{ end -}}
{{- end -}}
{{- if eq $name "backstage" }}{{ include "clearance.backstageDeprecated" (dict "Values" .values) }}{{ else }}{{ $used }}{{ end -}}
{{- end -}}
{{- else -}}
{{- $path := .r.old -}}
{{- if .r.member }}{{ $path = printf "%s.%s" .r.old .r.member }}{{ end -}}
{{- $old := splitList "." $path -}}
{{- $src := .values -}}
{{- range initial $old }}{{ $src = index $src . | default dict }}{{ end -}}
{{- $new := splitList "." .r.new -}}
{{- $dst := .values -}}
{{- range initial $new -}}
{{- if not (kindIs "map" (index $dst .)) }}{{ $_ := set $dst . (dict) }}{{ end -}}
{{- $dst = index $dst . -}}
{{- end -}}
{{- include "clearance.move" (dict "src" $src "from" (last $old) "dst" $dst "to" (last $new) "def" .r.default "hasDef" true) -}}
{{- end -}}
{{- end -}}

{{- /* One setting, or one block member by member: src[from] onto dst[to], with the default def. */ -}}
{{- define "clearance.move" -}}
{{- if and (kindIs "map" .def) .def -}}
{{- $old := index .src .from -}}
{{- if not (kindIs "map" $old) }}{{ $old = dict }}{{ end -}}
{{- if not (kindIs "map" (index .dst .to)) }}{{ $_ := set .dst .to (dict) }}{{ end -}}
{{- $new := index .dst .to -}}
{{- $def := .def -}}
{{- range $k := concat (keys $def) (keys $old) | uniq | sortAlpha -}}
{{- include "clearance.move" (dict "src" $old "from" $k "dst" $new "to" $k "def" (index $def $k) "hasDef" (hasKey $def $k)) -}}
{{- end -}}
{{- else -}}
{{- $inUse := include "clearance.isSet" (dict "map" .src "key" .from "def" .def) -}}
{{- if and $inUse (not (include "clearance.isSet" (dict "map" .dst "key" .to "def" .def))) -}}
{{- $_ := set .dst .to (index .src .from) -}}
{{- else if and .hasDef (not (hasKey .dst .to)) (not (kindIs "invalid" .def)) -}}
{{- $_ := set .dst .to .def -}}
{{- end -}}
{{- $inUse -}}
{{- end -}}
{{- end -}}

{{- /* map[key] is there, is not null and is not def. */ -}}
{{- define "clearance.isSet" -}}
{{- if hasKey .map .key -}}
{{- $v := index .map .key -}}
{{- if not (kindIs "invalid" $v) }}{{ if ne (toJson $v) (toJson .def) }}set{{ end }}{{ end -}}
{{- end -}}
{{- end -}}

{{- /* signing and token.signingKey never change the key silently: with a member of both set, the two complete results (each
with its defaults) must be the same Secret and the same key, or the render stops. */ -}}
{{- define "clearance.signingNames" -}}
{{- $old := .Values.signing | default dict -}}
{{- $new := (.Values.token | default dict).signingKey | default dict -}}
{{- $sides := list -}}
{{- $set := list -}}
{{- range $side := list $old $new -}}
{{- $any := false -}}
{{- $result := dict -}}
{{- range $k, $def := dict "existingSecret" "" "key" "signing-key.pem" -}}
{{- if include "clearance.isSet" (dict "map" $side "key" $k "def" $def) }}{{ $any = true }}{{ $_ := set $result $k (index $side $k) }}{{ else }}{{ $_ := set $result $k $def }}{{ end -}}
{{- end -}}
{{- $set = append $set $any -}}
{{- $sides = append $sides $result -}}
{{- end -}}
{{- $o := index $sides 0 -}}
{{- $n := index $sides 1 -}}
{{- if and (index $set 0) (index $set 1) (ne (toJson $o) (toJson $n)) -}}
{{- fail (printf "signing and token.signingKey are both set and differ: signing gives Secret %q and key %q, token.signingKey gives Secret %q and key %q. Set the whole key under token.signingKey and remove signing" $o.existingSecret $o.key $n.existingSecret $n.key) -}}
{{- end -}}
{{- end -}}
