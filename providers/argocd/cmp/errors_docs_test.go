package main

import (
	"flag"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

//go:generate go test -run TestErrorCodeTableIsGenerated -update-docs .

// updateDocs rewrites the error codes table in docs/install-argocd-plugin/troubleshooting.md from Codes and codeDocs.
var updateDocs = flag.Bool("update-docs", false, "rewrite the error codes table in docs/install-argocd-plugin/troubleshooting.md")

// codeDoc is the guide's text for one code: what it means and what to do. The code and the class in a row come from
// Codes (errors.go), so a new code must be added there and here, and the table follows.
type codeDoc struct{ means, do string }

var codeDocs = map[string]codeDoc{
	CodeFaultPanic: {
		`The plugin panicked (a bug); it was recovered.`,
		`Report it with the detail line.`,
	},
	CodeFaultInternal: {
		`The plugin's own failure with no more specific code: its scratch files, writing the output, an unexpected error.`,
		"Check the pod's `/tmp` (full, read-only); report it if it persists.",
	},
	CodeFaultTool: {
		"`helm`, `kustomize` or `git` could not be started, or was killed by a signal (out of memory).",
		"Check the image and the container's memory limit. With `CLEARANCE_CMP_TOOLS_DIR`, check that directory: the message names the file, and `doctor` checks both programs.",
	},
	CodeFaultTimeout: {
		"The render ran out of time: its wall time (`CLEARANCE_CMP_RENDER_TIMEOUT`), or the time left before the core's reserved call.",
		"Check egress to the chart repository; see `CLEARANCE_CMP_RENDER_TIMEOUT` and `CLEARANCE_CMP_CALL_TIMEOUT`.",
	},
	CodeFaultSandbox: {
		"`CLEARANCE_CMP_NETNS=require` and the private network namespace cannot be created, or `CLEARANCE_CMP_FS_SANDBOX=require` and Landlock is unavailable, or (at start) the render steps' processes cannot be contained (`PR_SET_CHILD_SUBREAPER` refused, `/proc` unreadable).",
		"Fix the seccomp profile or the kernel, or set `try`.",
	},
	CodeFaultBusy: {
		"Every render slot (`CLEARANCE_CMP_MAX_RENDERS`) stayed busy for the render's whole wall time.",
		"Raise `CLEARANCE_CMP_MAX_RENDERS` or the repo-server's resources; check for slow renders.",
	},
	CodeFaultConfig: {
		"A sidecar setting is missing or malformed (including `CLEARANCE_CHART_REPOS` unset).",
		"Run `doctor`; fix the named setting.",
	},
	CodeFaultToken: {
		`The token file could not be read; nothing was sent.`,
		"Check the projected token volume; `doctor` `token`.",
	},
	CodeFaultCoreResponse: {
		`The core answered something the plugin cannot read.`,
		"Check `CLEARANCE_URL` points at the core, not a proxy page.",
	},
	CodeFaultWaitImage: {
		"A change is held for people but `CLEARANCE_WAIT_IMAGE` is not set, so no wait Job.",
		"Set `CLEARANCE_WAIT_IMAGE`; the `hold:` line links the change.",
	},
	CodeDepChartUnreachable: {
		"`git` or the chart's host could not be reached to resolve the tag, and the fetch failed.",
		`Check the chart host and egress.`,
	},
	CodeDepChartFetch: {
		`The chart's tag resolved on the remote but the fetch then failed.`,
		`Check the chart host; retry.`,
	},
	CodeRenderParams: {
		"A plugin parameter (`PARAM_*`) or Argo CD variable is missing or malformed.",
		"Fix the Application's `plugin.parameters`.",
	},
	CodeRenderRefused: {
		`A source the platform does not allow, or a symlink or path that leaves its repository.`,
		"Fix the source or list it in `CLEARANCE_CHART_REPOS`.",
	},
	CodeRenderFetch: {
		`The chart's tag does not exist on its repository (or no lookup ran and the clone failed).`,
		"Check `chartRevision`; the sidecar has no git credential.",
	},
	CodeRenderHelm: {
		"`helm template` failed on the chart and values.",
		"Fix the chart or values; vendor dependencies under `charts/`.",
	},
	CodeRenderKustomize: {
		"`kustomize build` failed.",
		`Fix the kustomization; keep bases in the repository.`,
	},
	CodeRenderSources: {
		`Generic mode: the Application's sources do not render, or use a feature the plugin refuses. Generic mode does not tell an unreachable host from a bad source.`,
		`Fix the source, or leave the app ungated.`,
	},
	CodeRenderTree: {
		`The render cannot be hashed: no objects, too many, a duplicate, an ambiguous YAML scalar.`,
		`Fix the render; quote the scalar.`,
	},
	CodeRenderRevision: {
		"`ARGOCD_APP_REVISION` is not a full commit, or the source repository has no owner/name.",
		`Refresh the Application.`,
	},
	CodeRenderLimitCPU: {
		"A render step used more CPU time than `CLEARANCE_CMP_RENDER_MAX_CPU`.",
		`Fix a runaway template, or raise the setting.`,
	},
	CodeRenderLimitMem: {
		"A render step needed more memory than `CLEARANCE_CMP_RENDER_MAX_MEMORY`.",
		`Raise the setting (and the container's memory limit), or shrink the render.`,
	},
	CodeRenderLimitOut: {
		"A step's output, or the rendered manifests, went over `CLEARANCE_CMP_RENDER_MAX_OUTPUT`.",
		`Shrink the render, or raise the setting.`,
	},
	CodeRenderLimitTemp: {
		"The render's scratch space, or one file in it, went over `CLEARANCE_CMP_RENDER_MAX_TEMP`.",
		`Shrink the chart repository's checkout, or raise the setting.`,
	},
	CodeRefusedDenied: {
		`The change is denied.`,
		"Open the `hold:` link.",
	},
	CodeRefusedExpired: {
		`The change's clearance expired.`,
		"Open the `hold:` link; clear it again.",
	},
	CodeRefusedSuperseded: {
		`A newer change replaced it.`,
		`Sync the newer commit.`,
	},
	CodeRefusedException: {
		`The change is under a deploy exception, not cleared.`,
		"Open the `hold:` link.",
	},
	CodeRefusedDegraded: {
		`The change is in degraded mode, not cleared.`,
		"Open the `hold:` link.",
	},
	CodeRefusedState: {
		`The change is in another state that does not sync.`,
		"Open the `hold:` link.",
	},
	CodeRefusedOutageHold: {
		"The core is unreachable, and no unexpired cleared render of the tree under an `allow-and-record` tier is remembered.",
		"Restore the core; `doctor` `core`.",
	},
	CodeRefusedByCore: {
		`The core refused the registration (4xx): the token's audience, not a verifier, a bad request.`,
		"See the messages below; `doctor` `core-auth`.",
	},
	CodeRefusedToken: {
		`The change is cleared, but its clearance token is missing, is not signed by a trusted key, has expired, or is for another tree, app, environment, cluster or repository.`,
		"Check the trusted key against the core's; `doctor` `trusted-key`. A core without a signing key sends no token.",
	},
	CodeRefusedAnswer: {
		`The core answered about another app, environment, cluster, repository or tree than the plugin asked about.`,
		"Check that `CLEARANCE_URL` is your core.",
	},
	CodeRefusedNotAdopted: {
		"The Application was created in the adoption form (`adopt: \"true\"`), and the Argo CD agent has not adopted it yet. Nothing is rendered until it has.",
		"Wait for the agent's next pass. If it stays, read the agent's status for the Application (`optin.json` in its state ConfigMap).",
	},
}

const (
	tableBegin = "<!-- BEGIN cmp-error-codes (generated by go generate ./providers/argocd/cmp; do not edit by hand) -->"
	tableEnd   = "<!-- END cmp-error-codes -->"
)

// errorCodeTable is the table: by class (fault, dependency, render, refusal), then by code.
func errorCodeTable(t *testing.T) string {
	t.Helper()
	codeList := make([]string, 0, len(Codes))
	for code := range Codes {
		codeList = append(codeList, code)
	}
	sort.Strings(codeList)
	var b strings.Builder
	b.WriteString("| Code | Class | Means | Do |\n|---|---|---|---|\n")
	for _, class := range []ErrClass{ClassFault, ClassDep, ClassRender, ClassRefusal} {
		for _, code := range codeList {
			if Codes[code] != class {
				continue
			}
			d, ok := codeDocs[code]
			if !ok || d.means == "" || d.do == "" {
				t.Fatalf("%s has no entry in codeDocs (errors_docs_test.go): add its meaning and what to do", code)
			}
			b.WriteString("| `" + code + "` | " + string(class) + " | " + d.means + " | " + d.do + " |\n")
		}
	}
	return b.String()
}

// TestErrorCodeTableIsGenerated fails when the guide's table is not exactly what Codes and codeDocs produce, so a code
// cannot be missing from it or described differently there. `go generate ./providers/argocd/cmp` rewrites it.
func TestErrorCodeTableIsGenerated(t *testing.T) {
	for code := range Codes {
		if _, ok := codeDocs[code]; !ok {
			t.Errorf("%s has no entry in codeDocs", code)
		}
	}
	for code := range codeDocs {
		if _, ok := Codes[code]; !ok {
			t.Errorf("codeDocs has %s, which is not a code", code)
		}
	}
	path := filepath.Join("..", "..", "..", "docs", "install-argocd-plugin", "troubleshooting.md")
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	doc := string(b)
	i, j := strings.Index(doc, tableBegin), strings.Index(doc, tableEnd)
	if i < 0 || j < i {
		t.Fatalf("the guide has no %q ... %q block around the error codes table", tableBegin, tableEnd)
	}
	want := doc[:i+len(tableBegin)] + "\n" + errorCodeTable(t) + doc[j:]
	if want == doc {
		return
	}
	if *updateDocs {
		if err := os.WriteFile(path, []byte(want), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	t.Fatal("the error codes table in docs/install-argocd-plugin/troubleshooting.md is out of date: run `go generate ./providers/argocd/cmp`")
}
