package main

// G-ARGO-9: the Argo CD gate passes the provider conformance suite (docs/provider-protocol.md). The adapter below is
// the test-only control interface in front of the real components, run in process: the plugin's Generate (the CMP:
// render, hash, find or register the change, stamp or inject the PreSync wait Job) and the agent's outcome handling
// (internal/providers/argocd/agent), with a fake Argo CD in between. The fake Argo CD syncs what the plugin emitted when it is
// cleared, applies it to the harness's target, and leaves the stamped objects and a finished operation for the agent.
// Nothing in either binary serves the control interface.

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jfillman/clearance/client"
	"github.com/jfillman/clearance/internal/conformance"
	"github.com/jfillman/clearance/internal/conformance/fakes"
	agent "github.com/jfillman/clearance/internal/providers/argocd/agent"
	"github.com/jfillman/clearance/internal/providers/argocd/waitname"
	"github.com/jfillman/clearance/internal/token"
)

const conformanceVersion = "0.0.0-conformance"

// fakeArgo is the protected cluster as the agent sees it: the Applications and the live objects Argo CD applied.
// Only what the outcome handler reads does anything.
type fakeArgo struct {
	mu   sync.Mutex
	objs map[string][]agent.ObjectDetail
	data map[string]map[string]string
}

func (k *fakeArgo) ProtectedNamespaces(context.Context) (map[string]map[string]string, error) {
	return map[string]map[string]string{"conformance": {}}, nil
}
func (k *fakeArgo) ListGrants(context.Context) ([]agent.Grant, error) { return nil, nil }
func (k *fakeArgo) CreateGrant(context.Context, agent.Grant) error    { return errors.New("not used") }
func (k *fakeArgo) UpdateGrant(context.Context, agent.Grant, agent.Grant) error {
	return errors.New("not used")
}
func (k *fakeArgo) DeleteGrant(context.Context, string, string) error { return errors.New("not used") }
func (k *fakeArgo) SetGrantValid(context.Context, string, string, bool, string, time.Time) error {
	return errors.New("not used")
}
func (k *fakeArgo) UpdateApplicationSource(context.Context, agent.Application, agent.SourceEdit) error {
	return errors.New("not used")
}
func (k *fakeArgo) GetApplicationSet(context.Context, string) (agent.AppSet, error) {
	return agent.AppSet{}, errors.New("not used")
}
func (k *fakeArgo) GrantSchemaFields(context.Context) (map[string]bool, error) {
	return nil, errors.New("not used")
}
func (k *fakeArgo) GetNamespaceLabels(context.Context, string) (map[string]string, error) {
	return nil, errors.New("not used")
}
func (k *fakeArgo) GetNamespace(context.Context, string) (agent.Object, error) {
	return agent.Object{}, errors.New("not used")
}
func (k *fakeArgo) SetNamespaceProtected(context.Context, string, bool) error {
	return errors.New("not used")
}
func (k *fakeArgo) ClusterScopes(context.Context) (map[string]bool, error) {
	return nil, errors.New("not used")
}
func (k *fakeArgo) ListApplications(context.Context) ([]agent.Application, string, error) {
	return nil, "1", nil
}
func (k *fakeArgo) WatchApplications(ctx context.Context, _ string, _ func(agent.Application)) error {
	<-ctx.Done()
	return nil
}
func (k *fakeArgo) ListObjects(_ context.Context, r agent.Resource, ns string) ([]agent.ObjectDetail, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	var out []agent.ObjectDetail
	for _, o := range k.objs[ns] {
		if strings.ToLower(o.Kind)+"s" == r.Plural {
			out = append(out, o)
		}
	}
	return out, nil
}
func (k *fakeArgo) GetData(_ context.Context, ns, name string) (map[string]string, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.data[ns+"/"+name], nil
}
func (k *fakeArgo) PutData(_ context.Context, ns, name string, d map[string]string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.data == nil {
		k.data = map[string]map[string]string{}
	}
	k.data[ns+"/"+name] = d
	return nil
}

// clearedFeed is clearance-api's signed feed with one cleared change. The harness's core signs no tokens for a deployment provider, so
// the key is the test's own.
type clearedFeed struct{ body, jwks []byte }

func (f clearedFeed) Keys(context.Context) ([]byte, error)         { return f.jwks, nil }
func (f clearedFeed) Feed(context.Context, string) ([]byte, error) { return f.body, nil }
func (f clearedFeed) Clearance(context.Context, string) ([]byte, error) {
	return nil, errors.New("not used") // the agent asks about tier 0 only
}

func newClearedFeed(id, app, env, cluster, commit string, objs []map[string]any) (agent.Feeds, error) {
	ctx, now := context.Background(), time.Now()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	signer, err := token.NewKeySigner(key)
	if err != nil {
		return nil, err
	}
	c := token.Claims{Type: token.Type, Issuer: "clearance", Subject: id, IssuedAt: now.Unix(), Expires: now.Add(15 * time.Minute).Unix(), Nonce: "n-" + id,
		Clearance: token.Clearance{ID: id, ClearedBy: "people", DecidedAt: now.UTC().Format(time.RFC3339)},
		Subjects:  token.Subjects{Kind: "manifest-tree", Repo: "example/gitops", Commit: commit},
		Target:    token.Target{Cluster: cluster, Env: env, App: app}, Tier: 2}
	for _, o := range objs {
		md, _ := o["metadata"].(map[string]any)
		c.Subjects.TreeRoot = strings.TrimPrefix(fmt.Sprint(annotations(o)[agent.AnnTree]), "sha256:")
		c.Objects = append(c.Objects, token.Object{APIVersion: fmt.Sprint(o["apiVersion"]), Kind: fmt.Sprint(o["kind"]), Namespace: "conformance",
			Name: fmt.Sprint(md["name"]), Rendered: fmt.Sprint(annotations(o)[agent.AnnRendered]), Changed: true, Op: "added"})
	}
	tk, err := token.Issue(ctx, signer, c)
	if err != nil {
		return nil, err
	}
	digest, err := token.PayloadDigest(tk.Envelope)
	if err != nil {
		return nil, err
	}
	signed, err := token.SignFeed(ctx, signer, token.Feed{Type: token.FeedType, Issuer: "clearance", Cluster: cluster, Epoch: "conformance", Seq: 1,
		IssuedAt: now.Unix(), Expires: now.Add(5 * time.Minute).Unix(), RecordsSeq: 1,
		Entries: []token.FeedEntry{{ChangeID: id, Nonce: c.Nonce, Expires: c.Expires, PayloadSHA256: digest}}})
	if err != nil {
		return nil, err
	}
	jwk, err := token.PublicJWK(signer.Public())
	if err != nil {
		return nil, err
	}
	var f clearedFeed
	if f.jwks, err = json.Marshal(token.JWKS{Keys: []token.JWK{jwk}}); err != nil {
		return nil, err
	}
	f.body, err = json.Marshal(map[string]any{"cluster": cluster, "seq": 1, "feed": signed, "tokens": []map[string]any{{"change_id": id, "dsse": tk.Envelope}}})
	return f, err
}

// recordingCore is the agent's core, noting each record's claimed source.provider and the change it names.
type recordingCore struct {
	*agent.HTTPCore
	mu        sync.Mutex
	providers []string
	changes   []string
}

func (c *recordingCore) Record(ctx context.Context, req *client.RecordRequest) (*client.RecordRef, error) {
	if src, ok := req.Record.Source["provider"].(string); ok {
		c.mu.Lock()
		c.changes = append(c.changes, fmt.Sprint(req.Record.Change["id"]))
		c.providers = append(c.providers, src)
		c.mu.Unlock()
	}
	return c.HTTPCore.Record(ctx, req)
}

func (c *recordingCore) claimed() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.providers...)
}

// streamObjects reads the plugin's output: JSON documents after "---" lines.
func streamObjects(stream []byte) ([]map[string]any, error) {
	var objs []map[string]any
	for _, doc := range strings.Split(string(stream), "\n---\n") {
		doc = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(doc), "---"))
		if doc == "" {
			continue
		}
		var o map[string]any
		if err := json.Unmarshal([]byte(doc), &o); err != nil {
			return nil, err
		}
		objs = append(objs, o)
	}
	return objs, nil
}

// withoutHooks is the plugin's output as Argo CD applies it to the target: a hook runs beside the application's objects and is not one of
// them, and the wait Job that is no hook has ended. A render shortly after a clear still carries them (heldclear.go).
func withoutHooks(stream string) string {
	docs := strings.SplitAfter(stream, "\n---\n")
	kept := docs[:0]
	for _, doc := range docs {
		objs, err := streamObjects([]byte(doc))
		if err == nil && len(objs) == 1 && (annotations(objs[0])["argocd.argoproj.io/hook"] != nil || isWaitObject(objs[0])) {
			continue
		}
		kept = append(kept, doc)
	}
	return strings.Join(kept, "")
}

// isWaitObject is the wait Job that is no hook, or its ConfigMap, by its name.
func isWaitObject(o map[string]any) bool {
	md, _ := o["metadata"].(map[string]any)
	name, _ := md["name"].(string)
	return waitname.IsSync(name)
}

func annotations(o map[string]any) map[string]any {
	md, _ := o["metadata"].(map[string]any)
	ann, _ := md["annotations"].(map[string]any)
	return ann
}

// argoAdapter is the Argo CD gate (the plugin and the agent) as a conformance provider.
func argoAdapter() (*fakes.Adapter, *recordingCore) {
	rc := &recordingCore{}
	var ad *fakes.Adapter
	ad = fakes.NewAdapter(conformance.Info{Name: agent.ProviderName, Version: conformanceVersion, Flow: conformance.FlowPushedTree,
		Stamps: []string{AnnRendered, AnnTree, AnnGrant, AnnRelease}},
		func(ctx context.Context, a conformance.ApplyRequest, p fakes.Progress) {
			var ch struct{ App, Env, Cluster, Repo, Head string }
			if err := json.Unmarshal(a.Change, &ch); err != nil {
				p.Failed("the change: " + err.Error())
				return
			}
			dir, err := os.MkdirTemp("", "argo-conformance-")
			if err != nil {
				p.Failed(err.Error())
				return
			}
			defer os.RemoveAll(dir)
			tokenFile := filepath.Join(dir, "token")
			if err := os.WriteFile(tokenFile, []byte(a.Core.Bearer), 0o600); err != nil {
				p.Failed(err.Error())
				return
			}
			// What Argo CD gives the plugin for the Application <app>-<env>, and what the sidecar is set to.
			appName := ch.App + "-" + ch.Env
			vars := map[string]string{
				"ARGOCD_APP_NAME": appName, "ARGOCD_APP_NAMESPACE": "conformance", "ARGOCD_APP_REVISION": ch.Head,
				"ARGOCD_APP_SOURCE_REPO_URL": "https://github.com/" + ch.Repo + ".git",
				"PARAM_APP":                  ch.App, "PARAM_ENV": ch.Env, "PARAM_CLUSTER": ch.Cluster,
				"CLEARANCE_URL": a.Core.URL, "CLEARANCE_TOKEN_FILE": tokenFile, "CLEARANCE_CMP_CACHE_DIR": filepath.Join(dir, "cache"),
				"CLEARANCE_WAIT_IMAGE": "registry.invalid/clearance-wait:conformance",
			}
			cfg, err := ParseConfig(func(k string) string { return vars[k] })
			if err != nil {
				p.Failed(err.Error())
				return
			}
			cc, err := client.New(client.Options{BaseURL: a.Core.URL, Token: client.FileToken(tokenFile), Provider: a.Provider,
				Timeout: 10 * time.Second, UserAgent: "clearance-argocd-cmp"})
			if err != nil {
				p.Failed(err.Error())
				return
			}
			// helm template is the one tool the render needs: the harness's manifest is its output.
			exec := func(_ context.Context, _, name string, _ ...string) ([]byte, error) {
				if name != "helm" {
					return nil, fmt.Errorf("unexpected %s", name)
				}
				return []byte(a.Manifest), nil
			}
			deps := Deps{Exec: exec, Core: cc, Cache: Cache{Dir: cfg.CacheDir}, Now: time.Now, Stderr: io.Discard}

			// Argo CD refreshes the Application: the plugin renders, and the sync waits while the change holds. Argo CD keeps that
			// render and applies it when the wait has ended, so what is applied then has no change id on its objects.
			var kept []byte
			var heldID string
			for {
				var stream bytes.Buffer
				outcome, err := Generate(ctx, deps, cfg, dir, &stream)
				if err != nil {
					p.Refused("the plugin refused: " + err.Error()) // ComparisonError: nothing syncs
					return
				}
				objs, err := streamObjects(stream.Bytes())
				if err != nil {
					p.Failed(err.Error())
					return
				}
				if outcome == Held {
					for _, o := range objs {
						if o["kind"] == "Job" {
							heldID = fmt.Sprint(annotations(o)["clearance.hangar.io/change"])
							p.ChangeID(heldID)
						}
					}
					kept = bytes.Clone(stream.Bytes())
					p.Holding()
					select {
					case <-ctx.Done():
						p.Refused("gave up waiting: " + ctx.Err().Error())
						return
					case <-time.After(time.Duration(a.PollIntervalMS) * time.Millisecond):
					}
					continue
				}

				// Cleared: the sync applies what the plugin emitted, or the kept render when the change was held.
				var feeds agent.Feeds
				applied := stream.String()
				if kept != nil {
					applied = string(kept)
					if objs, err = streamObjects(kept); err != nil {
						p.Failed(err.Error())
						return
					}
					objs = slices.DeleteFunc(objs, func(o map[string]any) bool {
						return annotations(o)["argocd.argoproj.io/hook"] != nil || isWaitObject(o)
					})
					if feeds, err = newClearedFeed(heldID, ch.App, ch.Env, ch.Cluster, ch.Head, objs); err != nil {
						p.Failed("the grant feed: " + err.Error())
						return
					}
				}
				_, aerr := ad.ApplyTarget(ctx, a, withoutHooks(applied))
				if aerr != nil {
					p.Failed("the target refused: " + aerr.Error())
					return
				}
				kube := &fakeArgo{objs: map[string][]agent.ObjectDetail{}}
				for _, o := range objs {
					md, _ := o["metadata"].(map[string]any)
					ann := map[string]string{agent.AnnTracking: appName + ":apps/Deployment:conformance/web"}
					for k, v := range annotations(o) {
						ann[k] = fmt.Sprint(v)
					}
					kube.objs["conformance"] = append(kube.objs["conformance"], agent.ObjectDetail{Object: agent.Object{
						APIVersion: fmt.Sprint(o["apiVersion"]), Kind: fmt.Sprint(o["kind"]), Namespace: "conformance",
						Name: fmt.Sprint(md["name"]), UID: "uid-" + a.ID, Annotations: ann, Manager: "argocd-controller"}})
					if kept == nil {
						p.ChangeID(ann[agent.AnnGrant])
					} else if ann[agent.AnnGrant] != "" {
						p.Failed("a render of a held change names a change")
						return
					}
				}
				// The agent sees the finished operation and posts the outcome.
				core := &recordingCore{HTTPCore: &agent.HTTPCore{Client: cc, Feeds: agent.HTTPFeeds{Base: a.Core.URL, Token: client.FileToken(tokenFile)}}}
				ag, err := agent.New(agent.Config{AppLabel: testAppLabel, EnvLabel: testEnvLabel, ReleaseAnnotation: testReleaseAnn, Cluster: ch.Cluster, Environment: ch.Env, Version: conformanceVersion,
					ArgoNamespace: "argocd", StateNS: "clearance-system", Projects: []string{"*"}}, kube, feeds, core, nil,
					slog.New(slog.NewTextHandler(io.Discard, nil)))
				if err == nil {
					err = ag.Load(ctx)
				}
				if err == nil {
					now := time.Now().UTC()
					err = ag.HandleApplication(ctx, agent.Application{Namespace: "argocd", Name: appName, UID: "uid-" + a.ID,
						Labels:  map[string]string{testAppLabel: ch.App, testEnvLabel: ch.Env},
						Project: "default", DestNS: "conformance", SyncState: "Synced", Health: "Healthy", Revisions: []string{ch.Head},
						Op: &agent.Operation{Phase: "Succeeded", StartedAt: now.Format(time.RFC3339), FinishedAt: now.Add(time.Second).Format(time.RFC3339),
							Revisions: []string{ch.Head}}})
				}
				if err != nil {
					p.Failed("the agent's outcome: " + err.Error())
					return
				}
				rc.mu.Lock()
				rc.providers = append(rc.providers, core.claimed()...)
				rc.mu.Unlock()
				if got := ag.Provider(); len(core.claimed()) == 0 || core.claimed()[0] != got {
					p.Failed(fmt.Sprintf("the agent named itself %v, not %s", core.claimed(), got))
					return
				}
				if kept != nil && (len(core.changes) != 1 || core.changes[0] != heldID) {
					p.Failed(fmt.Sprintf("the outcome of a held change's render names %v, not %s", core.changes, heldID))
					return
				}
				p.Applied(nil)
				return
			}
		})
	return ad, rc
}

// TestArgoConformance: the plugin holds a tree nobody cleared (the PreSync wait Job, nothing applied), stamps and syncs
// it once a person clears it (Argo CD applies the render it kept from the hold, and the outcome names the change), finds a tree a pull request's check cleared by policy, and refuses a denied or expired
// one; the agent's outcome carries the cleared tree's digest and names argocd-agent/<version>.
func TestArgoConformance(t *testing.T) {
	ad, rc := argoAdapter()
	srv := httptest.NewServer(ad.Handler())
	t.Cleanup(func() { ad.Close(); srv.Close() })
	rep, err := conformance.Run(context.Background(), conformance.Options{Provider: srv.URL, Role: conformance.RoleDeployment,
		Timeout: 30 * time.Second, HoldWindow: 300 * time.Millisecond, PollInterval: 20 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	rep.Print(&out)
	t.Log("\n" + out.String())
	if !rep.Pass {
		t.Fatalf("conformance failed: %v", rep.Failed())
	}
	if rep.Provider.Name != "argocd-agent" || rep.Provider.Version != conformanceVersion {
		t.Fatalf("provider %+v", rep.Provider)
	}
	// Two outcomes were applied (held then cleared, and cleared by policy): each named the agent's own identity.
	got := rc.providers
	if len(got) != 2 || got[0] != "argocd-agent/"+conformanceVersion || got[1] != got[0] {
		t.Fatalf("the agent's records named %v", got)
	}
}
