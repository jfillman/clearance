package main

import (
	"errors"
	"fmt"
	"net/url"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/jfillman/clearance/internal/argosrc"
	"github.com/jfillman/clearance/internal/product"
	"github.com/jfillman/clearance/internal/statusurl"
	"github.com/jfillman/clearance/internal/token/trust"
)

// Config is everything one `generate` run knows: what Argo CD says (ARGOCD_APP_*), the Application's plugin
// parameters (PARAM_*, set by the tenant-onboarding ApplicationSet) and the sidecar's own settings (CLEARANCE_*).
type Config struct {
	// From Argo CD.
	AppName     string   // ARGOCD_APP_NAME: the Helm release name (D26: the release name is the Application)
	Destination string   // ARGOCD_APP_NAMESPACE: the destination namespace, set on every namespaced object
	Revision    string   // ARGOCD_APP_REVISION: the commit Argo syncs (the merge commit, not a PR head)
	SourceRepo  string   // ARGOCD_APP_SOURCE_REPO_URL: the gitops repository (the plugin's own source)
	SourcePath  string   // ARGOCD_APP_SOURCE_PATH
	SourceRev   string   // ARGOCD_APP_SOURCE_TARGET_REVISION: the carrier source's targetRevision as written ("" is HEAD)
	Project     string   // ARGOCD_APP_PROJECT_NAME
	KubeVersion string   // KUBE_VERSION: the destination cluster's Kubernetes version (set by Argo CD for a plugin)
	APIVersions []string // KUBE_API_VERSIONS: its API versions, comma separated in the environment

	// Plugin parameters.
	Adopt        string   // the adoption form: the Application waits for the agent to write its source (adoptErr)
	Switched     string   // the agent's own mark on a source it wrote; read only to refuse it beside Adopt
	App          string   // the app (the change's `app`)
	Env          string   // the environment
	Cluster      string   // the cluster
	ChartRepo    string   // the chart's repository; empty = the chart is in the source directory itself
	ChartRev     string   // its tag
	ChartPath    string   // the chart's directory in that repository
	ValueFiles   []string // paths in the gitops repository, in order; a missing one is skipped
	ValuesJSON   string   // the platform's injected values (what the ApplicationSet gives a Helm source as valuesObject)
	KustomizeDir string   // an optional kustomize directory rendered beside the chart (the tenant's configmap/)
	ExtraCluster []string // more cluster-scoped kinds

	// Sources is the generic mode (G-ARGO-10b): the Application's original spec.sources as a JSON array, taken
	// unchanged (docs/gate.md, "Rendering any source"). Set, it replaces ChartRepo/ChartRev/ChartPath/ValueFiles/
	// ValuesJSON/KustomizeDir, none of which may then be set.
	Sources               string
	KustomizeBuildOptions string // argocd-cm's kustomize.buildOptions, when the cluster sets any

	// The sidecar.
	AllowedRepos []string // CLEARANCE_CHART_REPOS: the repositories a chart may be fetched from (repos.go); platform-set, never a parameter
	CoreURL      string
	TokenFile    string
	CacheDir     string
	CacheTTL     time.Duration
	// The caches of the hardening track (docs/gate.md, "Caches"): the chart fetch cache (fetchcache.go; a zero
	// ChartCache is off) and the pre-render cache (renderCache.go; a zero RenderCacheTTL is off).
	ChartCache     ChartCache
	RenderCacheTTL time.Duration
	// LKG is the last-known-good fallback (lkg.go; CLEARANCE_CMP_LAST_KNOWN_GOOD, off by default): a plugin fault before
	// the decision, or an unreachable chart host, serves the render last cleared for exactly these inputs, once the core confirms it.
	LKG             bool
	LinkBase        string // CLEARANCE_CMP_LINK_BASE: the web UI's base; a refusal links LinkBase/changes/<id> ("" links the core's record)
	chartLooked     bool   // Generate already asked the remote for chartCommit (it may have got no answer)
	chartCommit     string // what the chart's tag resolved to this run, when Generate asked (unexported: never a parameter)
	chartLookupErr  error  // the lookup itself failed (git or the chart host unreachable), when Generate asked
	WaitImage       string
	WaitHost        string // "ip=host1,host2": a hostAlias for the wait Job's pod
	CAFile          string // CLEARANCE_CA_FILE: extra root certificates (PEM) for an https CLEARANCE_URL
	StatusURL       string // CLEARANCE_STATUS_URL: the base URL the wait Job reads the core's /readyz from (the core's readiness-only Service); "" the wait reads it through CLEARANCE_URL
	WaitCAConfigMap string // CLEARANCE_WAIT_CA_CONFIGMAP: a ConfigMap (key ca.crt) in each destination namespace the wait Job mounts as its CA; "" none
	WaitTimeout     time.Duration
	PodIDs          string        // CLEARANCE_POD_IDS: fixed (default) pins the wait Job to uid and gid 65532; platform omits them for the platform to assign
	WaitSyncJob     bool          // CLEARANCE_WAIT_SYNC_JOB: on (default) adds the wait Job that is no hook (syncjob.go)
	RegisterWait    time.Duration // how long one call to the core may take
	Netns           string        // CLEARANCE_CMP_NETNS: try (default), require or off (netns.go)
	FSSandbox       string        // CLEARANCE_CMP_FS_SANDBOX: try (default), require or off (fssandbox.go)
	ToolsDir        string        // CLEARANCE_CMP_TOOLS_DIR: where helm and kustomize come from; "" the image's own (toolsdir.go)
	GlobEngine      string        // CLEARANCE_ARGOCD_GLOB: 3.5 (default) or 3.6, the matcher of a Directory source's include and exclude (globengine.go)
	Mode            string        // CLEARANCE_CMP_MODE: enforce (default) or record-only (mode.go)
	Limits          Limits        // the render limits (limits.go); the zero value is DefaultLimits
	// Trust is whose signature a cleared answer needs (trust.go; CLEARANCE_TRUSTED_KEY_FILE and the three beside it).
	Trust trust.Trust
	// Product is the product-domain migration (N-7; CLEARANCE_PRODUCT_DOMAIN, CLEARANCE_DOMAIN_STEP): which prefixes the
	// stamp is written under. The zero value is the legacy prefix only, as before.
	Product product.Migration
	// AppLabel, EnvLabel and ReleaseAnnotation are the platform's three vocabulary settings (CLEARANCE_APP_LABEL,
	// CLEARANCE_ENV_LABEL, CLEARANCE_RELEASE_ANNOTATION), the same three the agent reads, so one install can carry the
	// same triple on both. Empty is the built-in fallback. The plugin takes the app and environment as parameters
	// (PARAM_APP, PARAM_ENV) and so reads only ReleaseAnnotation: the annotation a chart renders its release id under
	// (empty: no object's annotation is read, and the release id is the one from the value files, else none).
	AppLabel, EnvLabel, ReleaseAnnotation string
}

var (
	sha40 = regexp.MustCompile(`^[0-9a-f]{40}$`)
	// subdomainRx is a Kubernetes DNS subdomain (a ConfigMap name: dots allowed, up to 253 characters).
	subdomainRx = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`)
	nameRx      = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	revRx       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/+-]{0,200}$`)
	hostRx      = regexp.MustCompile(`^[0-9a-fA-F:.]+=[A-Za-z0-9.,-]+$`)
	imageRx     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/:@-]{0,300}$`)
)

// ParseConfig reads the environment (get returns "" for unset).
func ParseConfig(get func(string) string) (Config, error) {
	p := func(name string) string { return strings.TrimSpace(get("PARAM_" + strings.ToUpper(name))) }
	c := Config{
		AppName: get("ARGOCD_APP_NAME"), Destination: get("ARGOCD_APP_NAMESPACE"), Revision: get("ARGOCD_APP_REVISION"),
		SourceRepo: get("ARGOCD_APP_SOURCE_REPO_URL"), SourcePath: get("ARGOCD_APP_SOURCE_PATH"),
		SourceRev: get("ARGOCD_APP_SOURCE_TARGET_REVISION"),
		Project:   get("ARGOCD_APP_PROJECT_NAME"), KubeVersion: strings.TrimSpace(get("KUBE_VERSION")),
		Sources: strings.TrimSpace(get("PARAM_SOURCES")), KustomizeBuildOptions: p("kustomizeBuildOptions"),
		Adopt: p("adopt"), Switched: p("switched"),
		App: p("app"), Env: p("env"), Cluster: p("cluster"), ChartRepo: p("chartRepo"), ChartRev: p("chartRevision"),
		ChartPath: p("chartPath"), ValuesJSON: p("valuesJson"), KustomizeDir: p("kustomizeDir"),
		CoreURL: get("CLEARANCE_URL"), TokenFile: orDefault(get("CLEARANCE_TOKEN_FILE"), "/var/run/secrets/tokens/clearance"),
		CacheDir:     orDefault(get("CLEARANCE_CMP_CACHE_DIR"), "/tmp/clearance-cmp-cache"),
		AllowedRepos: ParseRepoList(get("CLEARANCE_CHART_REPOS")),
		WaitImage:    get("CLEARANCE_WAIT_IMAGE"), WaitHost: get("CLEARANCE_WAIT_HOST_ALIAS"),
		CAFile: get("CLEARANCE_CA_FILE"), WaitCAConfigMap: get("CLEARANCE_WAIT_CA_CONFIGMAP"),
		StatusURL: get("CLEARANCE_STATUS_URL"),
		ToolsDir:  get(ToolsDirEnv), // not trimmed: a blank value is refused below, never read as unset
		PodIDs:    orDefault(strings.TrimSpace(get(PodIDsEnv)), PodIDsFixed),
		LinkBase:  strings.TrimRight(strings.TrimSpace(get("CLEARANCE_CMP_LINK_BASE")), "/"),
	}
	// Before any other setting is read: an Application that waits for the agent waits whatever state the sidecar is in, and its
	// answer is never a fault, which could be answered with an earlier render.
	if err := c.adoptErr(); err != nil {
		return c, err
	}
	for _, f := range strings.Split(p("valueFiles"), ",") {
		if f = strings.TrimSpace(f); f != "" {
			c.ValueFiles = append(c.ValueFiles, f)
		}
	}
	for _, k := range strings.Split(p("clusterScopedKinds"), ",") {
		if k = strings.TrimSpace(k); k != "" {
			c.ExtraCluster = append(c.ExtraCluster, k)
		}
	}
	for _, v := range strings.Split(get("KUBE_API_VERSIONS"), ",") {
		if v = strings.TrimSpace(v); v != "" {
			c.APIVersions = append(c.APIVersions, v)
		}
	}
	var err error
	// The domain as given, with no default: main and doctor refuse an unnamed one (DomainUnnamed) before a render.
	if c.Product, err = product.NewMigration(get(product.EnvDomain), get(product.EnvStep)); err != nil {
		return c, err
	}
	c.AppLabel, c.EnvLabel = strings.TrimSpace(get("CLEARANCE_APP_LABEL")), strings.TrimSpace(get("CLEARANCE_ENV_LABEL"))
	c.ReleaseAnnotation = strings.TrimSpace(get("CLEARANCE_RELEASE_ANNOTATION"))
	if c.Product.Reserved(c.ReleaseAnnotation) {
		return c, fmt.Errorf("CLEARANCE_RELEASE_ANNOTATION %q is in the gate's own key space (the stamp keys are written and stripped by the plugin, so the chart's annotation would never be read): name the chart's own annotation", c.ReleaseAnnotation)
	}
	for k, v := range map[string]string{"CLEARANCE_APP_LABEL": c.AppLabel, "CLEARANCE_ENV_LABEL": c.EnvLabel, "CLEARANCE_RELEASE_ANNOTATION": c.ReleaseAnnotation} {
		if !argosrc.ValidKey(v) {
			return c, fmt.Errorf("%s %q is not a Kubernetes qualified name (an optional DNS-subdomain prefix, a slash, then a name); leave it empty for the built-in fallback", k, v)
		}
	}
	if c.Netns, err = ParseNetns(get(NetnsEnv)); err != nil {
		return c, err
	}
	if c.FSSandbox, err = ParseFSSandbox(get(FSSandboxEnv)); err != nil {
		return c, err
	}
	if c.LKG, err = ParseLKG(get(LKGEnv)); err != nil {
		return c, err
	}
	if c.WaitSyncJob, err = ParseSyncJob(get(SyncJobEnv)); err != nil {
		return c, err
	}
	if c.GlobEngine, err = ParseGlobEngine(get(GlobEngineEnv)); err != nil {
		return c, err
	}
	if c.Mode, err = ParseMode(get(ModeEnv)); err != nil {
		return c, err
	}
	if c.Trust, err = trust.FromEnv(get); err != nil {
		return c, err
	}
	dur := func(name string, def time.Duration) time.Duration {
		v := get(name)
		if v == "" || err != nil {
			return def
		}
		d, e := time.ParseDuration(v)
		if e != nil || d <= 0 {
			err = fmt.Errorf("%s is a positive duration, got %q", name, v)
		}
		return d
	}
	num := func(name string, def int64) int64 {
		v := get(name)
		if v == "" || err != nil {
			return def
		}
		n, e := strconv.ParseInt(v, 10, 64)
		if e != nil || n < 0 {
			err = fmt.Errorf("%s is a non-negative integer (0 turns the cache off), got %q", name, v)
		}
		return n
	}
	c.CacheTTL = dur("CLEARANCE_CMP_CACHE_TTL", 2*time.Minute)
	if v := strings.TrimSpace(get("CLEARANCE_CMP_RENDER_CACHE_TTL")); v == "0" || v == "0s" {
		c.RenderCacheTTL = 0 // off
	} else {
		c.RenderCacheTTL = dur("CLEARANCE_CMP_RENDER_CACHE_TTL", 15*time.Minute)
	}
	chartBytes, chartEntries := num("CLEARANCE_CMP_CHART_CACHE_MAX_BYTES", 512<<20), num("CLEARANCE_CMP_CHART_CACHE_MAX_ENTRIES", 32)
	c.WaitTimeout = dur("CLEARANCE_WAIT_TIMEOUT", 24*time.Hour)
	c.RegisterWait = dur("CLEARANCE_CMP_CALL_TIMEOUT", 20*time.Second)
	if err != nil {
		return c, err
	}
	var limitErrs []error
	c.Limits, limitErrs = parseLimits(get, c.RegisterWait)
	if c.CacheDir != "" && chartBytes > 0 && chartEntries > 0 {
		c.ChartCache = ChartCache{Dir: filepath.Join(c.CacheDir, "charts"), MaxBytes: chartBytes, MaxEntries: int(chartEntries)}
	}
	return c, errors.Join(append(limitErrs, c.validate())...)
}

func orDefault(v, d string) string {
	if v == "" {
		return d
	}
	return v
}

// adoptErr is why an Application with the adopt parameter does not render (docs/gate/annotation-opt-in.md, "A new application
// held from its first version"); nil without the parameter. The agent writes the app, the environment and the cluster once the
// core holds their pair. Until then nothing may be registered, so adopt beside one of them is refused, not ignored. It is a
// refusal or a render error, never a class that may fall back to an earlier render.
func (c Config) adoptErr() error {
	if c.Adopt == "" {
		return nil
	}
	var beside []string
	for _, p := range []struct{ name, v string }{{"PARAM_APP", c.App}, {"PARAM_ENV", c.Env}, {"PARAM_CLUSTER", c.Cluster}, {"PARAM_SWITCHED", c.Switched}} {
		if p.v != "" {
			beside = append(beside, p.name)
		}
	}
	switch {
	case len(beside) > 0:
		return newErr(CodeRenderParams, "PARAM_ADOPT stands beside parameters that only the Clearance agent writes",
			fmt.Errorf("PARAM_ADOPT is set with %s: an Application that waits for the agent has none of them, and one that does not wait has no adopt", strings.Join(beside, ", ")))
	case c.Adopt != "true":
		return newErr(CodeRenderParams, "PARAM_ADOPT is not true", fmt.Errorf("PARAM_ADOPT %q: only \"true\" asks the Clearance agent to adopt the Application", c.Adopt))
	}
	return newErr(CodeRefusedNotAdopted, "waiting for the Clearance agent to adopt this Application",
		errors.New("nothing is rendered or applied until the agent has written this Application's source; if it stays like this, the agent's status for it says why (optin.json in the agent's state ConfigMap)"))
}

func (c Config) validate() error {
	var errs []error
	need := func(name, v string) {
		if v == "" {
			errs = append(errs, fmt.Errorf("%s is required", name))
		}
	}
	need("ARGOCD_APP_NAME", c.AppName)
	need("ARGOCD_APP_NAMESPACE", c.Destination)
	need("PARAM_APP", c.App)
	need("PARAM_ENV", c.Env)
	need("PARAM_CLUSTER", c.Cluster)
	need("CLEARANCE_URL", c.CoreURL)
	for k, v := range map[string]string{"PARAM_APP": c.App, "PARAM_ENV": c.Env, "PARAM_CLUSTER": c.Cluster} {
		if v != "" && !nameRx.MatchString(v) {
			errs = append(errs, fmt.Errorf("%s %q is not a DNS-1123 label", k, v))
		}
	}
	if c.Sources != "" {
		for k, v := range map[string]string{"PARAM_CHARTREPO": c.ChartRepo, "PARAM_CHARTREVISION": c.ChartRev, "PARAM_CHARTPATH": c.ChartPath,
			"PARAM_VALUEFILES": strings.Join(c.ValueFiles, ","), "PARAM_VALUESJSON": c.ValuesJSON, "PARAM_KUSTOMIZEDIR": c.KustomizeDir} {
			if v != "" {
				errs = append(errs, fmt.Errorf("%s is set with PARAM_SOURCES: the plugin renders either the Airframe chart parameters or the Application's original sources, not both", k))
			}
		}
	}
	if c.ChartRepo != "" {
		if c.ChartRev == "" {
			errs = append(errs, errors.New("PARAM_CHARTREVISION is required with PARAM_CHARTREPO: a chart is fetched at a pinned tag"))
		}
		if strings.HasPrefix(c.ChartRepo, "-") {
			errs = append(errs, errors.New("PARAM_CHARTREPO must not start with '-'"))
		}
		if c.ChartRev != "" && !revRx.MatchString(c.ChartRev) {
			errs = append(errs, fmt.Errorf("PARAM_CHARTREVISION %q is not a tag name", c.ChartRev))
		}
	}
	for _, f := range append([]string{c.ChartPath, c.KustomizeDir}, c.ValueFiles...) {
		if f != "" && !safeRel(f) {
			errs = append(errs, fmt.Errorf("path %q must be relative and stay inside its repository", f))
		}
	}
	if _, err := c.repoSet(); err != nil {
		errs = append(errs, err)
	}
	if c.WaitHost != "" && !hostRx.MatchString(c.WaitHost) {
		errs = append(errs, fmt.Errorf("CLEARANCE_WAIT_HOST_ALIAS %q is ip=host[,host]", c.WaitHost))
	}
	if c.WaitCAConfigMap != "" && (len(c.WaitCAConfigMap) > 253 || !subdomainRx.MatchString(c.WaitCAConfigMap)) {
		errs = append(errs, fmt.Errorf("CLEARANCE_WAIT_CA_CONFIGMAP %q is not a ConfigMap name", c.WaitCAConfigMap))
	}
	if c.PodIDs != "" && c.PodIDs != PodIDsFixed && c.PodIDs != PodIDsPlatform {
		errs = append(errs, fmt.Errorf("%s %q is fixed or platform", PodIDsEnv, c.PodIDs))
	}
	if c.WaitImage != "" && !imageRx.MatchString(c.WaitImage) {
		errs = append(errs, fmt.Errorf("CLEARANCE_WAIT_IMAGE %q is not an image reference", c.WaitImage))
	}
	if c.FSSandbox != NetnsOff {
		// The sandbox lets every step read these directories: a token kept under one of them is not protected.
		if hit := systemRootsHolding(c.TokenFile); len(hit) > 0 {
			errs = append(errs, fmt.Errorf("CLEARANCE_TOKEN_FILE %s is under %s, which every render step may read: mount the token under /var/run/secrets (the default, /var/run/secrets/tokens/clearance), or set %s=off to say it is unprotected",
				c.TokenFile, hit[0], FSSandboxEnv))
		}
	}
	if err := checkToolsDir(c.ToolsDir, c.TokenFile); err != nil {
		errs = append(errs, err)
	}
	if c.LinkBase != "" {
		if u, err := url.Parse(c.LinkBase); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			errs = append(errs, fmt.Errorf("CLEARANCE_CMP_LINK_BASE %q is not an http(s) URL with no credentials, query or fragment", c.LinkBase))
		}
	}
	if c.CoreURL != "" {
		if u, err := url.Parse(c.CoreURL); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			errs = append(errs, fmt.Errorf("CLEARANCE_URL %q is not an http(s) URL", c.CoreURL))
		}
	}
	if c.StatusURL != "" {
		if err := statusurl.Check(c.StatusURL); err != nil {
			errs = append(errs, fmt.Errorf("CLEARANCE_STATUS_URL %w", err))
		}
	}
	return errors.Join(errs...)
}

func safeRel(p string) bool {
	if path.IsAbs(p) || strings.ContainsRune(p, 0) {
		return false
	}
	for _, seg := range strings.Split(p, "/") { // a ".." anywhere is refused, even one that cleans to a path inside
		if seg == ".." {
			return false
		}
	}
	return true
}

// RepoName is "owner/name" of the gitops repository, lowercased, from the Application's source URL
// (https://github.com/o/r.git, git@github.com:o/r.git, ssh://git@host/o/r).
func (c Config) RepoName() (string, error) {
	s := strings.TrimSuffix(strings.TrimSpace(c.SourceRepo), "/")
	s = strings.TrimSuffix(s, ".git")
	var p string
	if u, err := url.Parse(s); err == nil && u.Host != "" {
		p = strings.TrimPrefix(u.Path, "/")
	} else if _, after, ok := strings.Cut(s, ":"); ok {
		p = after
	}
	parts := strings.Split(p, "/")
	if len(parts) < 2 {
		return "", fmt.Errorf("ARGOCD_APP_SOURCE_REPO_URL %q has no owner/name", c.SourceRepo)
	}
	return strings.ToLower(parts[len(parts)-2] + "/" + parts[len(parts)-1]), nil
}

// DomainUnnamed is the refusal of a render when the sidecar names no product domain (SEP-5), with the lines to add; nil
// when it names one. The plugin stays up, as a sidecar must (one that exits leaves the whole repo-server unready, ungoverned
// apps included): it refuses each render with this, and serves no last-known-good render in its place.
func DomainUnnamed(get func(string) string) error {
	if product.Named(get(product.EnvDomain)) {
		return nil
	}
	return errors.New(product.Unnamed(product.EnvLine, product.EnvStepLine(product.Step3)))
}
