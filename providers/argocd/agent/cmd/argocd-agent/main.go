// Command argocd-agent is the Argo CD gate's agent on a protected cluster (internal/providers/argocd/agent). Settings come
// from flags, each defaulting to an environment variable; it holds no secret: its identity is the pod's projected
// service-account token.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/jfillman/clearance/client"
	"github.com/jfillman/clearance/internal/deprecation"
	"github.com/jfillman/clearance/internal/product"
	agent "github.com/jfillman/clearance/internal/providers/argocd/agent"
	"github.com/jfillman/clearance/internal/token/trust"
)

var version = "dev"

func env(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

func envBool(k string) bool {
	switch strings.ToLower(os.Getenv(k)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

func list(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "argocd-agent:", err)
		os.Exit(1)
	}
}

func run() error {
	fs := flag.NewFlagSet("argocd-agent", flag.ContinueOnError)
	var (
		cluster       = fs.String("cluster", env("CLEARANCE_CLUSTER", ""), "the protected cluster's name (its grant feed, every record's destination)")
		environ       = fs.String("environment", env("CLEARANCE_ENVIRONMENT", "prod"), "the environment of a namespace that has no "+agent.LabelEnvironment+" label")
		appLabel      = fs.String("app-label", env("CLEARANCE_APP_LABEL", ""), "the Application label that names the app a change is registered under (empty: the Application's own name)")
		envLabel      = fs.String("env-label", env("CLEARANCE_ENV_LABEL", ""), "the Application label that names the environment (empty: none; the namespace's environment decides)")
		relAnn        = fs.String("release-annotation", env("CLEARANCE_RELEASE_ANNOTATION", ""), "the annotation a chart renders its release id under (empty: only the plugin's own stamp is read)")
		domain        = fs.String("product-domain", os.Getenv(product.EnvDomain), "the product domain (N-7, docs/product-domain.md): the API group and prefix the gate moves to; the legacy domain by name: the legacy names, no migration. Required unless --grant-api names a group of its own")
		domainStep    = fs.String("domain-step", os.Getenv(product.EnvStep), "the product-domain migration step, 1, 2 or 3 (default 1; ignored without --product-domain)")
		apiURL        = fs.String("api-url", env("CLEARANCE_API_URL", ""), "clearance-api's URL (the grant feed, the keys)")
		coreURL       = fs.String("core-url", env("CLEARANCE_CORE_URL", ""), "the core's URL (records, break-glass windows)")
		tokenFile     = fs.String("token-file", env("CLEARANCE_TOKEN_FILE", "/var/run/secrets/tokens/clearance"), "the projected service-account token, audience clearance")
		issuer        = fs.String("issuer", env("CLEARANCE_TOKEN_ISSUER", "clearance"), "the tokens' iss (the core's CLEARANCE_TOKEN_ISSUER)")
		argoNS        = fs.String("argocd-namespace", env("ARGOCD_NAMESPACE", "argocd"), "where the Applications live")
		projects      = fs.String("projects", env("CLEARANCE_PROTECTED_PROJECTS", ""), "the protected Argo CD projects, comma-separated (* for all)")
		stateNS       = fs.String("state-namespace", env("POD_NAMESPACE", ""), "the namespace of the agent's state ConfigMap")
		grantGV       = fs.String("grant-api", env("CLEARANCE_GRANT_API", agent.DefaultGrantAPI.Group+"/"+agent.DefaultGrantAPI.Version), "the legacy ClearanceGrant CRD's group/version (with --product-domain the new group is the domain, at this version)")
		grantEvry     = fs.Duration("grant-interval", 30*time.Second, "grant sync interval")
		grantFast     = fs.Duration("grant-fast-interval", 5*time.Second, "grant sync interval while the core says a change is held for people or cleared and not yet granted (CF-38)")
		scanEvry      = fs.Duration("scan-interval", time.Minute, "exception scan interval")
		repost        = fs.Bool("repost-on-start", false, "post each Application's last operation again on start (each outcome carries a stable source.event_id, so the core records an operation it already has only once)")
		waitImage     = fs.String("wait-image", env("CLEARANCE_WAIT_IMAGE", ""), "the pinned image of the gate's PreSync wait Job, as the admission policy's exemption has it (empty: the Job is reported as out-of-band)")
		waitPrevURL   = fs.String("wait-previous-url", env("CLEARANCE_WAIT_PREVIOUS_URL", ""), "the wait Job's previous core URL, also accepted for one release after the URL changes (empty: only --wait-url)")
		waitPrevImage = fs.String("wait-previous-image", env("CLEARANCE_WAIT_PREVIOUS_IMAGE", ""), "the wait Job's previous pinned image, also accepted for one release after the image changes (empty: only --wait-image)")
		waitURL       = fs.String("wait-url", env("CLEARANCE_WAIT_URL", ""), "the core URL the wait Job polls (default --core-url)")
		caFile        = fs.String("ca-file", env("CLEARANCE_CA_FILE", ""), "a PEM file of extra root certificates for an https core or api (a private in-cluster CA); empty: the system roots")
		waitCA        = fs.String("wait-ca-configmap", env("CLEARANCE_WAIT_CA_CONFIGMAP", ""), "the ConfigMap (key ca.crt) the wait Job mounts as its CA, as the admission policy's exemption has it (empty: none)")
		waitIDs       = fs.String("wait-pod-ids", env("CLEARANCE_WAIT_POD_IDS", "fixed"), "the wait Job's user and group IDs, as the admission policy's exemption has them (the charts' podSecurity.ids): fixed (uid and gid 65532) or platform (none set)")
		waitStatusURL = fs.String("wait-status-url", env("CLEARANCE_WAIT_STATUS_URL", ""), "the status URL the wait Job reads /readyz from, as the exemption pins it (empty: none)")
		waitAlias     = fs.String("wait-host-alias", env("CLEARANCE_WAIT_HOST_ALIAS", ""), "the wait Job's host alias, ip=host[,host] (empty: none)")
		optIn         = fs.Bool("optin", envBool("CLEARANCE_OPTIN"), "the annotation opt-in (G-ARGO-10c): switch Applications carrying <product domain>/protect: \"true\" (or the legacy domain's) to the plugin, merge their grants per namespace, label the namespaces and report the protected pairs. Off: the agent does what it did before")
		optPlugin     = fs.String("optin-plugin-name", env("CLEARANCE_OPTIN_PLUGIN_NAME", "clearance"), "the plugin name a switched Application gets (the CMP's)")
		optDeny       = fs.String("optin-deny", env("CLEARANCE_OPTIN_DENY", strings.Join(agent.DefaultDenyApps, ",")), "globs on an Application's name or <namespace>/<name> that are never switched (Clearance's own Applications), comma-separated")
		optNS         = fs.String("optin-namespaces", env("CLEARANCE_OPTIN_NAMESPACES", ""), "the destination namespaces the opt-in is configured for (globs, comma-separated): the chart's protectedNamespaces; an Application whose destination is not one of them is never switched")
		optEvery      = fs.Duration("optin-interval", 30*time.Second, "how often the opt-in reconciles the Applications")
		optReport     = fs.Duration("optin-report-every", 5*time.Minute, "how often the protected pairs are reported again unchanged")
		optBytes      = fs.Int("optin-max-grant-bytes", 1_500_000, "a merged grant over this many bytes is refused and reported")
		ruleFile      = fs.String("gate-rule-file", env("CLEARANCE_GATE_RULE_FILE", ""), "the platform's gate rule (W-42): a YAML file selecting Applications to gate as if annotated, and its exemptions; re-read every pass. Needs --optin. Empty: no rule, the agent behaves as before")
		exemptMax     = fs.Duration("gate-exempt-max", agent.DefaultExemptMax, "an exemption whose expiry is further away than this is ignored (at most 90 days, the core's bound)")
		relMax        = fs.Int("gate-release-max", 3, "at most this many Applications released by the rule (narrowed, or exempted) per hour; the rest stay gated until the next hour")
		recheck       = fs.Duration("gate-exemption-recheck", 5*time.Minute, "how often the core is asked again about an exemption it took; one it refuses, or cannot answer, is dropped and the Application gated again")
		recheckTO     = fs.Duration("gate-exemption-recheck-timeout", 30*time.Second, "the deadline of each such ask (below --gate-exemption-recheck): one that misses it counts as an unreachable core")
		elect         = fs.Bool("leader-elect", envBool("CLEARANCE_LEADER_ELECT"), "run the loops only while holding the leader Lease (for more than one replica; I-44 option 0). Off: one replica runs them, as before")
		leaseName     = fs.String("leader-lease", env("CLEARANCE_LEADER_LEASE", "clearance-argocd-agent"), "the Lease's name, in --state-namespace")
		leaseDur      = fs.Duration("leader-lease-duration", 15*time.Second, "how long the lease holds without a renewal")
		leaseRen      = fs.Duration("leader-renew-deadline", 10*time.Second, "how long the holder keeps trying to renew before it stops its loops and exits")
		leaseTry      = fs.Duration("leader-retry-period", 2*time.Second, "how often a candidate tries, and the holder renews")
		podName       = fs.String("identity", env("POD_NAME", ""), "this replica's identity in the lease (the pod's name)")
		heartbeat     = fs.Duration("status-heartbeat", 0, "refresh status.checkedAt of every valid grant once it is this old, so an alert on its age sees a stalled expiry pass (0: off, status is written only when valid changes)")
		metricsAddr   = fs.String("metrics-listen", env("CLEARANCE_AGENT_METRICS_LISTEN", ""), "host:port of a plain http listener for /metrics, for example :9103 (empty: off)")
		showVer       = fs.Bool("version", false, "print the version")
	)
	var ignoreMgrs []string
	fs.Func("ignore-manager", "a field manager whose writes the exception scan does not report as out-of-band (repeat for more; default none). The scan logs how many objects it skipped", func(v string) error {
		if v = strings.TrimSpace(v); v == "" {
			return fmt.Errorf("--ignore-manager needs a field manager name")
		}
		ignoreMgrs = append(ignoreMgrs, v)
		return nil
	})
	if err := fs.Parse(os.Args[1:]); err != nil {
		return err
	}
	if *waitIDs != "fixed" && *waitIDs != "platform" {
		return fmt.Errorf("--wait-pod-ids is fixed or platform, got %q", *waitIDs)
	}
	if *showVer {
		fmt.Println(agent.ProviderName + "/" + version)
		return nil
	}
	for k, v := range map[string]string{"cluster": *cluster, "api-url": *apiURL, "core-url": *coreURL, "projects": *projects, "state-namespace": *stateNS} {
		if v == "" {
			return fmt.Errorf("--%s is required", k)
		}
	}
	if *waitURL == "" {
		*waitURL = *coreURL
	}
	grants := agent.DefaultGrantAPI
	if g, v, ok := strings.Cut(*grantGV, "/"); ok {
		grants.Group, grants.Version = g, v
	} else {
		return fmt.Errorf("--grant-api is <group>/<version>")
	}
	// SEP-5: no product domain is taken by default. An install that keeps its own ClearanceGrant group (--grant-api)
	// keeps that group's names and needs none; any other stops here, before it reads or writes a grant.
	if !product.Named(*domain) && grants.Group == product.LegacyDomain {
		return errors.New(product.Unnamed(product.EnvLine, product.EnvStepLine(product.Step3)) +
			". An install that keeps its own ClearanceGrant group names it with --grant-api instead")
	}
	pm, err := product.NewMigration(*domain, *domainStep)
	if err != nil {
		return err
	}
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	legacyKube, err := agent.InCluster(grants, *argoNS)
	if err != nil {
		return err
	}
	// SEP-18: the namespace labels, the Application annotations and the wait Job's label follow the step on every group's
	// API (ForGroup copies it); a legacy key read at step 3 logs once and counts (docs/deprecations.md).
	legacyKube.Domain = pm
	deprecation.Default.SetLogger(log)
	// N-7: the primary group is the legacy one with no migration and at step 1, the product domain's from step 2
	// (product.Migration.Primary); the other group is mirrored (steps 1 and 2) or retired under the guard (step 3).
	kube := legacyKube
	var newKube *agent.API
	if pm.Active() {
		newKube = legacyKube.ForGroup(pm.Names)
		if !pm.Primary().Legacy() {
			kube = newKube
		}
		grants = kube.Grants
		log.Info("product domain", "domain", pm.Names.Domain, "step", int(pm.Step), "primary", kube.Grants.Group)
	}
	tr, err := trust.FromEnv(os.Getenv)
	if err != nil {
		return err
	}
	if tr.Pin == nil {
		log.Warn("no trusted key is set (" + trust.EnvKeyFile + " or " + trust.EnvThumbprints + "): the grant feed is checked with whatever keys clearance-api serves")
	} else {
		log.Info("trusted keys", "thumbprints", tr.Pin.Thumbprints())
	}
	tok := client.FileToken(*tokenFile)
	cc, err := client.New(client.Options{BaseURL: *coreURL, Token: tok, Provider: agent.ProviderName, ProviderVersion: version, Timeout: 10 * time.Second,
		UserAgent: agent.ProviderName + "/" + version, CAFile: *caFile})
	if err != nil {
		return err
	}
	hc, err := client.NewHTTPClient(*caFile, 20*time.Second)
	if err != nil {
		return err
	}
	// With leader election every cluster write goes through the lease's fence: a replica that stalled past its lease
	// and resumed cannot write over the new leader's grants or state.
	var e *agent.Elector
	var writer agent.Kube = kube
	if *elect {
		if *podName == "" {
			return fmt.Errorf("--identity (POD_NAME) is required with --leader-elect")
		}
		e = &agent.Elector{Store: kube, Namespace: *stateNS, Name: *leaseName, Identity: *podName, Duration: *leaseDur,
			RenewDeadline: *leaseRen, RetryPeriod: *leaseTry, Log: log}
		writer = agent.Fenced(kube, e)
	}
	a, err := agent.New(agent.Config{GrantCRD: grants.Plural + "." + grants.Group, Product: pm, Cluster: *cluster, Environment: *environ, AppLabel: *appLabel, EnvLabel: *envLabel, ReleaseAnnotation: *relAnn, Issuer: *issuer, Pin: tr.Pin, Version: version,
		GrantInterval: *grantEvry, GrantFastInterval: *grantFast, ScanInterval: *scanEvry, ArgoNamespace: *argoNS, Projects: list(*projects),
		StateNS: *stateNS, IgnoreManagers: ignoreMgrs, RepostOnStart: *repost, StatusHeartbeat: *heartbeat,
		OptIn: agent.OptIn{Enabled: *optIn, PluginName: *optPlugin, DenyApps: list(*optDeny), Namespaces: list(*optNS), Interval: *optEvery,
			ReportEvery: *optReport, MaxGrantBytes: *optBytes,
			Rule: agent.GateRule{File: *ruleFile, ExemptMax: *exemptMax, ReleaseMax: *relMax, Recheck: *recheck, RecheckTimeout: *recheckTO}},
		Wait: agent.WaitPin{Image: *waitImage, PreviousImage: *waitPrevImage, URL: *waitURL, PreviousURL: *waitPrevURL, StatusURL: *waitStatusURL, HostAlias: *waitAlias, CAConfigMap: *waitCA, PlatformIDs: *waitIDs == "platform"}},
		writer, &agent.HTTPFeeds{Base: *apiURL, Token: tok, HTTP: hc},
		&agent.HTTPCore{Client: cc, Feeds: agent.HTTPFeeds{Base: *coreURL, Token: tok, HTTP: hc}}, nil,
		log)
	if err != nil {
		return err
	}
	if pm.Active() {
		fence := func(k *agent.API) agent.Kube {
			if e != nil {
				return agent.Fenced(k, e)
			}
			return k
		}
		var groups agent.GrantGroups
		switch {
		case pm.RemoveLegacy():
			groups.Retiring = legacyKube
			if e != nil {
				groups.Retiring = agent.FencedRetiring(legacyKube, legacyKube, e)
			}
		case pm.Primary().Legacy():
			groups.Mirror = fence(newKube)
		default:
			groups.Mirror = fence(legacyKube)
		}
		a.SetGrantGroups(groups)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if *metricsAddr != "" {
		ln, err := net.Listen("tcp", *metricsAddr)
		if err != nil {
			return fmt.Errorf("--metrics-listen: %w", err)
		}
		mux := http.NewServeMux()
		mux.HandleFunc("GET /metrics", a.ServeMetrics)
		srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second, WriteTimeout: 10 * time.Second}
		defer srv.Close()
		go func() {
			// The agent goes on without its metrics: a failed listener must not stop the grants.
			if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
				log.Warn("the metrics are no longer served", "err", err)
			}
		}()
	}
	runLoops := a.Run
	if e != nil {
		runLoops = func(ctx context.Context) error { return e.Run(ctx, a.Run) }
	}
	if err := runLoops(ctx); err != nil && ctx.Err() == nil {
		return err
	}
	return nil
}
