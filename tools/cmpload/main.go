// Command cmpload is the driver of tools/cmp-load.sh: it simulates N Argo CD Applications against the clearance-cmp
// plugin by running the plugin's generate once per Application, as the cmp-server does (a fresh process, a clean
// environment, the checkout as the working directory), at a set concurrency, on one shared cache directory, against a
// real core (`clearance core --memory`). Every Application has its own name and inputs, so no render is a pre-render
// cache hit; the chart cache is shared, as it is between the Applications of one repo-server.
//
// The plugin reaches the core through a recording reverse proxy inside this process, so the latency of every
// registration call is measured from the plugin's side of the wire. The driver prints and appends to -out a markdown
// section with renders per second, the latency percentiles of renders and of registrations, the peak resident size of
// the core (sampled with ps) and of the largest plugin process (the kernel's own figure), the size of the cache on disk,
// and the failed renders by plugin error code. It exits non-zero only when a render failed or the harness itself could
// not run; slow numbers never fail it. It is test tooling: not part of the product, not run in pull-request CI.
package main

import (
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// percentile is the nearest-rank percentile (0 < p <= 100) of the sorted durations; 0 for none.
func percentile(sorted []time.Duration, p float64) time.Duration {
	if len(sorted) == 0 {
		return 0
	}
	rank := int(float64(len(sorted))*p/100 + 0.999999999)
	if rank < 1 {
		rank = 1
	}
	if rank > len(sorted) {
		rank = len(sorted)
	}
	return sorted[rank-1]
}

func sorted(d []time.Duration) []time.Duration {
	c := append([]time.Duration(nil), d...)
	sort.Slice(c, func(i, j int) bool { return c[i] < c[j] })
	return c
}

func ms(d time.Duration) string { return fmt.Sprintf("%.1f", float64(d.Microseconds())/1000) }

var codeRE = regexp.MustCompile(`(?m)^clearance-cmp: (CMP-[A-Z0-9-]+)`)

// failureCode is the plugin's error code in a failed render's stderr, else "exit-N".
func failureCode(stderr []byte, exit int) string {
	if m := codeRE.FindSubmatch(stderr); m != nil {
		return string(m[1])
	}
	return "exit-" + strconv.Itoa(exit)
}

// dirKiB is the size of the files under dir, in KiB.
func dirKiB(dir string) int64 {
	var n int64
	filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			if info, e := d.Info(); e == nil {
				n += info.Size()
			}
		}
		return nil
	})
	return (n + 1023) / 1024
}

// rssKiB is the resident size of process pid, in KiB, from ps; 0 when it cannot be read.
func rssKiB(pid int) int64 {
	out, err := exec.Command("ps", "-o", "rss=", "-p", strconv.Itoa(pid)).Output()
	if err != nil {
		return 0
	}
	n, _ := strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64)
	return n
}

type render struct {
	dur  time.Duration
	rss  int64  // KiB, the plugin process's own peak
	code string // "" on success
}

func main() {
	var (
		plugin   = flag.String("plugin", "", "the clearance-cmp binary")
		core     = flag.String("core", "", "base URL of the core")
		corePID  = flag.Int("core-pid", 0, "pid of the core, for its peak resident size")
		n        = flag.Int("n", 50, "number of Applications")
		conc     = flag.Int("concurrency", 20, "renders at once (Argo CD's application controller runs 20 status processors by default)")
		checkout = flag.String("checkout", "", "the gitops checkout every render runs in")
		rev      = flag.String("rev", "", "its revision")
		chartURL = flag.String("chart-url", "", "the chart repository")
		tags     = flag.String("tags", "v0.0.1,v0.0.2,v0.0.3", "chart tags the Applications cycle through")
		home     = flag.String("home", "", "HOME of a render")
		token    = flag.String("token-file", "", "the token file")
		cache    = flag.String("cache", "", "the cache directory (shared by every render)")
		tmp      = flag.String("tmp", "", "TMPDIR of the renders")
		kust     = flag.Bool("kustomize", false, "render the kustomize step too (needs kustomize on PATH)")
		out      = flag.String("out", "", "markdown file the section is appended to")
	)
	flag.Parse()
	for k, v := range map[string]string{"plugin": *plugin, "core": *core, "checkout": *checkout, "rev": *rev, "chart-url": *chartURL,
		"home": *home, "token-file": *token, "cache": *cache, "tmp": *tmp} {
		if v == "" {
			fatal("-" + k + " is required")
		}
	}
	if *n < 1 || *conc < 1 {
		fatal("-n and -concurrency must be at least 1")
	}
	tagList := strings.Split(*tags, ",")

	// The recording proxy between the plugin and the core.
	target, err := url.Parse(*core)
	if err != nil {
		fatal(err.Error())
	}
	var mu sync.Mutex
	var reg []time.Duration
	regCodes := map[int]int{}
	proxy := httputil.NewSingleHostReverseProxy(target)
	proxy.ErrorLog = nil
	proxy.ModifyResponse = func(r *http.Response) error { return nil }
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sw := &statusWriter{ResponseWriter: w, code: 200}
		t0 := time.Now()
		proxy.ServeHTTP(sw, r)
		d := time.Since(t0)
		if r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/v1/clearances") {
			mu.Lock()
			reg = append(reg, d)
			regCodes[sw.code]++
			mu.Unlock()
		}
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		fatal(err.Error())
	}
	go http.Serve(ln, handler)
	proxyURL := "http://" + ln.Addr().String()

	// Peak resident size of the core, sampled while the run lasts.
	var corePeak int64
	stop := make(chan struct{})
	var sw sync.WaitGroup
	if *corePID > 0 {
		sw.Add(1)
		go func() {
			defer sw.Done()
			for {
				if r := rssKiB(*corePID); r > corePeak {
					corePeak = r
				}
				select {
				case <-stop:
					return
				case <-time.After(100 * time.Millisecond):
				}
			}
		}()
	}

	renderOne := func(i int) render {
		app := fmt.Sprintf("load-app-%05d", i)
		env := []string{
			"PATH=" + os.Getenv("PATH"), "HOME=" + *home, "TMPDIR=" + *tmp,
			"ARGOCD_APP_NAME=" + app + "-dev", "ARGOCD_APP_NAMESPACE=app-" + app + "-dev", "ARGOCD_APP_REVISION=" + *rev,
			"ARGOCD_APP_SOURCE_REPO_URL=https://git.example.test/acme/gitops-fixture.git", "ARGOCD_APP_SOURCE_PATH=.",
			"ARGOCD_APP_PROJECT_NAME=default", "KUBE_VERSION=1.34.0", "KUBE_API_VERSIONS=v1,apps/v1",
			"PARAM_APP=" + app, "PARAM_ENV=dev", "PARAM_CLUSTER=load",
			"PARAM_CHARTREPO=" + *chartURL, "PARAM_CHARTREVISION=" + tagList[i%len(tagList)], "PARAM_CHARTPATH=charts/app",
			"PARAM_VALUEFILES=env/base.yaml,env/dev/values.yaml,env/dev/release.yaml",
			fmt.Sprintf("PARAM_VALUESJSON={\"injected\":\"app-%d\"}", i),
			"CLEARANCE_URL=" + proxyURL, "CLEARANCE_TOKEN_FILE=" + *token, "CLEARANCE_CHART_REPOS=" + *chartURL,
			"CLEARANCE_WAIT_IMAGE=registry.example.test/clearance-wait:load", "CLEARANCE_CMP_CACHE_DIR=" + *cache,
			"CLEARANCE_PRODUCT_DOMAIN=clearancehq.dev", "CLEARANCE_DOMAIN_STEP=3",
		}
		if *kust {
			env = append(env, "PARAM_KUSTOMIZEDIR=configmap")
		}
		cmd := exec.Command(*plugin)
		cmd.Dir = *checkout
		cmd.Env = env
		cmd.Stdout = io.Discard
		var stderr strings.Builder
		cmd.Stderr = &stderr
		t0 := time.Now()
		err := cmd.Run()
		r := render{dur: time.Since(t0)}
		if cmd.ProcessState != nil {
			if ru, ok := cmd.ProcessState.SysUsage().(*syscall.Rusage); ok {
				r.rss = int64(ru.Maxrss)
				if runtime.GOOS == "darwin" {
					r.rss /= 1024 // bytes there, KiB elsewhere
				}
			}
		}
		if err != nil {
			exit := -1
			if cmd.ProcessState != nil {
				exit = cmd.ProcessState.ExitCode()
			}
			r.code = failureCode([]byte(stderr.String()), exit)
			if os.Getenv("CMPLOAD_VERBOSE") != "" {
				fmt.Fprintf(os.Stderr, "render %s failed: %s\n%s\n", app, r.code, stderr.String())
			}
		}
		return r
	}

	jobs := make(chan int)
	results := make([]render, *n)
	var wg sync.WaitGroup
	start := time.Now()
	for w := 0; w < *conc; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				results[i] = renderOne(i)
			}
		}()
	}
	for i := 0; i < *n; i++ {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	wall := time.Since(start)
	close(stop)
	sw.Wait()

	var lat []time.Duration
	var pluginPeak int64
	failed := map[string]int{}
	for _, r := range results {
		lat = append(lat, r.dur)
		if r.rss > pluginPeak {
			pluginPeak = r.rss
		}
		if r.code != "" {
			failed[r.code]++
		}
	}
	mu.Lock()
	regS := sorted(reg)
	nreg := len(reg)
	codes := fmt.Sprint(regCodes)
	mu.Unlock()
	latS := sorted(lat)
	nfail := 0
	var codeLines []string
	for c, k := range failed {
		nfail += k
		codeLines = append(codeLines, fmt.Sprintf("%s x%d", c, k))
	}
	sort.Strings(codeLines)
	errs := "none"
	if nfail > 0 {
		errs = strings.Join(codeLines, ", ")
	}
	sec := fmt.Sprintf("### %d Applications, concurrency %d\n\n| measure | value |\n|---|---|\n"+
		"| wall time | %.1f s |\n| renders/s | %.2f |\n| renders ok / failed | %d / %d |\n"+
		"| render latency p50 / p95 / p99 (ms) | %s / %s / %s |\n"+
		"| registration calls (HTTP statuses) | %d %s |\n"+
		"| registration latency p50 / p95 / p99 (ms) | %s / %s / %s |\n"+
		"| core peak RSS (MiB) | %.1f |\n| plugin peak RSS, largest single process (MiB) | %.1f |\n"+
		"| cache on disk (KiB) | %d |\n| errors by code | %s |\n\n",
		*n, *conc, wall.Seconds(), float64(*n)/wall.Seconds(), *n-nfail, nfail,
		ms(percentile(latS, 50)), ms(percentile(latS, 95)), ms(percentile(latS, 99)),
		nreg, codes, ms(percentile(regS, 50)), ms(percentile(regS, 95)), ms(percentile(regS, 99)),
		float64(corePeak)/1024, float64(pluginPeak)/1024, dirKiB(*cache), errs)
	fmt.Print(sec)
	if *out != "" {
		f, err := os.OpenFile(*out, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
		if err != nil {
			fatal(err.Error())
		}
		f.WriteString(sec)
		f.Close()
	}
	if nfail > 0 {
		fmt.Fprintf(os.Stderr, "cmpload: %d of %d renders failed\n", nfail, *n)
		os.Exit(1)
	}
}

type statusWriter struct {
	http.ResponseWriter
	code int
}

func (s *statusWriter) WriteHeader(c int) { s.code = c; s.ResponseWriter.WriteHeader(c) }

func fatal(msg string) {
	fmt.Fprintln(os.Stderr, "cmpload:", msg)
	os.Exit(2)
}
