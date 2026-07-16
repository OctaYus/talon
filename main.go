// Command talon is a fast, concurrent JavaScript reconnaissance and
// secret-extraction CLI. It discovers every JS file related to a target
// (static crawl + headless browser + webpack chunk reconstruction), extracts
// endpoints/secrets/tokens, filters noise with entropy gating, optionally
// validates findings with read-only checks, and writes deduplicated results.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/octayus/talon/internal/collect"
	"github.com/octayus/talon/internal/extract"
	"github.com/octayus/talon/internal/input"
	"github.com/octayus/talon/internal/model"
	"github.com/octayus/talon/internal/output"
	"github.com/octayus/talon/internal/patterns"
	"github.com/octayus/talon/internal/ui"
	"github.com/octayus/talon/internal/validate"
)

type options struct {
	listFile   string
	url        string
	domain     string
	outDir     string
	httpConc   int
	browserCon int
	rate       float64
	depth      int
	maxURLs    int
	timeout    time.Duration
	retries    int
	noBrowser  bool
	forceBrows bool
	probe      bool
	entropyMin float64
	patterns   string
	validators string
	verbose    bool
	noColor    bool
}

func main() {
	opt := parseFlags()

	if opt.noColor {
		ui.Disable()
	}
	log := ui.NewLogger(opt.verbose)

	// Load pattern set (embedded default + optional user file).
	patSet, err := patterns.Load(opt.patterns)
	if err != nil {
		fatal("patterns: %v", err)
	}
	log.Info("loaded %s pattern(s)", ui.Bold(itoa(len(patSet.Patterns))))

	// Gather and normalize targets.
	in := input.Options{ListFile: opt.listFile, URL: opt.url, Domain: opt.domain}
	if stdinPiped() {
		in.Stdin = os.Stdin
	}
	targets, err := input.Collect(in)
	if err != nil {
		fatal("input: %v", err)
	}
	if len(targets) == 0 {
		log.Error("no targets provided. See -h for usage.")
		os.Exit(2)
	}

	// Validation manager (off unless --validate names types).
	vnames := splitCSV(opt.validators)
	vman := validate.New(vnames, opt.timeout)
	if unknown := vman.Unknown(); len(unknown) > 0 {
		log.Warn("unknown validator(s): %s (available: %s)",
			strings.Join(unknown, ","), strings.Join(validate.AllNames(), ","))
	}

	engine := extract.New(patSet, opt.entropyMin)

	writer, err := output.New(opt.outDir)
	if err != nil {
		fatal("output: %v", err)
	}
	defer writer.Close()

	collector := collect.New(collect.Config{
		HTTPConcurrency:    opt.httpConc,
		BrowserConcurrency: opt.browserCon,
		Timeout:            opt.timeout,
		Retries:            opt.retries,
		RatePerHost:        opt.rate,
		Depth:              opt.depth,
		MaxURLsPerTarget:   opt.maxURLs,
		NoBrowser:          opt.noBrowser,
		ForceBrowser:       opt.forceBrows,
		Probe:              opt.probe,
		Logf:               log.Verbosef,
	})
	defer collector.Close()

	// Graceful shutdown: first Ctrl+C cancels work and flushes partials.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	started := time.Now()
	log.Banner("talon — JS recon & secret extraction")
	log.Info("targets=%s  http-conc=%s  browser-conc=%s  rate=%s/s/host  depth=%s  entropy=%s",
		ui.Bold(itoa(len(targets))), ui.Bold(itoa(opt.httpConc)), ui.Bold(itoa(opt.browserCon)),
		ui.Bold(fmt.Sprintf("%.1f", opt.rate)), ui.Bold(itoa(opt.depth)), ui.Bold(fmt.Sprintf("%.1f", opt.entropyMin)))
	mode := "static+browser (auto)"
	if opt.noBrowser {
		mode = "static-only"
	} else if opt.forceBrows {
		mode = "force-browser"
	}
	log.Info("collection mode: %s", ui.Bold(mode))

	var wg sync.WaitGroup
	targetSem := make(chan struct{}, max(1, opt.httpConc))
	var doneCount int
	var dmu sync.Mutex

	for _, t := range targets {
		if ctx.Err() != nil {
			break
		}
		select {
		case targetSem <- struct{}{}:
		case <-ctx.Done():
		}
		if ctx.Err() != nil {
			<-targetSem
			break
		}
		wg.Add(1)
		go func(t input.Target) {
			defer wg.Done()
			defer func() { <-targetSem }()
			defer func() {
				if r := recover(); r != nil {
					log.Error("panic on %s: %v", t.Raw, r) // one bad host never kills the run
				}
			}()
			processTarget(ctx, collector, engine, writer, t, log)
			dmu.Lock()
			doneCount++
			n := doneCount
			dmu.Unlock()
			log.Info("progress %s/%s", ui.Bold(itoa(n)), ui.Bold(itoa(len(targets))))
		}(t)
	}
	wg.Wait()

	aborted := ctx.Err() != nil

	// Opt-in validation runs once over the run-wide deduplicated set so each
	// token is checked a single time; results land in combined.json.
	if vman.Any() && !aborted {
		log.Info("validating findings with: %s", ui.Bold(strings.Join(vnames, ",")))
		vman.Run(context.Background(), writer.Findings(), engine.ValidatorFor)
	} else if vman.Any() && aborted {
		log.Warn("aborted: skipping validation")
	}

	meta := output.RunMeta{
		StartedAt: started,
		EndedAt:   time.Now(),
		Targets:   len(targets),
		Aborted:   aborted,
		Config: map[string]string{
			"http_concurrency":    itoa(opt.httpConc),
			"browser_concurrency": itoa(opt.browserCon),
			"rate_per_host":       fmt.Sprintf("%.2f", opt.rate),
			"depth":               itoa(opt.depth),
			"entropy_min":         fmt.Sprintf("%.2f", opt.entropyMin),
			"validators":          strings.Join(vnames, ","),
		},
	}
	summary, err := writer.Finalize(meta)
	if err != nil {
		fatal("finalize: %v", err)
	}
	if aborted {
		log.Warn("run aborted by signal — partial results flushed")
	}
	log.Plain(ui.Gray("────────────────────────────────────────"))
	log.Good("done in %s", ui.Bold(time.Since(started).Round(time.Millisecond).String()))
	log.Plain(summary)
}

// processTarget collects, extracts (deduping within the target while retaining
// provenance) and hands the target's findings to the writer.
func processTarget(ctx context.Context, c *collect.Collector, engine *extract.Engine, w *output.Writer, t input.Target, log *ui.Logger) {
	log.Info("collecting %s", ui.Bold(t.Raw))
	outcome := c.Collect(ctx, t)
	if outcome.Skipped {
		log.Warn("skipped (probe) %s: %v", t.Raw, outcome.Err)
		return
	}
	if outcome.Err != nil && len(outcome.Assets) == 0 {
		log.Error("%s: %v", t.Raw, outcome.Err)
		return
	}
	via := "static"
	if outcome.UsedBrowser {
		via = "static+browser"
	}
	log.Info("%s: collected %s JS asset(s) via %s (spa=%v)",
		t.Raw, ui.Bold(itoa(len(outcome.Assets))), via, outcome.IsSPA)

	set := model.NewFindingSet()
	for _, asset := range outcome.Assets {
		for _, f := range engine.Extract(t.Raw, asset) {
			set.Add(f)
		}
	}
	findings := set.All()

	// Count secrets vs endpoints for a useful at-a-glance line.
	var secrets, endpoints, other int
	for _, f := range findings {
		switch {
		case f.Type == "endpoint":
			endpoints++
		case f.Type == "secret" || f.Type == "secret-generic":
			secrets++
		default:
			other++
		}
	}

	if err := w.AddTarget(t.Raw, findings, len(outcome.Assets)); err != nil {
		log.Error("write error %s: %v", t.Raw, err)
		return
	}
	if secrets > 0 {
		log.Good("%s: %s secret(s), %d other, %d endpoint(s)",
			t.Raw, ui.Bold(itoa(secrets)), other, endpoints)
	} else {
		log.Info("%s: %d finding(s), %d endpoint(s)", t.Raw, len(findings)-endpoints, endpoints)
	}
}

func parseFlags() options {
	var o options
	flag.StringVar(&o.listFile, "l", "", "file with one target per line (bare host, URL, or .js URL; mixed)")
	flag.StringVar(&o.url, "u", "", "a single URL or .js file")
	flag.StringVar(&o.domain, "d", "", "a single bare domain")
	flag.StringVar(&o.outDir, "o", "talon-out", "output directory (created if missing)")
	flag.IntVar(&o.httpConc, "http-concurrency", 25, "max concurrent HTTP fetch workers")
	flag.IntVar(&o.browserCon, "browser-concurrency", 10, "max concurrent browser contexts (~100-150MB each)")
	flag.Float64Var(&o.rate, "rate", 5, "max requests per second PER HOST")
	flag.IntVar(&o.depth, "depth", 3, "max recursion depth for JS/chunk discovery")
	flag.IntVar(&o.maxURLs, "max-urls", 3000, "hard cap on URLs fetched per target")
	flag.DurationVar(&o.timeout, "timeout", 20*time.Second, "per-request timeout")
	flag.IntVar(&o.retries, "retries", 2, "retries per request (exponential backoff)")
	flag.BoolVar(&o.noBrowser, "no-browser", false, "force static-only collection")
	flag.BoolVar(&o.forceBrows, "force-browser", false, "always use the headless browser")
	flag.BoolVar(&o.probe, "probe", false, "liveness pre-filter (skip dead hosts before heavy work)")
	flag.Float64Var(&o.entropyMin, "entropy", 3.5, "min Shannon entropy for generic key/secret matches")
	flag.StringVar(&o.patterns, "patterns", "", "external YAML/JSON pattern file (merged over defaults)")
	flag.StringVar(&o.validators, "validate", "", "comma list of validators to enable (e.g. aws,github); off by default")
	flag.BoolVar(&o.verbose, "verbose", false, "verbose per-fetch logging to stderr")
	flag.BoolVar(&o.noColor, "no-color", false, "disable ANSI colors (also honors NO_COLOR)")

	flag.Usage = usage
	flag.Parse()
	return o
}

func usage() {
	fmt.Fprint(os.Stderr, `talon — concurrent JS recon & secret extraction

USAGE:
  talon (-l file | -u url | -d domain) [flags]
  cat hosts.txt | talon [flags]

INPUT (auto-detected type; mix bare hosts, URLs, and .js URLs freely):
  -l <file>     one target per line
  -u <url>      a single URL or .js file
  -d <domain>   a single bare domain
  (stdin)       read targets when piped

Run 'talon -h' for the full flag list.

EXAMPLES:
  talon -d example.com -o out --verbose
  talon -u https://app.example.com --force-browser
  talon -u https://cdn.example.com/main.abc123.js
  cat subs.txt | talon --rate 3 --validate github,slack -o out
  subfinder -d example.com -silent | talon --no-browser -o out

FLAGS:
`)
	flag.PrintDefaults()
}

func stdinPiped() bool {
	fi, err := os.Stdin.Stat()
	if err != nil {
		return false
	}
	return (fi.Mode() & os.ModeCharDevice) == 0
}

func splitCSV(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func fatal(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "error: "+format+"\n", args...)
	os.Exit(1)
}

func itoa(i int) string { return fmt.Sprintf("%d", i) }

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}
