# talon

A fast, concurrent JavaScript **reconnaissance and secret-extraction** CLI, written in Go.
Inspired by the *FindSomething* browser extension, but for the command line and for scale.

Point it at targets → it discovers **every JS file related to them** (static crawl +
headless browser + webpack chunk reconstruction), extracts endpoints / secrets / tokens,
filters noise with an entropy gate, optionally validates findings with read-only checks,
and writes everything to an output directory — **deduplicated, but with full provenance**
(every finding keeps the source JS URL it came from).

Accuracy of extraction is the priority: the collector favors **completeness over speed**.

---

## Highlights

- **Two concurrency limits, both tunable** — HTTP fetch workers (`--http-concurrency`, default 25)
  and browser contexts (`--browser-concurrency`, default 10, ~100–150 MB RAM each).
- **Per-host rate limiting** (`--rate`, default 5 req/s/host) so you stay polite on scoped programs.
- **Context-aware throughout** — per-request timeouts, retries with exponential backoff,
  cancellation, and **graceful Ctrl+C shutdown that flushes partial results**.
- **Two-tier collection**
  - *Tier 1 (static, always on):* fetch, parse HTML (`<script src>`, preloads, inline),
    recurse every JS file, reconstruct **webpack chunk-map** URLs under `_next/static/chunks/`
    even if they never loaded.
  - *Tier 2 (headless browser, auto-selected):* drive a real Chromium via
    [playwright-go](https://github.com/playwright-community/playwright-go), capture **every**
    network response body, wait for network idle, then scroll + interact to force lazy chunks,
    then re-run the chunk-map enumeration as a backstop. SPA auto-detected (Next.js/webpack markers,
    thin server-rendered body). `--no-browser` / `--force-browser` override.
- **Extraction engine** — API endpoints/paths/URLs, subdomains, S3/GCS/Azure buckets,
  local **JWT decoding** (alg + claims + exp, live vs expired), high-signal secrets by
  prefix/shape (AWS, GitHub, Stripe, Google, Slack, Twilio, SendGrid, Mailgun, private keys…),
  and generic key/secret/token/password assignments gated behind a **Shannon-entropy filter**.
- **Client-public keys** (Firebase, Stripe `pk_`, Google Maps, Sentry DSN) are flagged separately
  as *"expected-public — triage for misconfig"*, not confirmed secrets.
- **External patterns** — add regexes without recompiling via `--patterns <file.yaml|.json>`
  (merged over a strong embedded default set).
- **Opt-in validators** — pluggable, non-destructive, read-only identity checks
  (`--validate aws,github,slack,stripe,sendgrid,gitlab`). **Off by default.**
- **Pipeline-friendly output** — per-target files, one combined JSON, and a JSONL stream.
- One bad host never kills the run.

---

## Install

### With `go install` (recommended)

Requires Go 1.21+. This drops the `talon` binary into `$(go env GOPATH)/bin`
(usually `~/go/bin` — make sure it's on your `PATH`):

```bash
go install github.com/octayus/talon@latest
```

Then run it from anywhere:

```bash
talon -d example.com -o out
```

> If `talon: command not found`, add Go's bin dir to your `PATH`:
> `export PATH="$PATH:$(go env GOPATH)/bin"` (add it to your `~/.bashrc` / `~/.zshrc`).

### From source

```bash
git clone https://github.com/octayus/talon
cd talon
go build -o talon .          # local binary
#   …or…
go install .                 # into ~/go/bin
```

### Headless-browser tier (one-time)

For Tier 2 you need the Playwright Chromium build once per machine:

```bash
# installs the browser talon drives (skip if you only use --no-browser)
go run github.com/playwright-community/playwright-go/cmd/playwright@v0.5001.0 install chromium --with-deps
```

If the browser is unavailable, talon logs a notice and falls back to **static-only** —
the run still completes.

---

## Input modes (type auto-detected)

Lines/values may be **bare hosts, full URLs, or direct `.js` URLs, mixed freely**.
Bare hosts are normalized to `https://` and the scheme is probed (falls back to `http://`).

| Flag / source | Meaning | Example |
|---|---|---|
| `-l <file>` | one target per line | `talon -l targets.txt -o out` |
| `-u <url>`  | a single URL or `.js` file | `talon -u https://app.example.com` |
| `-d <domain>` | a single bare domain | `talon -d example.com` |
| *stdin* | read targets when piped | `subfinder -d example.com -silent \| talon` |

### Usage examples for every mode

```bash
# 1) Single bare domain (SPA auto-detected → browser tier kicks in)
talon -d example.com -o out --verbose

# 2) Single URL, force the headless browser
talon -u https://app.example.com --force-browser -o out

# 3) A direct JS bundle (auto-detected as a script; static only)
talon -u https://cdn.example.com/main.abc123.js -o out

# 4) A file of mixed targets (hosts + URLs + .js), rate-limited, with validation
talon -l targets.txt --rate 3 --validate github,slack -o out

# 5) Piped from another tool (static-only, polite)
subfinder -d example.com -silent | talon --no-browser --rate 2 -o out
cat live-subdomains.txt | talon --probe -o out
```

---

## Output (`-o <dir>`, created if missing)

```
out/
├── combined.json          # whole run: deduped findings (NO endpoints) + summary + validation
├── findings.jsonl         # one finding per line, streamed live — NO endpoints
├── endpoints.json         # all discovered endpoints with provenance
├── endpoints.jsonl        # endpoints streamed, one per line
├── endpoints.txt          # unique endpoint values only, sorted (grep/pipe friendly)
└── targets/
    ├── example.com.json            # per-target findings (no endpoints)
    └── example.com.endpoints.json  # per-target endpoints
```

**Endpoints are kept out of the main findings files** (`combined.json` / `findings.jsonl` /
per-target `*.json`) and written to their own `endpoints.*` files. Every other type —
**buckets stay in the findings** — along with secrets, JWTs, and subdomains.

Every finding retains `sources` (the JS file URLs it was seen in) and `targets`
(originating targets). Duplicates across the run are merged, **provenance is never collapsed**.

Pipe examples:

```bash
# high-severity secrets with their source files
jq -c 'select(.severity=="high" and .type=="secret") | {subtype,value,sources}' out/findings.jsonl

# feed discovered endpoints straight into another tool
cat out/endpoints.txt | httpx -silent
```

---

## Key flags

```
-l, -u, -d               input (list file / single URL / bare domain); stdin when piped
-o <dir>                 output directory (default talon-out)
--http-concurrency N     HTTP fetch workers (default 25)
--browser-concurrency N  headless browser contexts (default 10; ~100-150MB RAM each)
--rate N                 max requests/sec PER HOST (default 5)
--depth N                recursion depth for JS/chunk discovery (default 3)
--max-urls N             hard cap on URLs fetched per target (default 3000)
--timeout D              per-request timeout (default 20s)
--retries N              retries per request, exponential backoff (default 2)
--no-browser             force static-only collection
--force-browser          always use the headless browser
--probe                  liveness pre-filter (skip dead hosts before heavy work)
--entropy F              min Shannon entropy for generic key/secret matches (default 3.5)
--patterns <file>        external YAML/JSON pattern file, merged over defaults
--validate a,b,c         enable validators (aws,github,gitlab,slack,stripe,sendgrid); off by default
--verbose                verbose per-fetch logging to stderr
--no-color               disable ANSI colors (also honors the NO_COLOR env var)
-h                       full help
```

Terminal output is **colored** and logged with severity-aware prefixes
(`[*]` info, `[+]` found, `[!]` warn, `[-]` error). Colors auto-disable when stderr
isn't a TTY (e.g. when redirected to a file) or when `NO_COLOR` is set.

---

## Custom patterns

Patterns load from YAML or JSON and are merged over the embedded defaults
(same-name entries override). Each entry:

```yaml
patterns:
  - name: acme-internal-token      # unique id (also the finding subtype)
    type: secret                   # secret | secret-generic | endpoint | subdomain | bucket
    regex: '\bacme_[0-9a-f]{32}\b' # Go/RE2 regex
    group: 0                       # capture group used as the value (0 = whole match)
    severity: high                 # info | low | medium | high
    public: false                  # true => "expected-public — triage for misconfig"
    entropy: false                 # true => value must pass the entropy gate
    validate: ""                   # optional validator name (aws, github, ...)
```

Load with `--patterns mypatterns.yaml`. See the embedded set in
`internal/patterns/default_patterns.yaml` for a complete reference.

---

## Validation (opt-in, read-only)

Disabled unless you name types with `--validate`. Each validator is a module doing a
**non-destructive, read-only identity check** to confirm a candidate is live:

| Validator | Check |
|---|---|
| `aws`      | `sts:GetCallerIdentity` (SigV4-signed; pairs an `AKIA…` key with a secret found in the same source file) |
| `github`   | `GET /user` |
| `gitlab`   | `GET /api/v4/user` |
| `slack`    | `auth.test` |
| `stripe`   | `GET /v1/account` |
| `sendgrid` | `GET /v3/scopes` |

Live checks touch third-party infrastructure — treat enabling them as a per-engagement
authorization decision. Results are written into `combined.json` (`validation` field).

Add a validator by implementing the small `tokenValidator` interface in
`internal/validate/` and registering it in `New`.

---

## Package layout

```
internal/
  input     target parsing / normalization / stdin (auto-detect type)
  collect   two-tier collection: fetcher, static crawl, browser, chunk backstop
  extract   pattern engine + JWT decode + subdomain scoping
  entropy   Shannon entropy + placeholder filter
  patterns  embedded default set + external YAML/JSON loader
  validate  pluggable read-only validators + manager
  output    per-target files, combined JSON, JSONL stream (dedup + provenance)
  model     shared types (Finding, FindingSet, JSAsset)
```

---

## Notes

- Deterministic, pipeline-friendly, and safe to Ctrl+C — partial results are flushed.
- `--rate` is **per host**, so a big `-l` list of many hosts still runs wide while staying
  polite to each individual host.
- Reconstructed webpack chunks that don't exist simply 404 and are dropped — the tool
  errs toward fetching more, by design.
