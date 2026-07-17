# talon

A fast, concurrent JavaScript reconnaissance and secret-extraction CLI written in Go.

Discover every JavaScript file across your targets (static crawl + headless browser + webpack reconstruction), extract endpoints, secrets, tokens, and validate findings with optional read-only checks. Results are deduplicated but retain full provenance.

## Features

- **Two-tier collection:** Static parsing of HTML/JS + optional headless browser crawling for SPAs
- **Dual concurrency control:** Tune HTTP workers and browser contexts independently
- **Per-host rate limiting:** Stay polite (default 5 req/s per host)
- **Smart extraction:** API endpoints, secrets, tokens, JWTs, S3/GCS/Azure buckets, subdomains
- **High-signal pattern matching:** AWS, GitHub, Stripe, Google, Slack, Twilio, SendGrid keys + generic entropy filtering
- **Client-public key detection:** Firebase, Stripe `pk_`, Google Maps, etc. flagged separately
- **Custom patterns:** Add regexes via YAML/JSON without recompiling
- **Pluggable validators:** Optional read-only identity checks (AWS SigV4, GitHub, Slack, Stripe, SendGrid, GitLab)
- **Pipeline-friendly output:** JSON, JSONL, per-target files, and a combined report

## Install

### Recommended: `go install`

Requires Go 1.21+:

```bash
go install github.com/octayus/talon@latest
talon -d example.com -o out
```

### From source

```bash
git clone https://github.com/octayus/talon
cd talon
go build -o talon .
```

### Browser tier (one-time)

For headless crawling, install the Chromium build:

```bash
go run github.com/playwright-community/playwright-go/cmd/playwright@v0.5001.0 install chromium --with-deps
```

If unavailable, talon falls back to static-only mode.

## Usage

### Input modes (auto-detected)

```bash
talon -d example.com -o out              # bare domain
talon -u https://app.example.com -o out  # full URL
talon -l targets.txt -o out              # file (one per line)
cat subdomains.txt | talon -o out        # stdin
```

### Common examples

```bash
talon -d example.com --verbose -o out
talon -u https://app.example.com --force-browser -o out
talon -l targets.txt --rate 3 --validate github,slack -o out
subfinder -d example.com -silent | talon --no-browser -o out
```

## Output

```
out/
├── combined.json           # all findings + summary + validation
├── findings.jsonl          # streaming findings (no endpoints)
├── endpoints.json          # discovered API endpoints
├── endpoints.txt           # unique endpoints only (pipe-friendly)
└── targets/
    └── example.com.json    # per-target findings
```

Every finding includes `sources` (the JS files it came from) and `targets`.

## Key flags

```
-l, -u, -d               input (list / URL / bare domain)
-o <dir>                 output directory (default: talon-out)
--http-concurrency N     HTTP workers (default: 25)
--browser-concurrency N  browser contexts (default: 10)
--rate N                 requests/sec per host (default: 5)
--depth N                JS recursion depth (default: 3)
--max-urls N             URLs per target cap (default: 3000)
--timeout D              per-request timeout (default: 20s)
--no-browser             skip headless browser
--force-browser          always use browser
--entropy F              min entropy for generic matches (default: 3.5)
--patterns <file>        custom YAML/JSON patterns
--validate a,b,c         enable validators (off by default)
--verbose                verbose logging
-h                       full help
```

## Custom patterns

Add patterns via YAML or JSON (merged over defaults):

```yaml
patterns:
  - name: acme-token
    type: secret
    regex: '\bacme_[0-9a-f]{32}\b'
    severity: high
    entropy: false
```

Load with `--patterns mypatterns.yaml`. See `internal/patterns/default_patterns.yaml` for the reference set.

## Validation

Enable with `--validate`. Supported validators (all read-only):

| Validator | Check |
|-----------|-------|
| `aws` | `sts:GetCallerIdentity` |
| `github` | `GET /user` |
| `gitlab` | `GET /api/v4/user` |
| `slack` | `auth.test` |
| `stripe` | `GET /v1/account` |
| `sendgrid` | `GET /v3/scopes` |

Results written to `combined.json`.

## Architecture

```
internal/
  input      target parsing / stdin
  collect    two-tier collection (fetch + browser)
  extract    pattern engine + JWT decode
  entropy    Shannon entropy filtering
  patterns   defaults + custom loader
  validate   pluggable validators
  output     files + JSON + JSONL (dedup + provenance)
  model      shared types
```

## Notes

- Deterministic and pipeline-safe; Ctrl+C flushes partial results
- `--rate` limits per host, so large lists run wide while staying polite
- Nonexistent webpack chunks 404 and are dropped
