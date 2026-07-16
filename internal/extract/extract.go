// Package extract runs the collected JS corpus through the pattern engine,
// decodes JWTs, gates generic secrets behind a Shannon-entropy filter, and
// emits deduplicated findings with provenance.
package extract

import (
	"regexp"
	"strings"

	"github.com/octayus/talon/internal/entropy"
	"github.com/octayus/talon/internal/model"
	"github.com/octayus/talon/internal/patterns"
)

// Engine performs extraction over asset contents.
type Engine struct {
	set        *patterns.Set
	entropyMin float64
}

// New builds an extraction engine.
func New(set *patterns.Set, entropyMin float64) *Engine {
	return &Engine{set: set, entropyMin: entropyMin}
}

// Validator is the subtype-to-validator mapping a pattern declares; exposed so
// the validate stage knows which findings are candidates.
func (e *Engine) ValidatorFor(subtype string) string {
	for _, p := range e.set.Patterns {
		if p.Name == subtype {
			return p.Validate
		}
	}
	return ""
}

// Extract scans a single asset and returns findings tagged with the source URL
// and originating target.
func (e *Engine) Extract(target string, asset model.JSAsset) []*model.Finding {
	var out []*model.Finding
	content := asset.Content
	src := asset.URL

	seen := map[string]struct{}{}
	add := func(f *model.Finding) {
		k := f.Type + "\x00" + f.Subtype + "\x00" + f.Value
		if _, ok := seen[k]; ok {
			return
		}
		seen[k] = struct{}{}
		f.Sources = []string{src}
		f.Targets = []string{target}
		out = append(out, f)
	}

	for _, p := range e.set.Patterns {
		re := p.Re()
		matches := re.FindAllStringSubmatch(content, -1)
		for _, m := range matches {
			val := m[0]
			if p.Group > 0 && p.Group < len(m) {
				val = m[p.Group]
			}
			val = strings.TrimSpace(val)
			if val == "" {
				continue
			}
			f := &model.Finding{
				Type:     p.Type,
				Subtype:  p.Name,
				Value:    val,
				Severity: p.Severity,
				Public:   p.Public,
			}
			if p.Entropy {
				ent := entropy.Shannon(val)
				f.Entropy = round(ent)
				if ent < e.entropyMin || entropy.LooksLikePlaceholder(val) {
					continue // filtered as noise
				}
			}
			if p.Public {
				f.Meta = map[string]string{"note": "expected-public — triage for misconfig"}
			}
			add(f)
		}
	}

	// JWTs: decoded locally (header alg + claims + exp), no network.
	for _, tok := range jwtRe.FindAllString(content, -1) {
		info, ok := decodeJWT(tok)
		if !ok {
			continue
		}
		sev := model.SevMedium
		if info.Expired {
			sev = model.SevLow
		}
		f := &model.Finding{
			Type:     "jwt",
			Subtype:  "jwt-" + strings.ToLower(info.Alg),
			Value:    tok,
			Severity: sev,
			Meta: map[string]string{
				"alg":    info.Alg,
				"typ":    info.Type,
				"iss":    info.Issuer,
				"sub":    info.Subject,
				"status": info.status(),
				"claims": truncate(info.Claims, 800),
			},
		}
		add(f)
	}

	// Subdomains related to the target host.
	if base := baseDomain(target); base != "" {
		for _, sd := range findSubdomains(content, base) {
			add(&model.Finding{
				Type:     "subdomain",
				Subtype:  "subdomain",
				Value:    sd,
				Severity: model.SevInfo,
			})
		}
	}

	return out
}

var round = func(f float64) float64 {
	return float64(int(f*100+0.5)) / 100
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// baseDomain returns the registrable-ish base (last two labels) of a target
// host or URL, good enough to scope subdomain extraction.
func baseDomain(target string) string {
	h := target
	if i := strings.Index(h, "://"); i >= 0 {
		h = h[i+3:]
	}
	if i := strings.IndexAny(h, "/:?"); i >= 0 {
		h = h[:i]
	}
	h = strings.TrimSuffix(h, ".")
	labels := strings.Split(h, ".")
	if len(labels) < 2 {
		return ""
	}
	return strings.ToLower(strings.Join(labels[len(labels)-2:], "."))
}

func findSubdomains(content, base string) []string {
	re := regexp.MustCompile(`(?i)\b([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\.` + regexp.QuoteMeta(base) + `)\b`)
	seen := map[string]struct{}{}
	var out []string
	for _, m := range re.FindAllStringSubmatch(content, -1) {
		sd := strings.ToLower(m[1])
		if sd == base {
			continue
		}
		if _, ok := seen[sd]; ok {
			continue
		}
		seen[sd] = struct{}{}
		out = append(out, sd)
	}
	return out
}
