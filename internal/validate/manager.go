// Package validate performs opt-in, non-destructive, read-only identity checks
// to confirm that a candidate token is live. Every validator is a pluggable
// module; validation is off by default and enabled per type (e.g. aws,github).
package validate

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/octayus/talon/internal/model"
)

// Manager holds the enabled validators and runs them over findings.
type Manager struct {
	enabled map[string]bool
	token   map[string]tokenValidator
	hc      *http.Client
}

// AllNames lists every validator this build ships with.
func AllNames() []string {
	return []string{"aws", "github", "gitlab", "slack", "stripe", "sendgrid"}
}

// New builds a Manager enabling only the named validators. Unknown names are
// ignored by the caller after Validate reports them.
func New(names []string, timeout time.Duration) *Manager {
	enabled := map[string]bool{}
	for _, n := range names {
		n = strings.TrimSpace(strings.ToLower(n))
		if n != "" {
			enabled[n] = true
		}
	}
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	m := &Manager{
		enabled: enabled,
		hc:      &http.Client{Timeout: timeout},
		token: map[string]tokenValidator{
			"github":   githubValidator{},
			"gitlab":   gitlabValidator{},
			"slack":    slackValidator{},
			"stripe":   stripeValidator{},
			"sendgrid": sendgridValidator{},
		},
	}
	return m
}

// Enabled reports whether any validator is turned on.
func (m *Manager) Any() bool { return len(m.enabled) > 0 }

// Unknown returns enabled names that don't correspond to a real validator.
func (m *Manager) Unknown() []string {
	valid := map[string]bool{}
	for _, n := range AllNames() {
		valid[n] = true
	}
	var out []string
	for n := range m.enabled {
		if !valid[n] {
			out = append(out, n)
		}
	}
	return out
}

// Run validates each finding whose declared validator is enabled. validatorFor
// maps a finding subtype to a validator name (from the pattern definition).
// findings is the full deduplicated set (needed to pair AWS keys with secrets).
func (m *Manager) Run(ctx context.Context, findings []*model.Finding, validatorFor func(subtype string) string) {
	if len(m.enabled) == 0 {
		return
	}
	secretsBySource := m.awsSecretIndex(findings)

	for _, f := range findings {
		if ctx.Err() != nil {
			return
		}
		name := validatorFor(f.Subtype)
		if name == "" || !m.enabled[name] {
			continue
		}
		if name == "aws" {
			f.Validation = m.runAWS(ctx, f, secretsBySource)
			continue
		}
		if tv, ok := m.token[name]; ok {
			res := tv.Validate(ctx, m.hc, f.Value)
			f.Validation = &res
		}
	}
}

// runAWS pairs an access key with candidate secrets seen in the same source
// file(s) and tries each until one authenticates.
func (m *Manager) runAWS(ctx context.Context, f *model.Finding, secretsBySource map[string][]string) *model.Validation {
	candidates := map[string]struct{}{}
	for _, src := range f.Sources {
		for _, s := range secretsBySource[src] {
			candidates[s] = struct{}{}
		}
	}
	if len(candidates) == 0 {
		return &model.Validation{Validator: "aws", Detail: "no paired secret found in source; cannot validate access key alone"}
	}
	var last model.Validation
	for secret := range candidates {
		if ctx.Err() != nil {
			break
		}
		res := validateAWS(ctx, m.hc, f.Value, secret)
		if res.Live {
			return &res
		}
		last = res
	}
	last.Detail = "tried " + itoa(len(candidates)) + " paired secret(s); none authenticated"
	return &last
}

// awsSecretIndex maps every JS source URL to the AWS secret-shaped values found
// in it, so access keys can be paired for validation.
func (m *Manager) awsSecretIndex(findings []*model.Finding) map[string][]string {
	idx := map[string][]string{}
	for _, f := range findings {
		if f.Subtype != "aws-secret-access-key" && f.Type != "secret-generic" {
			continue
		}
		// Only 40-char base64-ish values are plausible AWS secrets.
		if len(f.Value) != 40 {
			continue
		}
		for _, src := range f.Sources {
			idx[src] = append(idx[src], f.Value)
		}
	}
	return idx
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	neg := i < 0
	if neg {
		i = -i
	}
	var buf [20]byte
	p := len(buf)
	for i > 0 {
		p--
		buf[p] = byte('0' + i%10)
		i /= 10
	}
	if neg {
		p--
		buf[p] = '-'
	}
	return string(buf[p:])
}
