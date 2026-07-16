// Package model holds the shared data types passed between stages.
package model

import (
	"sort"
	"strings"
	"sync"
)

// Severity levels used for ranking findings.
const (
	SevInfo   = "info"
	SevLow    = "low"
	SevMedium = "medium"
	SevHigh   = "high"
)

// Finding is a single deduplicated discovery. Provenance (the JS files it was
// seen in and the originating targets) is always retained — never collapsed.
type Finding struct {
	Type       string            `json:"type"`              // endpoint, subdomain, bucket, jwt, secret, secret-generic
	Subtype    string            `json:"subtype,omitempty"` // aws-access-key, github-pat, s3, ...
	Value      string            `json:"value"`
	Severity   string            `json:"severity"`
	Public     bool              `json:"expected_public,omitempty"` // client-public key: triage for misconfig
	Entropy    float64           `json:"entropy,omitempty"`
	Sources    []string          `json:"sources"`           // JS file URLs the finding was extracted from
	Targets    []string          `json:"targets"`           // originating targets
	Meta       map[string]string `json:"meta,omitempty"`    // JWT claims, decode info, etc.
	Validation *Validation       `json:"validation,omitempty"`
}

// Validation is the result of an opt-in live identity check.
type Validation struct {
	Validator string `json:"validator"`
	Live      bool   `json:"live"`
	Detail    string `json:"detail,omitempty"`
	Identity  string `json:"identity,omitempty"`
	Error     string `json:"error,omitempty"`
}

// Key is the identity used for run-wide deduplication.
func (f *Finding) Key() string {
	return f.Type + "\x00" + f.Subtype + "\x00" + f.Value
}

// FindingSet is a concurrency-safe, deduplicating collection of findings that
// merges provenance across duplicate values.
type FindingSet struct {
	mu sync.Mutex
	m  map[string]*Finding
}

// NewFindingSet returns an empty set.
func NewFindingSet() *FindingSet {
	return &FindingSet{m: make(map[string]*Finding)}
}

// Add merges a finding into the set, unioning sources/targets on duplicates.
// It returns true if this was the first time the value was seen.
func (s *FindingSet) Add(f *Finding) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := f.Key()
	existing, ok := s.m[k]
	if !ok {
		cp := *f
		cp.Sources = uniqAppend(nil, f.Sources...)
		cp.Targets = uniqAppend(nil, f.Targets...)
		s.m[k] = &cp
		return true
	}
	existing.Sources = uniqAppend(existing.Sources, f.Sources...)
	existing.Targets = uniqAppend(existing.Targets, f.Targets...)
	if existing.Validation == nil && f.Validation != nil {
		existing.Validation = f.Validation
	}
	return false
}

// All returns a stable, sorted snapshot of every finding.
func (s *FindingSet) All() []*Finding {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*Finding, 0, len(s.m))
	for _, f := range s.m {
		out = append(out, f)
	}
	sortFindings(out)
	return out
}

// Len reports how many unique findings are held.
func (s *FindingSet) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.m)
}

func sortFindings(fs []*Finding) {
	rank := map[string]int{SevHigh: 0, SevMedium: 1, SevLow: 2, SevInfo: 3}
	sort.SliceStable(fs, func(i, j int) bool {
		ri, rj := rank[fs[i].Severity], rank[fs[j].Severity]
		if ri != rj {
			return ri < rj
		}
		if fs[i].Type != fs[j].Type {
			return fs[i].Type < fs[j].Type
		}
		return fs[i].Value < fs[j].Value
	})
}

func uniqAppend(dst []string, vals ...string) []string {
	seen := make(map[string]struct{}, len(dst))
	for _, v := range dst {
		seen[v] = struct{}{}
	}
	for _, v := range vals {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		if _, ok := seen[v]; ok {
			continue
		}
		seen[v] = struct{}{}
		dst = append(dst, v)
	}
	sort.Strings(dst)
	return dst
}

// JSAsset is a single collected JavaScript (or JSON) resource.
type JSAsset struct {
	URL     string
	Content string
	Via     string // "static", "browser", "chunkmap"
}
