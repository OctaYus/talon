// Package output writes results to an output directory: per-target result
// files, one combined JSON for the run, and a JSONL stream for piping. Findings
// are deduplicated across the whole run while retaining full provenance.
package output

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/octayus/talon/internal/model"
	"github.com/octayus/talon/internal/ui"
)

// Writer coordinates all run output. It is safe for concurrent use.
// Endpoints are kept out of the main finding streams and written to their own
// files; every other finding type (buckets, secrets, JWTs, subdomains) stays
// in the primary findings output.
type Writer struct {
	dir       string
	targetDir string

	mu            sync.Mutex
	jsonl         *os.File
	endpointJSONL *os.File
	global        *model.FindingSet // non-endpoint findings
	endpoints     *model.FindingSet // endpoint findings only
	perTarget     map[string]int    // target -> finding count
	assets        map[string]int    // target -> asset count
}

// New creates the output directory tree and opens the JSONL streams.
func New(dir string) (*Writer, error) {
	if dir == "" {
		dir = "talon-out"
	}
	targetDir := filepath.Join(dir, "targets")
	if err := os.MkdirAll(targetDir, 0o755); err != nil {
		return nil, err
	}
	jsonl, err := os.Create(filepath.Join(dir, "findings.jsonl"))
	if err != nil {
		return nil, err
	}
	epJSONL, err := os.Create(filepath.Join(dir, "endpoints.jsonl"))
	if err != nil {
		jsonl.Close()
		return nil, err
	}
	return &Writer{
		dir:           dir,
		targetDir:     targetDir,
		jsonl:         jsonl,
		endpointJSONL: epJSONL,
		global:        model.NewFindingSet(),
		endpoints:     model.NewFindingSet(),
		perTarget:     map[string]int{},
		assets:        map[string]int{},
	}, nil
}

func isEndpoint(f *model.Finding) bool { return f.Type == "endpoint" }

// AddTarget records a target's findings: merges them into the run-wide
// deduplicated set (streaming newly seen ones to JSONL) and writes a
// per-target result file. assetCount is how many JS assets were scanned.
func (w *Writer) AddTarget(target string, findings []*model.Finding, assetCount int) error {
	var mainFindings, endpoints []*model.Finding

	w.mu.Lock()
	for _, f := range findings {
		if isEndpoint(f) {
			endpoints = append(endpoints, f)
			if w.endpoints.Add(f) {
				w.streamLocked(w.endpointJSONL, f)
			}
			continue
		}
		mainFindings = append(mainFindings, f)
		if w.global.Add(f) {
			w.streamLocked(w.jsonl, f)
		}
	}
	w.perTarget[target] = len(mainFindings)
	w.assets[target] = assetCount
	w.mu.Unlock()

	return w.writeTargetFile(target, mainFindings, endpoints, assetCount)
}

func (w *Writer) streamLocked(f *os.File, finding *model.Finding) {
	b, err := json.Marshal(finding)
	if err != nil {
		return
	}
	f.Write(b)
	f.Write([]byte("\n"))
}

func (w *Writer) writeTargetFile(target string, findings, endpoints []*model.Finding, assetCount int) error {
	name := sanitize(target) + ".json"
	path := filepath.Join(w.targetDir, name)
	payload := targetReport{
		Target:      target,
		GeneratedAt: time.Now().UTC(),
		AssetCount:  assetCount,
		Findings:    findings,
	}
	if err := writeJSON(path, payload); err != nil {
		return err
	}
	// Per-target endpoints, kept separate from the finding report.
	if len(endpoints) > 0 {
		epPath := filepath.Join(w.targetDir, sanitize(target)+".endpoints.json")
		if err := writeJSON(epPath, targetEndpoints{
			Target:      target,
			GeneratedAt: time.Now().UTC(),
			Endpoints:   endpoints,
		}); err != nil {
			return err
		}
	}
	return nil
}

// RunMeta is high-level metadata about the whole run.
type RunMeta struct {
	StartedAt time.Time         `json:"started_at"`
	EndedAt   time.Time         `json:"ended_at"`
	Targets   int               `json:"targets"`
	Config    map[string]string `json:"config"`
	Aborted   bool              `json:"aborted"`
}

// Finalize writes the combined run report and returns a short summary string.
func (w *Writer) Finalize(meta RunMeta) (string, error) {
	w.mu.Lock()
	defer w.mu.Unlock()

	all := w.global.All()
	byType := map[string]int{}
	bySeverity := map[string]int{}
	validatedLive := 0
	for _, f := range all {
		byType[f.Type]++
		bySeverity[f.Severity]++
		if f.Validation != nil && f.Validation.Live {
			validatedLive++
		}
	}

	endpoints := w.endpoints.All()

	combined := combinedReport{
		Meta:          meta,
		TotalFindings: len(all),
		EndpointCount: len(endpoints),
		ByType:        byType,
		BySeverity:    bySeverity,
		ValidatedLive: validatedLive,
		Findings:      all,
	}
	if err := writeJSON(filepath.Join(w.dir, "combined.json"), combined); err != nil {
		return "", err
	}

	// Endpoints go to their own combined files (JSON with provenance + a plain
	// sorted value list for piping).
	if err := writeJSON(filepath.Join(w.dir, "endpoints.json"), endpointReport{
		Meta:      meta,
		Count:     len(endpoints),
		Endpoints: endpoints,
	}); err != nil {
		return "", err
	}
	if err := w.writeEndpointsText(endpoints); err != nil {
		return "", err
	}

	var b strings.Builder
	fmt.Fprintf(&b, "%s unique findings across %s target(s)\n",
		ui.Bold(itoa(len(all))), ui.Bold(itoa(meta.Targets)))
	fmt.Fprintf(&b, "  by severity: %s\n", severitySummary(bySeverity))
	fmt.Fprintf(&b, "  by type:     %s\n", kvSummary(byType, sortedKeys(byType)))
	fmt.Fprintf(&b, "  endpoints:   %s (in endpoints.json / endpoints.jsonl / endpoints.txt)\n",
		ui.Cyan(itoa(len(endpoints))))
	if validatedLive > 0 {
		fmt.Fprintf(&b, "  %s\n", ui.Green(fmt.Sprintf("validated live: %d", validatedLive)))
	}
	fmt.Fprintf(&b, "  output: %s", ui.Bold(w.dir))
	return b.String(), nil
}

func (w *Writer) writeEndpointsText(endpoints []*model.Finding) error {
	f, err := os.Create(filepath.Join(w.dir, "endpoints.txt"))
	if err != nil {
		return err
	}
	defer f.Close()
	seen := make(map[string]struct{}, len(endpoints))
	vals := make([]string, 0, len(endpoints))
	for _, e := range endpoints {
		if _, ok := seen[e.Value]; ok {
			continue // same URL can match multiple patterns; the value list is unique
		}
		seen[e.Value] = struct{}{}
		vals = append(vals, e.Value)
	}
	sort.Strings(vals)
	for _, v := range vals {
		fmt.Fprintln(f, v)
	}
	return nil
}

// Findings returns the run-wide deduplicated finding set. The returned
// pointers are the canonical stored objects, so mutating them (e.g. attaching
// validation results) is reflected in the combined report written by Finalize.
func (w *Writer) Findings() []*model.Finding {
	return w.global.All()
}

// Close flushes and closes the JSONL streams.
func (w *Writer) Close() {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, f := range []*os.File{w.jsonl, w.endpointJSONL} {
		if f != nil {
			f.Sync()
			f.Close()
		}
	}
}

type targetReport struct {
	Target      string           `json:"target"`
	GeneratedAt time.Time        `json:"generated_at"`
	AssetCount  int              `json:"asset_count"`
	Findings    []*model.Finding `json:"findings"`
}

type targetEndpoints struct {
	Target      string           `json:"target"`
	GeneratedAt time.Time        `json:"generated_at"`
	Endpoints   []*model.Finding `json:"endpoints"`
}

type combinedReport struct {
	Meta          RunMeta          `json:"meta"`
	TotalFindings int              `json:"total_findings"`
	EndpointCount int              `json:"endpoint_count"`
	ByType        map[string]int   `json:"by_type"`
	BySeverity    map[string]int   `json:"by_severity"`
	ValidatedLive int              `json:"validated_live"`
	Findings      []*model.Finding `json:"findings"`
}

type endpointReport struct {
	Meta      RunMeta          `json:"meta"`
	Count     int              `json:"count"`
	Endpoints []*model.Finding `json:"endpoints"`
}

func writeJSON(path string, v any) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func sanitize(s string) string {
	s = strings.TrimPrefix(s, "https://")
	s = strings.TrimPrefix(s, "http://")
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '-', r == '_':
			b.WriteRune(r)
		default:
			b.WriteRune('_')
		}
	}
	out := b.String()
	if len(out) > 150 {
		out = out[:150]
	}
	if out == "" {
		out = "target"
	}
	return out
}

func severitySummary(m map[string]int) string {
	var parts []string
	for _, k := range []string{"high", "medium", "low", "info"} {
		if v, ok := m[k]; ok && v > 0 {
			parts = append(parts, fmt.Sprintf("%s=%d", ui.Severity(k), v))
		}
	}
	if len(parts) == 0 {
		return "(none)"
	}
	return strings.Join(parts, " ")
}

func kvSummary(m map[string]int, order []string) string {
	var parts []string
	for _, k := range order {
		if v, ok := m[k]; ok && v > 0 {
			parts = append(parts, fmt.Sprintf("%s=%d", k, v))
		}
	}
	if len(parts) == 0 {
		return "(none)"
	}
	return strings.Join(parts, " ")
}

func itoa(i int) string { return strconv.Itoa(i) }

func sortedKeys(m map[string]int) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}
