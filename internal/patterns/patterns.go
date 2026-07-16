// Package patterns loads the regex pattern set (embedded default + optional
// user-supplied YAML/JSON) used by the extraction engine.
package patterns

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

//go:embed default_patterns.yaml
var defaultYAML []byte

// Pattern is a single named detection rule.
type Pattern struct {
	Name     string `yaml:"name" json:"name"`
	Type     string `yaml:"type" json:"type"`
	Regex    string `yaml:"regex" json:"regex"`
	Group    int    `yaml:"group" json:"group"`
	Severity string `yaml:"severity" json:"severity"`
	Public   bool   `yaml:"public" json:"public"`
	Entropy  bool   `yaml:"entropy" json:"entropy"`
	Validate string `yaml:"validate" json:"validate"`

	re *regexp.Regexp
}

// Re returns the compiled regexp.
func (p *Pattern) Re() *regexp.Regexp { return p.re }

// Set is a compiled collection of patterns.
type Set struct {
	Patterns []*Pattern
}

type fileShape struct {
	Patterns []*Pattern `yaml:"patterns" json:"patterns"`
}

// Default returns the compiled embedded pattern set.
func Default() (*Set, error) {
	return parse(defaultYAML, "yaml")
}

// Load merges the embedded default set with a user file (YAML or JSON, chosen
// by extension). User patterns are appended; duplicate names override defaults.
func Load(path string) (*Set, error) {
	base, err := Default()
	if err != nil {
		return nil, err
	}
	if path == "" {
		return base, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read patterns file: %w", err)
	}
	format := "yaml"
	if strings.HasSuffix(strings.ToLower(path), ".json") {
		format = "json"
	}
	user, err := parse(data, format)
	if err != nil {
		return nil, fmt.Errorf("parse patterns file: %w", err)
	}
	return base.merge(user), nil
}

func (s *Set) merge(other *Set) *Set {
	idx := map[string]int{}
	out := make([]*Pattern, 0, len(s.Patterns)+len(other.Patterns))
	for _, p := range s.Patterns {
		idx[p.Name] = len(out)
		out = append(out, p)
	}
	for _, p := range other.Patterns {
		if i, ok := idx[p.Name]; ok {
			out[i] = p
		} else {
			idx[p.Name] = len(out)
			out = append(out, p)
		}
	}
	return &Set{Patterns: out}
}

func parse(data []byte, format string) (*Set, error) {
	var fs fileShape
	var err error
	if format == "json" {
		err = json.Unmarshal(data, &fs)
	} else {
		err = yaml.Unmarshal(data, &fs)
	}
	if err != nil {
		return nil, err
	}
	set := &Set{}
	for _, p := range fs.Patterns {
		if p.Regex == "" || p.Name == "" {
			continue
		}
		re, cerr := regexp.Compile(p.Regex)
		if cerr != nil {
			return nil, fmt.Errorf("pattern %q: bad regex: %w", p.Name, cerr)
		}
		p.re = re
		if p.Severity == "" {
			p.Severity = "info"
		}
		set.Patterns = append(set.Patterns, p)
	}
	if len(set.Patterns) == 0 {
		return nil, fmt.Errorf("no valid patterns loaded")
	}
	return set, nil
}
