package main

import (
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
)

// tiers are the values of an entry's tier. The empty tier is the default one.
var tiers = []string{"", "default", "extended", "full"}

const tierAll = "all"

// selectCorpora picks what runs. Names given with -only run whatever their tier, unless a tier
// is chosen too, which then has to hold them. With neither, the default tier runs, which is what
// the entries of corpora.json ran before tiers existed.
func selectCorpora(cfg *corporaFile, only []string, tier string) ([]*corpus, error) {
	if tier != "" && tier != tierAll && !slices.Contains(tiers[1:], tier) {
		return nil, fmt.Errorf("unknown tier %q (have %s, %s)", tier, strings.Join(tiers[1:], ", "), tierAll)
	}
	var names []string
	for _, c := range cfg.Corpora {
		names = append(names, c.Name)
	}
	for _, o := range only {
		if !slices.Contains(names, o) {
			return nil, fmt.Errorf("unknown corpus %q (have %s)", o, strings.Join(names, ", "))
		}
	}
	var out []*corpus
	for i := range cfg.Corpora {
		c := &cfg.Corpora[i]
		inTier := tier == tierAll || (tier == "" && (c.Tier == "" || c.Tier == "default")) ||
			(tier != "" && tier != tierAll && (c.Tier == tier || (tier == "default" && c.Tier == "")))
		switch {
		case len(only) > 0 && !slices.Contains(only, c.Name):
		case len(only) > 0 && tier != "" && !inTier:
			return nil, fmt.Errorf("corpus %q is not in the tier %q", c.Name, tier)
		case len(only) > 0 || inTier:
			out = append(out, c)
		}
	}
	return out, nil
}

// corpus is one entry of corpora.json. Which fields apply depends on Kind.
type corpus struct {
	Name    string   `json:"name"`
	Kind    string   `json:"kind"`
	Repo    string   `json:"repo"`
	Rev     string   `json:"rev"`
	Path    string   `json:"path,omitempty"`
	Sparse  []string `json:"sparse,omitempty"`
	Command []string `json:"command"`
	// Tier says when an entry runs: "default" (or empty) with no choice, "extended" for the suites by
	// purpose and language, which a workflow starts on request, and "full" for the large ones.
	Tier string `json:"tier,omitempty"`
	// Timing overrides whether wall time and memory are measured. The default is true for a
	// corpus that analyzes one tree, and false for a corpus made of many units.
	Timing *bool `json:"timing,omitempty"`

	Labels         *labels  `json:"labels,omitempty"`          // owasp-csv
	SkipCategories []string `json:"skip_categories,omitempty"` // cwe-csv
	// Queries maps a KICS query directory (relative to assets/queries) to the lafke rules that
	// count as finding it. A query that is not listed is not scored.
	Queries      map[string][]string   `json:"queries,omitempty"`       // kics
	QueryFilters map[string]kicsFilter `json:"query_filters,omitempty"` // kics
	// Pin fixes the corpus tool output a lafke-corpus entry evaluates: configuration, seed and content.
	Pin *corpusPin `json:"pin,omitempty"` // lafke-corpus
}

type corporaFile struct {
	CWEGroups [][]int  `json:"cwe_groups"`
	Corpora   []corpus `json:"corpora"`
}

func loadCorpora(path string) (*corporaFile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var f corporaFile
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	seen := map[string]bool{}
	for _, c := range f.Corpora {
		if seen[c.Name] {
			return nil, fmt.Errorf("%s: duplicate corpus %q", path, c.Name)
		}
		seen[c.Name] = true
		if !slices.Contains(tiers, c.Tier) {
			return nil, fmt.Errorf("%s: corpus %q has unknown tier %q (have %s)", path, c.Name, c.Tier, strings.Join(tiers[1:], ", "))
		}
		if _, ok := suites[c.Kind]; !ok {
			return nil, fmt.Errorf("%s: corpus %q has unknown kind %q", path, c.Name, c.Kind)
		}
		if len(c.Rev) != 40 {
			return nil, fmt.Errorf("%s: corpus %q: rev must be a full 40-character commit hash", path, c.Name)
		}
		if ck, ok := suites[c.Kind].(checker); ok {
			if err := ck.check(&c); err != nil {
				return nil, fmt.Errorf("%s: corpus %q: %w", path, c.Name, err)
			}
		}
	}
	return &f, nil
}

// unit is one directory that lafke analyzes on its own.
type unit struct {
	Name string // unique within the corpus
	Dir  string // absolute directory handed to lafke
	// Prefix is prepended to the file names lafke reports, so they are relative to the
	// repository root when Dir is a subdirectory of it.
	Prefix string
	Meta   any // suite-specific data
}

type unitResult struct {
	diag       diagnostic
	findings   []finding
	incomplete int
	timedOut   bool   // lafke did not finish in time; the unit has no findings
	failed     string // lafke failed on the unit (not a timeout), or its report could not be read; the unit has no findings
	// unsupported says why the tool was not run on the unit: it does not read its language or
	// format. The unit has no findings, and is no analysis.
	unsupported string
	// What the run of the tool took, when it was measured: seconds of wall and CPU time and the
	// peak memory in MiB. Zero when it was not.
	wall, cpu, rss float64
}

// suite fetches a corpus, splits it into units and scores the findings of every unit.
type suite interface {
	prepare(e *env, c *corpus) ([]unit, error)
	score(e *env, c *corpus, units []unit, res map[string]*unitResult) (*accuracy, error)
}

// checker is implemented by a suite that has rules for its entries of corpora.json.
type checker interface{ check(c *corpus) error }

// failureTolerant is implemented by a suite whose units are independent cases. When lafke fails
// on one (it exits with an error, or its report cannot be read), that case has no findings and
// is reported as not analyzed. For the other suites a failure stops the run.
type failureTolerant interface{ tolerateFailures() }

// evaluator is implemented by a suite that reports more than an accuracy.
type evaluator interface {
	evaluate(e *env, c *corpus, units []unit, res map[string]*unitResult) (*accuracy, *corpusReport, error)
}

// scoreCorpus scores a corpus with its suite, and returns its report if the suite has one.
func scoreCorpus(e *env, c *corpus, units []unit, res map[string]*unitResult) (*accuracy, *corpusReport, error) {
	if ev, ok := suites[c.Kind].(evaluator); ok {
		return ev.evaluate(e, c, units, res)
	}
	acc, err := suites[c.Kind].score(e, c, units, res)
	return acc, nil, err
}

var suites = map[string]suite{
	"owasp-csv": owaspSuite{},
	"cwe-csv":   cweCSVSuite{},
	"juliet":    julietSuite{},
	"vulnbench": vulnbenchSuite{},
	"kics":      kicsSuite{},

	kindLafkeCorpus:    lafkeCorpusSuite{},
	kindLafkeCorpusIaC: lafkeCorpusSuite{},
}

// env is what the suites share.
type env struct {
	cache  string
	work   string
	groups cweGroups
	sem    chan struct{} // limits concurrent git operations
	// exports maps the name of a lafke-corpus entry to a local tree export that is evaluated
	// instead of generating the corpus from its pinned revision.
	exports map[string]string
	// metadata maps the name of a lafke-corpus entry to the evaluation metadata of that export.
	metadata map[string]string
}
