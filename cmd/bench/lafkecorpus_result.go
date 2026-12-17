package main

import (
	"encoding/json"
	"io"
	"os"
	"strings"
)

// exportInfo says which export was evaluated. It is copied from the manifest, apart from the
// holdout key id, which is never read.
type exportInfo struct {
	CorpusVersion    string         `json:"corpus_version"`
	SchemaVersion    int            `json:"schema_version"`
	GeneratorVersion string         `json:"generator_version"`
	TemplateVersion  int            `json:"template_version"`
	SourceGit        *string        `json:"source_git"`
	SourceDirty      *bool          `json:"source_dirty"`
	Config           map[string]any `json:"config"`
	ConfigHash       string         `json:"config_hash"`
	Seed             *int64         `json:"seed,omitempty"`
	FilesDigest      string         `json:"files_digest"`
	ManifestSHA256   string         `json:"manifest_sha256"`
	Cases            int            `json:"cases"`
	ByStatus         map[string]int `json:"by_status"`
	Splits           map[string]int `json:"splits"`
	// Metadata is the evaluation metadata that the results are sliced by, or nil when none was given.
	Metadata *metadataInfo `json:"metadata,omitempty"`
}

func (x *treeExport) info() *exportInfo {
	m := &x.Manifest
	config := map[string]any{}
	for k, v := range m.Config {
		// A configuration has no key in it; this is a guard, not a feature.
		if !strings.Contains(strings.ToLower(k), "key") {
			config[k] = v
		}
	}
	out := &exportInfo{
		CorpusVersion: m.CorpusVersion, SchemaVersion: m.SchemaVersion, GeneratorVersion: m.GeneratorVersion,
		TemplateVersion: m.TemplateVersion, SourceGit: m.SourceRevision.Git, SourceDirty: m.SourceRevision.Dirty,
		Config: config, ConfigHash: m.ConfigHash, Seed: m.Seed, FilesDigest: x.FilesDigest, ManifestSHA256: x.ManifestSHA,
		Cases: len(x.Cases), ByStatus: m.Counts.ByStatus, Splits: m.Splits,
	}
	if x.Metadata != nil {
		info := x.Metadata.Info
		out.Metadata = &info
	}
	return out
}

// discrepancy is a case where lafke and the expectation disagree, or where there is no
// verdict: what was expected, what lafke reported, and how far the analysis got. It holds no
// source code.
type discrepancy struct {
	Case     string           `json:"case"`
	Outcome  string           `json:"outcome"`
	Expected expectedInfo     `json:"expected"`
	Analysis analysisInfo     `json:"analysis"`
	Findings []matchedFinding `json:"findings"`
}

type expectedInfo struct {
	Status     string         `json:"status"`
	CWE        string         `json:"cwe"`
	Category   string         `json:"category"`
	Locations  []caseLocation `json:"locations"`
	Framework  string         `json:"framework"`
	Split      string         `json:"split"`
	Generation string         `json:"generation"`
	LabelBasis string         `json:"label_basis"`
	PairID     string         `json:"pair_id,omitempty"`
	ParentID   string         `json:"parent_id,omitempty"`
}

type analysisInfo struct {
	Status             string `json:"status"`
	IncompleteFindings int    `json:"incomplete_findings,omitempty"`
	Error              string `json:"error,omitempty"`
}

const outcomeUnknownFlagged = "unknown-flagged"

// discrepancies lists, by case id, the false positives, the false negatives, the safe cases
// without a verdict, and the unknown cases that lafke flagged.
func (r *corpusReport) discrepancies() []discrepancy {
	var out []discrepancy
	for _, v := range r.verdicts {
		outcome := v.Outcome
		switch {
		case outcome == outcomeUnknown && v.Flagged:
			outcome = outcomeUnknownFlagged
		case outcome == outcomeFP, outcome == outcomeFN, outcome == outcomeUnscored:
		default:
			continue
		}
		c := v.Case
		d := discrepancy{
			Case:    c.ID,
			Outcome: outcome,
			Expected: expectedInfo{
				Status: c.Status, CWE: c.CWE, Category: c.Category, Locations: c.Expected, Framework: c.Framework,
				Split: c.Split, Generation: c.Generation(), LabelBasis: c.LabelBase, PairID: c.PairID, ParentID: c.ParentID,
			},
			Analysis: analysisInfo{Status: v.Analysis, IncompleteFindings: v.IncompleteFindings, Error: v.Error},
			Findings: v.Findings,
		}
		if d.Findings == nil {
			d.Findings = []matchedFinding{}
		}
		out = append(out, d)
	}
	return out
}

// writeDiscrepancies writes one JSON object per line.
func writeDiscrepancies(w io.Writer, ds []discrepancy) error {
	enc := json.NewEncoder(w)
	for _, d := range ds {
		if err := enc.Encode(d); err != nil {
			return err
		}
	}
	return nil
}

func writeDiscrepanciesFile(path string, rep *corpusReport) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	if err := writeDiscrepancies(f, rep.discrepancies()); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
