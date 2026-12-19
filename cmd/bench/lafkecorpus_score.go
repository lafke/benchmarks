package main

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// Lafke corpus cases are scored one by one. A case is one unit: lafke is given its files and
// nothing else, and the answer is read afterwards from expectations.jsonl.
//
// A finding belongs to a case when it has the case's weakness (its CWE or one of the same
// group, as for the other corpora) and its location lies inside a location the expectation is
// about. Only that finding decides the case:
//
//   - vulnerable: such a finding is a TP, its absence a FN. A finding of the weakness somewhere
//     else, or of another weakness at the location, does not find the vulnerability.
//   - safe: such a finding is a FP. "Safe" means the weakness is absent at the evaluated
//     locations, so a finding elsewhere, or of another weakness, is not a false positive.
//   - unknown: the label is not decided. The case is neither a TN nor a FP whatever lafke says.
//
// A TN needs a finished analysis. A safe case that timed out, failed, or was not fully analyzed
// (sast:analysis-incomplete) and has no finding is not a TN and not a FP: it is counted as
// unscored. A vulnerable case in the same state is a FN, which is what it is for the user.
type lafkeCorpusSuite struct{}

const (
	outcomeTP       = "tp"
	outcomeFP       = "fp"
	outcomeFN       = "fn"
	outcomeTN       = "tn"
	outcomeUnscored = "safe-unscored"
	outcomeUnknown  = "unknown"

	analysisOK         = "ok"
	analysisIncomplete = "incomplete" // lafke finished but could not analyze every file
	analysisTimeout    = "timeout"
	analysisError      = "error" // lafke failed, or its report was not readable
	// analysisUnsupported: the tool was not run, because it does not read the language or format
	// of the case. It is a gap in the tool, not in the case, and no tool analyzed it.
	analysisUnsupported = "unsupported"

	matchAt       = "at-location"  // the weakness of the case, at the expected location
	matchOff      = "off-location" // the weakness of the case, somewhere else
	matchOtherCWE = "other-cwe"    // another weakness
)

// matchedFinding is a finding of lafke with what it means for the case it was reported on.
type matchedFinding struct {
	ID    string `json:"id"`
	CWEs  []int  `json:"cwes,omitempty"`
	File  string `json:"file"`
	Line  int    `json:"line"`
	Match string `json:"match"`
	// LineDistance is how far a finding of the right weakness is from the expected location, in
	// lines, when it is in the same file.
	LineDistance *int `json:"line_distance,omitempty"`
}

// caseVerdict is the outcome of one case.
type caseVerdict struct {
	Case     *exportedCase
	Analysis string
	Outcome  string
	// Flagged is true when a finding of the case's weakness lies at the expected location,
	// whatever the label. Consistency between a case and its derived cases compares it.
	Flagged            bool
	Findings           []matchedFinding
	IncompleteFindings int
	Error              string
}

func cweNumber(s string) int {
	n, _ := strconv.Atoi(strings.TrimPrefix(s, "CWE-"))
	return n
}

// judge decides one case from what lafke reported for it.
func judge(g cweGroups, cs *exportedCase, r *unitResult) *caseVerdict {
	v := &caseVerdict{Case: cs, Analysis: analysisOK, IncompleteFindings: r.incomplete}
	switch {
	case r.unsupported != "":
		v.Analysis, v.Error = analysisUnsupported, r.unsupported
	case r.timedOut:
		v.Analysis = analysisTimeout
	case r.failed != "":
		v.Analysis, v.Error = analysisError, r.failed
	case r.incomplete > 0:
		v.Analysis = analysisIncomplete
	}
	expected := cweNumber(cs.CWE)
	for _, f := range r.findings {
		m := matchedFinding{ID: f.ID, CWEs: f.CWEs, File: f.File, Line: f.Line}
		// Keep the original location for matching, and only relative paths for reporting.
		if strings.HasPrefix(f.File, "/") || strings.ContainsAny(f.File, `\:`) || strings.Contains(f.File, "//") || strings.Contains("/"+f.File+"/", "/../") {
			m.File = "[redacted]"
		}
		at, distance := locate(cs.Expected, f)
		switch {
		case !g.matchAny(expected, f.CWEs):
			m.Match = matchOtherCWE
		case at:
			m.Match = matchAt
			v.Flagged = true
		default:
			m.Match = matchOff
			m.LineDistance = distance
		}
		v.Findings = append(v.Findings, m)
	}
	switch cs.Status {
	case "vulnerable":
		v.Outcome = outcomeFN
		if v.Flagged {
			v.Outcome = outcomeTP
		}
	case "safe":
		switch {
		case v.Flagged:
			v.Outcome = outcomeFP
		case v.Analysis == analysisOK:
			v.Outcome = outcomeTN
		default:
			v.Outcome = outcomeUnscored
		}
	default:
		v.Outcome = outcomeUnknown
	}
	return v
}

// locationTolerance is how many lines outside an expected location a finding may be and still be at
// it. It is 0, an exact match, unless -location-tolerance says otherwise, and it is recorded in the
// result as a condition of the scoring. Tools that report the line of the source instead of the
// sink are only scored fairly with a tolerance, and the tolerance applies to every case alike.
var locationTolerance int

// locate reports whether the finding is inside one of the expected locations and, when it is not,
// how many lines it is from the nearest one in the same file (nil if it is in no such file).
func locate(expected []caseLocation, f finding) (bool, *int) {
	var nearest *int
	for _, l := range expected {
		if l.File != f.File {
			continue
		}
		d := 0
		switch {
		case f.Line < l.StartLine:
			d = l.StartLine - f.Line
		case f.Line > l.EndLine:
			d = f.Line - l.EndLine
		}
		if d <= locationTolerance {
			return true, nil
		}
		if nearest == nil || d < *nearest {
			nearest = &d
		}
	}
	return false, nearest
}

// unknownStats counts the cases whose label is not decided. They are not in the matrix.
type unknownStats struct {
	Cases int `json:"cases"`
	// Flagged is the number of them with a finding of their weakness at the location. It is an
	// observation: the case is neither a false positive nor a true positive.
	Flagged int `json:"flagged"`
}

type elsewhereStats struct {
	FN int `json:"fn"`
	TN int `json:"tn"`
}

// corpusReport is what a Lafke corpus run reports beyond the accuracy table.
type corpusReport struct {
	// Source is where the export came from: "generated" from the pinned revision, or a
	// "local-export" given on the command line.
	Source string      `json:"source"`
	Export *exportInfo `json:"export"`
	// DiscrepanciesFile names the file of discrepancy records written next to the result.
	DiscrepanciesFile string `json:"discrepancies_file,omitempty"`
	// CasesFile names the file with the verdict of every case, written next to the result. A
	// regression check compares two of them; see regress.go.
	CasesFile string `json:"cases_file,omitempty"`
	// SlicesCSVFile names the CSV file of the slices, written next to the result.
	SlicesCSVFile string `json:"slices_csv_file,omitempty"`

	// SafeUnscored is the number of safe cases without a finished analysis and without a
	// finding: not true negatives, not false positives.
	SafeUnscored int          `json:"safe_unscored"`
	Unknown      unknownStats `json:"unknown"`

	Analysis analysisStats `json:"analysis"`
	// Elsewhere counts the cases that have a finding of their weakness, but not at the expected
	// location. A vulnerable case with one is still a FN, and a safe case with one still a TN: the
	// location rule is strict, and these are the cases it decides. line_distance in the
	// discrepancy records says how far each one is.
	Elsewhere elsewhereStats `json:"finding_elsewhere"`

	// Metrics holds the analyzed-only scheme and the coverage of the analysis; see lafkecorpus_metrics.go.
	Metrics *metricsReport `json:"metrics"`

	// Slices holds the same counts by axis: language, framework, cwe, category, files and, with the
	// evaluation metadata, data_flow, control_flow, input_channel, project_structure, hard_negative
	// and complexity. See lafkecorpus_slices.go.
	Slices map[string]map[string]*sliceStats `json:"slices"`
	// MetadataMissing is true when the axes that need the evaluation metadata were not computed.
	MetadataMissing bool `json:"metadata_missing,omitempty"`

	ByCWE        map[string]*sliceStats `json:"by_cwe"`
	ByFramework  map[string]*sliceStats `json:"by_framework"`
	BySplit      map[string]*sliceStats `json:"by_split"`
	ByGeneration map[string]*sliceStats `json:"by_generation"`

	// Perf is the time and memory of the analyses; see perf.go. It is not part of any score.
	Perf *perfReport `json:"performance,omitempty"`

	Pairs       pairStats        `json:"pairs"`
	Consistency consistencyStats `json:"consistency"`

	verdicts []*caseVerdict
}

func (lafkeCorpusSuite) tolerateFailures() {}

func (s lafkeCorpusSuite) score(e *env, c *corpus, units []unit, res map[string]*unitResult) (*accuracy, error) {
	acc, _, err := s.evaluate(e, c, units, res)
	return acc, err
}

// evaluate judges every case and aggregates the verdicts.
func (lafkeCorpusSuite) evaluate(e *env, _ *corpus, units []unit, res map[string]*unitResult) (*accuracy, *corpusReport, error) {
	t := newTally(true)
	rep := &corpusReport{}
	if len(units) > 0 {
		if m, ok := units[0].Meta.(*corpusUnit); ok {
			rep.Source, rep.Export = m.export.Source, m.export.info()
		}
	}
	for _, u := range units {
		m, ok := u.Meta.(*corpusUnit)
		if !ok {
			return nil, nil, fmt.Errorf("unit %s is not a Lafke corpus case", u.Name)
		}
		r := res[u.Name]
		if r == nil {
			r = &unitResult{failed: "no result"}
		}
		v := judge(e.groups, m.c, r)
		rep.verdicts = append(rep.verdicts, v)
		t.acc.AnalysisIncomplete += r.incomplete
		switch v.Outcome {
		case outcomeUnknown:
			t.acc.Excluded++
			rep.Unknown.Cases++
			if v.Flagged {
				rep.Unknown.Flagged++
			}
		case outcomeUnscored:
			t.acc.Labeled++
			rep.SafeUnscored++
		default:
			t.add(m.c.CWE, m.c.Status == "vulnerable", v.Outcome == outcomeTP || v.Outcome == outcomeFP)
		}
	}
	slices.SortFunc(rep.verdicts, func(a, b *caseVerdict) int { return strings.Compare(a.Case.ID, b.Case.ID) })
	rep.Perf = perfOf(units, res, cap(e.sem))
	rep.aggregate()
	return t.result(), rep, nil
}
