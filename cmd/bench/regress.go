package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// Regression detection compares two results of the same corpus case by case. A run is a
// regression when a case that lafke got right is now wrong, not when a number moved: the
// per-case records (cases.jsonl, written next to every Lafke corpus result) say which cases,
// and the thresholds say how many are too many.
//
// Only results scored under the same conditions are compared (the same corpus content, the same
// scoring rules, see conditions.go), and the same cases must be in both. Otherwise the outcome
// is "not comparable", which is its own exit code: a comparison that cannot be made must not
// pass as a comparison that found nothing.

// Exit codes of a regression comparison.
const (
	exitPass       = 0 // nothing crossed a threshold
	exitRegression = 1 // something crossed a threshold
	exitUnusable   = 2 // the results could not be compared, or could not be read
)

// caseRecord is one line of a cases file: the verdict of one case, and the slices it is in. It
// holds no source code, no expectation and no finding.
type caseRecord struct {
	Miss     string            `json:"miss_reason,omitempty"`
	Case     string            `json:"case"`
	Status   string            `json:"status"`
	Outcome  string            `json:"outcome"`
	Analysis string            `json:"analysis"`
	Flagged  bool              `json:"flagged,omitempty"`
	Slices   map[string]string `json:"slices,omitempty"`
}

// caseRecords lists the verdict of every case of the run, by case id.
func (r *corpusReport) caseRecords() []caseRecord {
	out := make([]caseRecord, 0, len(r.verdicts))
	for _, v := range r.verdicts {
		rec := caseRecord{Case: v.Case.ID, Status: v.Case.Status, Outcome: v.Outcome, Analysis: v.Analysis, Flagged: v.Flagged, Slices: map[string]string{}}
		if v.Outcome == outcomeFN {
			rec.Miss = missReason(v.Analysis, slices.ContainsFunc(v.Findings, func(m matchedFinding) bool { return m.Match == matchOff }))
		}
		for _, d := range sliceDims {
			if k, ok := d.key(v.Case); ok {
				rec.Slices[d.name] = k
			}
		}
		out = append(out, rec)
	}
	return out
}

func writeCasesFile(path string, recs []caseRecord) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	w := bufio.NewWriter(f)
	enc := json.NewEncoder(w)
	for _, r := range recs {
		if err := enc.Encode(r); err != nil {
			f.Close()
			return err
		}
	}
	if err := w.Flush(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// readCasesFile reads a cases file. A case listed twice or a line that is not a record is an
// error that names the line: a damaged file must not be compared as if it were whole.
func readCasesFile(path string) ([]caseRecord, error) {
	f, err := os.OpenInRoot(filepath.Dir(path), filepath.Base(path))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []caseRecord
	seen := map[string]bool{}
	r := bufio.NewReader(f)
	for n := 1; ; n++ {
		line, err := r.ReadBytes('\n')
		if len(strings.TrimSpace(string(line))) > 0 {
			var rec caseRecord
			if e := json.Unmarshal(line, &rec); e != nil {
				return nil, fmt.Errorf("%s:%d: %w", path, n, e)
			}
			if rec.Case == "" {
				return nil, fmt.Errorf("%s:%d: a record without a case", path, n)
			}
			if seen[rec.Case] {
				return nil, fmt.Errorf("%s:%d: case %s is listed twice", path, n, rec.Case)
			}
			seen[rec.Case] = true
			out = append(out, rec)
		}
		if err == io.EOF {
			return out, nil
		}
		if err != nil {
			return nil, err
		}
	}
}

// thresholds say what counts as a regression. The defaults are strict for accuracy (one case
// that was right and is now wrong fails) and lenient for time and memory, which vary.
type thresholds struct {
	MaxNewFN             int     `json:"max_new_fn"`
	MaxNewFP             int     `json:"max_new_fp"`
	MaxAnalysisLost      int     `json:"max_analysis_lost"`
	MaxCoverageDropPP    float64 `json:"max_coverage_drop_pp"`
	MaxRecallDropPP      float64 `json:"max_recall_drop_pp"`
	MaxFPRRisePP         float64 `json:"max_fpr_rise_pp"`
	SliceMinCases        int     `json:"slice_min_cases"`
	SliceMaxRecallDropPP float64 `json:"slice_max_recall_drop_pp"`
	SliceMaxFPRRisePP    float64 `json:"slice_max_fpr_rise_pp"`
	MaxTimeIncreasePct   float64 `json:"max_time_increase_pct"`
	MaxMemoryIncreasePct float64 `json:"max_memory_increase_pct"`
}

func defaultThresholds() thresholds {
	return thresholds{SliceMinCases: 10, MaxTimeIncreasePct: 25, MaxMemoryIncreasePct: 25}
}

// loadThresholds reads a thresholds file over the defaults. An unknown key is an error, so a
// misspelled threshold cannot silently stay at its default.
func loadThresholds(path string) (thresholds, error) {
	th := defaultThresholds()
	data, err := os.ReadFile(path)
	if err != nil {
		return th, err
	}
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&th); err != nil {
		return th, fmt.Errorf("%s: %w", path, err)
	}
	for name, v := range map[string]float64{
		"max_new_fn": float64(th.MaxNewFN), "max_new_fp": float64(th.MaxNewFP), "max_analysis_lost": float64(th.MaxAnalysisLost), "max_coverage_drop_pp": th.MaxCoverageDropPP,
		"max_recall_drop_pp": th.MaxRecallDropPP, "max_fpr_rise_pp": th.MaxFPRRisePP, "slice_min_cases": float64(th.SliceMinCases),
		"slice_max_recall_drop_pp": th.SliceMaxRecallDropPP, "slice_max_fpr_rise_pp": th.SliceMaxFPRRisePP,
		"max_time_increase_pct": th.MaxTimeIncreasePct, "max_memory_increase_pct": th.MaxMemoryIncreasePct,
	} {
		if v < 0 || math.IsNaN(v) {
			return th, fmt.Errorf("%s: %s must not be negative", path, name)
		}
	}
	return th, nil
}

// caseChange is one case whose verdict changed (or whose analysis state did).
type caseChange struct {
	Case   string            `json:"case"`
	Base   string            `json:"base"`
	Head   string            `json:"head"`
	Slices map[string]string `json:"slices,omitempty"`
}

type sliceRegression struct {
	Dim          string  `json:"dim"`
	Key          string  `json:"key"`
	Cases        int     `json:"cases"`
	RecallDropPP float64 `json:"recall_drop_pp"`
	FPRRisePP    float64 `json:"fpr_rise_pp"`
}

type perfChange struct {
	Metric    string  `json:"metric"`
	Base      float64 `json:"base"`
	Head      float64 `json:"head"`
	ChangePct float64 `json:"change_pct"`
	// Noise is true when the change is within the spread of the runs.
	Noise bool `json:"within_noise"`
}

// corpusRegress is the comparison of one corpus.
type corpusRegress struct {
	RecallOnly bool   `json:"recall_only,omitempty"`
	Name       string `json:"name"`
	// NotComparable lists why the two results cannot be compared; when it is not empty nothing
	// else is judged.
	NotComparable []string `json:"not_comparable,omitempty"`
	Note          []string `json:"notes,omitempty"`

	Compared  int `json:"cases_compared"`
	Unchanged int `json:"unchanged"`

	NewFN            []caseChange `json:"new_fn,omitempty"`
	NewFP            []caseChange `json:"new_fp,omitempty"`
	FixedFN          []caseChange `json:"fixed_fn,omitempty"`
	FixedFP          []caseChange `json:"fixed_fp,omitempty"`
	AnalysisLost     []caseChange `json:"analysis_lost,omitempty"`
	AnalysisRestored []caseChange `json:"analysis_restored,omitempty"`
	OnlyBase         []string     `json:"only_in_base,omitempty"`
	OnlyHead         []string     `json:"only_in_head,omitempty"`
	LabelChanged     []caseChange `json:"label_changed,omitempty"`

	BaseRecall, HeadRecall float64 `json:"-"`
	BaseFPR, HeadFPR       float64 `json:"-"`
	RecallDropPP           float64 `json:"recall_drop_pp"`
	FPRRisePP              float64 `json:"fpr_rise_pp"`
	// Coverage is the share of the compared cases, whatever their label, whose analysis completed.
	BaseCoverage, HeadCoverage float64 `json:"-"`
	CoverageDropPP             float64 `json:"coverage_drop_pp"`

	slices           map[string]map[string]*sliceDelta
	SliceRegressions []sliceRegression `json:"slice_regressions,omitempty"`
	Perf             []perfChange      `json:"performance,omitempty"`
	Violations       []string          `json:"violations,omitempty"`
}

// sliceDelta holds the recall and false-positive counts of one slice in both results.
type sliceDelta struct{ baseTP, baseFN, headTP, headFN, baseFP, baseTN, headFP, headTN int }

func share(a, b int) float64 {
	if a+b == 0 {
		return 0
	}
	return float64(a) / float64(a+b)
}

func round2(x float64) float64 { return math.Round(x*100) / 100 }

// isMiss and isAlarm say what an outcome is for the case: a vulnerable case that was found or
// missed, a safe case that was flagged or cleared. Everything else (unknown, unscored) is neither.
func scoredVuln(o string) bool { return o == outcomeTP || o == outcomeFN }
func scoredSafe(o string) bool { return o == outcomeFP || o == outcomeTN }

// regressCases compares the per-case records of two results of one corpus.
func regressCases(name string, base, head []caseRecord) *corpusRegress {
	r := &corpusRegress{Name: name, slices: map[string]map[string]*sliceDelta{}}
	bm := map[string]caseRecord{}
	for _, c := range base {
		bm[c.Case] = c
	}
	hm := map[string]caseRecord{}
	for _, c := range head {
		hm[c.Case] = c
	}
	var bTP, bFN, hTP, hFN, bFP, bTN, hFP, hTN int
	var bDone, hDone int
	for _, h := range head {
		b, ok := bm[h.Case]
		if !ok {
			r.OnlyHead = append(r.OnlyHead, h.Case)
			continue
		}
		r.Compared++
		bDone, hDone = bDone+b2i(b.Analysis == analysisOK), hDone+b2i(h.Analysis == analysisOK)
		change := caseChange{Case: h.Case, Base: b.Outcome, Head: h.Outcome, Slices: h.Slices}
		if b.Status != h.Status {
			r.LabelChanged = append(r.LabelChanged, caseChange{Case: h.Case, Base: b.Status, Head: h.Status, Slices: h.Slices})
			continue
		}
		moved := false
		switch {
		case b.Outcome != outcomeFN && h.Outcome == outcomeFN:
			r.NewFN, moved = append(r.NewFN, change), true
		case b.Outcome == outcomeFN && h.Outcome != outcomeFN && h.Status == "vulnerable":
			r.FixedFN, moved = append(r.FixedFN, change), true
		}
		switch {
		case b.Outcome != outcomeFP && h.Outcome == outcomeFP:
			r.NewFP, moved = append(r.NewFP, change), true
		case b.Outcome == outcomeFP && h.Outcome == outcomeTN:
			r.FixedFP, moved = append(r.FixedFP, change), true
		}
		if b.Analysis != h.Analysis {
			ch := caseChange{Case: h.Case, Base: b.Analysis, Head: h.Analysis, Slices: h.Slices}
			switch {
			case b.Analysis == analysisOK:
				r.AnalysisLost = append(r.AnalysisLost, ch)
			case h.Analysis == analysisOK:
				r.AnalysisRestored = append(r.AnalysisRestored, ch)
			}
			moved = true
		}
		if !moved && b.Outcome == h.Outcome {
			r.Unchanged++
		}
		// The rates are over the cases that were scored in both results, so a case that is
		// scored in only one of them cannot move a rate.
		if scoredVuln(b.Outcome) && scoredVuln(h.Outcome) {
			bTP, bFN = bTP+b2i(b.Outcome == outcomeTP), bFN+b2i(b.Outcome == outcomeFN)
			hTP, hFN = hTP+b2i(h.Outcome == outcomeTP), hFN+b2i(h.Outcome == outcomeFN)
		}
		if scoredSafe(b.Outcome) && scoredSafe(h.Outcome) {
			bFP, bTN = bFP+b2i(b.Outcome == outcomeFP), bTN+b2i(b.Outcome == outcomeTN)
			hFP, hTN = hFP+b2i(h.Outcome == outcomeFP), hTN+b2i(h.Outcome == outcomeTN)
		}
		for dim, key := range h.Slices {
			m := r.slices[dim]
			if m == nil {
				m = map[string]*sliceDelta{}
				r.slices[dim] = m
			}
			d := m[key]
			if d == nil {
				d = &sliceDelta{}
				m[key] = d
			}
			if scoredVuln(b.Outcome) && scoredVuln(h.Outcome) {
				d.baseTP, d.baseFN = d.baseTP+b2i(b.Outcome == outcomeTP), d.baseFN+b2i(b.Outcome == outcomeFN)
				d.headTP, d.headFN = d.headTP+b2i(h.Outcome == outcomeTP), d.headFN+b2i(h.Outcome == outcomeFN)
			}
			if scoredSafe(b.Outcome) && scoredSafe(h.Outcome) {
				d.baseFP, d.baseTN = d.baseFP+b2i(b.Outcome == outcomeFP), d.baseTN+b2i(b.Outcome == outcomeTN)
				d.headFP, d.headTN = d.headFP+b2i(h.Outcome == outcomeFP), d.headTN+b2i(h.Outcome == outcomeTN)
			}
		}
	}
	for _, b := range base {
		if _, ok := hm[b.Case]; !ok {
			r.OnlyBase = append(r.OnlyBase, b.Case)
		}
	}
	r.BaseRecall, r.HeadRecall = share(bTP, bFN), share(hTP, hFN)
	r.BaseFPR, r.HeadFPR = share(bFP, bTN), share(hFP, hTN)
	r.RecallDropPP = round2(100 * (r.BaseRecall - r.HeadRecall))
	r.FPRRisePP = round2(100 * (r.HeadFPR - r.BaseFPR))
	if r.Compared > 0 {
		r.BaseCoverage, r.HeadCoverage = float64(bDone)/float64(r.Compared), float64(hDone)/float64(r.Compared)
	}
	r.CoverageDropPP = round2(100 * (r.BaseCoverage - r.HeadCoverage))
	return r
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

// comparePerformance records the change of time and memory. Timings of two machines are not
// comparable, and neither are timings measured while other analyses ran, so nothing is recorded
// for them, and the note says why. A run that is not stable (see warmStats) is recorded but is
// judged against its own spread.
func (r *corpusRegress) comparePerformance(a, b corpusResult, sameMachine bool, th thresholds) {
	r.Perf = nil
	pa, pb := perfOfResult(a), perfOfResult(b)
	if a.Wall == nil && b.Wall == nil && (len(pa) == 0 || len(pb) == 0) {
		return
	}
	if !sameMachine {
		r.Note = append(r.Note, "time and memory were measured under different conditions and are not compared")
		return
	}
	if (a.Report != nil && a.Report.Perf != nil && a.Report.Perf.Contended) || (b.Report != nil && b.Report.Perf != nil && b.Report.Perf.Contended) {
		r.Note = append(r.Note, "time and memory of one result were measured with several analyses at a time and are not compared")
		return
	}
	add := func(metric string, x, y *stats) {
		if x == nil || y == nil || x.Median <= 0 {
			return
		}
		change := 100 * (y.Median - x.Median) / x.Median
		noise := math.Abs(y.Median-x.Median) <= math.Hypot(x.Stdev, y.Stdev)
		r.Perf = append(r.Perf, perfChange{Metric: metric, Base: x.Median, Head: y.Median, ChangePct: round2(change), Noise: noise})
	}
	if a.Wall != nil && b.Wall != nil {
		add("time", a.Wall, b.Wall)
		add("memory", a.RSS, b.RSS)
	}
	for _, c := range sortedKeys(pa) {
		sa, sb := pa[c], pb[c]
		if sb == nil {
			continue
		}
		add("time (case "+c+")", &sa.Wall, &sb.Wall)
		add("memory (case "+c+")", &sa.RSS, &sb.RSS)
	}
}

// perfOfResult returns the warm runs of the sampled cases of a result, by case.
func perfOfResult(c corpusResult) map[string]*warmStats {
	out := map[string]*warmStats{}
	if c.Report == nil || c.Report.Perf == nil {
		return out
	}
	for i := range c.Report.Perf.Samples {
		s := &c.Report.Perf.Samples[i]
		out[s.Case] = &s.Warm
	}
	return out
}

// judge applies the thresholds. It can be called again with other thresholds.
func (r *corpusRegress) judge(th thresholds) {
	r.Violations, r.SliceRegressions = nil, nil
	r.NotComparable = slices.DeleteFunc(r.NotComparable, func(s string) bool { return strings.HasPrefix(s, "the cases differ") })
	if len(r.OnlyBase)+len(r.OnlyHead)+len(r.LabelChanged) > 0 {
		r.NotComparable = append(r.NotComparable, fmt.Sprintf("the cases differ: %d only in base, %d only in head, %d with another label", len(r.OnlyBase), len(r.OnlyHead), len(r.LabelChanged)))
	}
	if len(r.NotComparable) > 0 {
		return
	}
	violate := func(f string, a ...any) { r.Violations = append(r.Violations, fmt.Sprintf(f, a...)) }
	if len(r.NewFN) > th.MaxNewFN {
		violate("%d new false negatives (allowed %d)", len(r.NewFN), th.MaxNewFN)
	}
	if len(r.NewFP) > th.MaxNewFP {
		violate("%d new false positives (allowed %d)", len(r.NewFP), th.MaxNewFP)
	}
	if len(r.AnalysisLost) > th.MaxAnalysisLost {
		violate("%d cases are no longer fully analyzed (allowed %d)", len(r.AnalysisLost), th.MaxAnalysisLost)
	}
	if r.CoverageDropPP > th.MaxCoverageDropPP {
		violate("analysis coverage fell by %.2f pp (allowed %.2f)", r.CoverageDropPP, th.MaxCoverageDropPP)
	}
	if r.RecallDropPP > th.MaxRecallDropPP {
		violate("recall fell by %.2f pp (allowed %.2f)", r.RecallDropPP, th.MaxRecallDropPP)
	}
	if r.FPRRisePP > th.MaxFPRRisePP {
		violate("false-positive rate rose by %.2f pp (allowed %.2f)", r.FPRRisePP, th.MaxFPRRisePP)
	}
	for _, dim := range sortedKeys(r.slices) {
		for _, key := range sortedKeys(r.slices[dim]) {
			d := r.slices[dim][key]
			n := d.baseTP + d.baseFN + d.baseFP + d.baseTN
			if n < th.SliceMinCases {
				continue
			}
			drop := round2(100 * (share(d.baseTP, d.baseFN) - share(d.headTP, d.headFN)))
			rise := round2(100 * (share(d.headFP, d.headTN) - share(d.baseFP, d.baseTN)))
			if drop > th.SliceMaxRecallDropPP || rise > th.SliceMaxFPRRisePP {
				r.SliceRegressions = append(r.SliceRegressions, sliceRegression{Dim: dim, Key: key, Cases: n, RecallDropPP: drop, FPRRisePP: rise})
				if drop > th.SliceMaxRecallDropPP {
					violate("%s=%s: recall fell by %.2f pp (allowed %.2f)", dim, key, drop, th.SliceMaxRecallDropPP)
				}
				if rise > th.SliceMaxFPRRisePP {
					violate("%s=%s: false-positive rate rose by %.2f pp (allowed %.2f)", dim, key, rise, th.SliceMaxFPRRisePP)
				}
			}
		}
	}
	for _, p := range r.Perf {
		limit := th.MaxTimeIncreasePct
		if strings.HasPrefix(p.Metric, "memory") {
			limit = th.MaxMemoryIncreasePct
		}
		if p.ChangePct > limit && !p.Noise {
			violate("%s rose by %.0f%% (allowed %.0f%%): %.2f → %.2f", p.Metric, p.ChangePct, limit, p.Base, p.Head)
		}
	}
}

// runSide says what made one side of a comparison: the tool with its version, and the revision of
// this program. These are what the check compares and what it records; they never decide whether
// two results compare.
type runSide struct {
	Tool string `json:"tool"`
	// Info is the recorded tool, empty for a result written before it was recorded.
	Info       *toolInfo `json:"tool_info,omitempty"`
	Bench      string    `json:"benchmark,omitempty"`
	BenchDirty bool      `json:"benchmark_modified,omitempty"`
}

func sideOf(s stored) runSide {
	out := runSide{Tool: versionText(s.result)}
	if s.Run != nil {
		t := s.Run.Tool
		out.Info = &t
		out.Bench, out.BenchDirty = s.Run.Benchmark.Revision, s.Run.Benchmark.Dirty
	}
	return out
}

// versionText says which tool a result is of, with its version, engine and the rules it ran with.
func versionText(r result) string {
	if r.Run == nil || r.Run.Tool.Name == "" {
		return toolLine(r)
	}
	t := r.Run.Tool
	s := fmt.Sprintf("%s `%s`", t.Name, t.Version)
	if t.Engine != "" {
		s += fmt.Sprintf(", engine `%s`", t.Engine)
	}
	if t.EngineSHA256 != "" {
		s += fmt.Sprintf(" (build `%s`)", shortDigest(t.EngineSHA256))
	}
	if t.Rules != "" {
		s += fmt.Sprintf(", rules `%s`", t.Rules)
	}
	return s
}

// regressReport is the comparison of every corpus two results have in common.
type regressReport struct {
	Base, Head string           `json:"-"`
	BaseSide   runSide          `json:"base"`
	HeadSide   runSide          `json:"head"`
	Corpora    []*corpusRegress `json:"corpora"`
	Skipped    []string         `json:"skipped,omitempty"`
}

func (r *regressReport) exitCode() int {
	code := exitPass
	for _, c := range r.Corpora {
		switch {
		case len(c.NotComparable) > 0:
			return exitUnusable
		case len(c.Violations) > 0:
			code = exitRegression
		}
	}
	return code
}

func sortedIDs(cs []caseChange) string {
	var ids []string
	for _, c := range cs {
		ids = append(ids, c.Case)
	}
	slices.Sort(ids)
	return strings.Join(ids, ", ")
}

func writeCaseList(s *strings.Builder, title string, cs []caseChange, limit int) {
	if len(cs) == 0 {
		return
	}
	fmt.Fprintf(s, "\n**%s (%d)**\n\n", title, len(cs))
	sorted := slices.Clone(cs)
	slices.SortFunc(sorted, func(a, b caseChange) int { return strings.Compare(a.Case, b.Case) })
	for i, c := range sorted {
		if i == limit {
			fmt.Fprintf(s, "- … and %d more; the cases files list them all\n", len(sorted)-limit)
			break
		}
		where := ""
		if l := c.Slices["language"]; l != "" {
			where = " " + l
		}
		if w := c.Slices["cwe"]; w != "" {
			where += " " + w
		}
		fmt.Fprintf(s, "- `%s` %s → %s%s\n", c.Case, c.Base, c.Head, where)
	}
}

// versionsMarkdown names what made the two results and whether it is the same. Another tool
// version is what a regression check is for; the conditions that decide whether the results
// compare at all are reported per corpus.
func (r *regressReport) versionsMarkdown() string {
	var s strings.Builder
	fmt.Fprintf(&s, "| | Tool | Benchmark program |\n| --- | --- | --- |\n")
	for _, x := range []struct {
		label string
		side  runSide
	}{{"Base", r.BaseSide}, {"Head", r.HeadSide}} {
		bench := "not recorded"
		if x.side.Bench != "" {
			bench = "`" + shortDigest(x.side.Bench) + "`"
			if x.side.BenchDirty {
				bench += " (a modified tree: cannot be repeated from the revision)"
			}
		}
		fmt.Fprintf(&s, "| %s | %s | %s |\n", x.label, x.side.Tool, bench)
	}
	switch {
	case r.BaseSide.Info == nil || r.HeadSide.Info == nil:
		fmt.Fprintf(&s, "\nThe tool version of one result was not recorded, so it is not known whether the versions differ.\n")
	case !r.BaseSide.Info.equal(*r.HeadSide.Info):
		fmt.Fprintf(&s, "\nThe tool versions differ: that is the change this check judges. It does not make the results incomparable; the conditions that do are the corpus and its content, the scoring rules, the time limit, the tool's name and its rules.\n")
	default:
		fmt.Fprintf(&s, "\nBoth results ran the same tool version, so this check compares two runs, not two versions.\n")
	}
	s.WriteString("\n")
	return s.String()
}

// markdown writes the comparison. It lists at most 20 cases of each kind.
func (r *regressReport) markdown() string {
	var s strings.Builder
	fmt.Fprintf(&s, "## Lafke benchmark regression check\n\n")
	if r.Base != "" || r.Head != "" {
		fmt.Fprintf(&s, "Base: %s. Head: %s.\n\n", r.Base, r.Head)
	}
	verdict := map[int]string{exitPass: "No regression.", exitRegression: "**Regression found.**", exitUnusable: "**Not comparable:** the verdict is unknown."}[r.exitCode()]
	fmt.Fprintf(&s, "%s\n\n", verdict)
	s.WriteString(r.versionsMarkdown())
	if len(r.Corpora) > 0 {
		fmt.Fprintf(&s, "| Corpus | Cases | New FN | New FP | Fixed FN | Fixed FP | Analysis lost | Recall | FPR | Result |\n| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- | --- | --- |\n")
	}
	for _, c := range r.Corpora {
		result := "ok"
		switch {
		case len(c.NotComparable) > 0:
			result = "not comparable"
		case len(c.Violations) > 0:
			result = "regression"
		}
		if len(c.NotComparable) > 0 {
			fmt.Fprintf(&s, "| `%s` | – | – | – | – | – | – | – | – | %s |\n", c.Name, result)
			continue
		}
		if c.RecallOnly {
			fmt.Fprintf(&s, "| `%s` | %d | %d | – | %d | – | %d | %s → %s (%s pp) | – | %s |\n", c.Name, c.Compared, len(c.NewFN), len(c.FixedFN), len(c.AnalysisLost), pct(c.BaseRecall), pct(c.HeadRecall), signed(-c.RecallDropPP, "%.2f"), result)
			continue
		}
		fmt.Fprintf(&s, "| `%s` | %d | %d | %d | %d | %d | %d | %s → %s (%s pp) | %s → %s (%s pp) | %s |\n", c.Name, c.Compared,
			len(c.NewFN), len(c.NewFP), len(c.FixedFN), len(c.FixedFP), len(c.AnalysisLost),
			pct(c.BaseRecall), pct(c.HeadRecall), signed(0-c.RecallDropPP, "%.2f"),
			pct(c.BaseFPR), pct(c.HeadFPR), signed(c.FPRRisePP, "%.2f"), result)
	}
	for _, c := range r.Corpora {
		fmt.Fprintf(&s, "\n### `%s`\n", c.Name)
		for _, n := range c.NotComparable {
			fmt.Fprintf(&s, "\n- Not comparable: %s\n", n)
		}
		if len(c.NotComparable) > 0 {
			continue
		}
		fmt.Fprintf(&s, "\nAnalysis coverage: %s → %s of %d cases.\n", pct(c.BaseCoverage), pct(c.HeadCoverage), c.Compared)
		if len(c.Violations) > 0 {
			fmt.Fprintf(&s, "\nCrossed a threshold:\n\n")
			for _, v := range c.Violations {
				fmt.Fprintf(&s, "- %s\n", v)
			}
		}
		writeCaseList(&s, "New false negatives", c.NewFN, 20)
		writeCaseList(&s, "New false positives", c.NewFP, 20)
		writeCaseList(&s, "Improved: false negatives fixed", c.FixedFN, 20)
		writeCaseList(&s, "Improved: false positives fixed", c.FixedFP, 20)
		writeCaseList(&s, "Analysis no longer completes", c.AnalysisLost, 20)
		writeCaseList(&s, "Analysis completes again", c.AnalysisRestored, 20)
		if len(c.Perf) > 0 {
			fmt.Fprintf(&s, "\n| Measure | Base | Head | Change | |\n| --- | ---: | ---: | ---: | --- |\n")
			for _, p := range c.Perf {
				note := ""
				if p.Noise {
					note = "within the spread of the runs"
				}
				fmt.Fprintf(&s, "| %s | %.2f | %.2f | %s%% | %s |\n", p.Metric, p.Base, p.Head, signed(p.ChangePct, "%.0f"), note)
			}
		}
		for _, n := range c.Note {
			fmt.Fprintf(&s, "\n- %s\n", n)
		}
	}
	if len(r.Skipped) > 0 {
		fmt.Fprintf(&s, "\nOnly in one result and not checked: %s.\n", strings.Join(r.Skipped, ", "))
	}
	fmt.Fprintf(&s, "\nA regression here is a case that was right and is now wrong, or a measure that crossed its threshold. pp is percentage points.\n")
	return s.String()
}

// aggregateRegress judges a corpus that has no per-case records from its totals.
func aggregateRegress(name string, a, b corpusResult) *corpusRegress {
	r := &corpusRegress{Name: name}
	xa, xb := a.Accuracy, b.Accuracy
	if xa == nil || xb == nil {
		r.NotComparable = append(r.NotComparable, "a result has no accuracy")
		return r
	}
	r.Note = append(r.Note, "no per-case records: only the totals are compared")
	r.BaseRecall, r.HeadRecall = share(xa.TP, xa.FN), share(xb.TP, xb.FN)
	r.RecallDropPP = round2(100 * (r.BaseRecall - r.HeadRecall))
	if xa.FPDefined && xb.FPDefined {
		r.BaseFPR, r.HeadFPR = share(xa.FP, xa.TN), share(xb.FP, xb.TN)
		r.FPRRisePP = round2(100 * (r.HeadFPR - r.BaseFPR))
	}
	r.Compared = xb.Labeled
	return r
}

// Case evidence belongs next to its result. Legacy Lafke corpus reports
// store the file name only inside the report.
func (c corpusResult) caseFile() string {
	if c.CasesFile != "" {
		return c.CasesFile
	}
	if c.Report != nil {
		return c.Report.CasesFile
	}
	return ""
}

func (c corpusResult) readCases(dir string) ([]caseRecord, error) {
	name := c.caseFile()
	if !filepath.IsLocal(name) || filepath.Base(name) != name {
		return nil, fmt.Errorf("invalid case file name")
	}
	rows, err := readCasesFile(filepath.Join(dir, name))
	if err != nil {
		return nil, err
	}
	if c.Report != nil && c.Units != 0 && len(rows) != c.Units {
		return nil, fmt.Errorf("case records disagree with unit count")
	}
	if err := checkRecords(c.Accuracy, rows); err != nil {
		return nil, err
	}
	return rows, nil
}

func resultDir(s stored) string {
	if fi, err := os.Stat(s.Path); err == nil && fi.IsDir() {
		return s.Path
	}
	return filepath.Dir(s.Path)
}

// regress compares two results under the thresholds.
func regress(a, b stored, th thresholds) (*regressReport, error) {
	rep := &regressReport{Base: a.Label, Head: b.Label, BaseSide: sideOf(a), HeadSide: sideOf(b)}
	index := func(r stored) map[string]corpusResult {
		m := map[string]corpusResult{}
		for _, c := range r.Corpora {
			m[c.Name] = c
		}
		return m
	}
	ia, ib := index(a), index(b)
	sameMachine := len(timingDiff(a, b)) == 0
	for _, n := range sortedKeys(ib) {
		ca, ok := ia[n]
		if !ok {
			rep.Skipped = append(rep.Skipped, n)
			continue
		}
		cb := ib[n]
		if diff := describeDiff(ca.conditions(), cb.conditions()); len(diff) > 0 {
			rep.Corpora = append(rep.Corpora, &corpusRegress{Name: n, NotComparable: []string{"scored under other conditions: " + strings.Join(diff, ", ")}})
			continue
		}
		var r *corpusRegress
		pa, pb := ca.caseFile(), cb.caseFile()
		switch {
		case pa != "" && pb != "":
			ra, err := ca.readCases(resultDir(a))
			if err != nil {
				return nil, err
			}
			rb, err := cb.readCases(resultDir(b))
			if err != nil {
				return nil, err
			}
			r = regressCases(n, ra, rb)
		case ca.Report == nil && cb.Report == nil:
			r = aggregateRegress(n, ca, cb)
		default:
			r = &corpusRegress{Name: n, NotComparable: []string{"a result has no per-case records (cases file), so the cases cannot be matched; run both again with this version"}}
		}
		for _, side := range []struct {
			name string
			s    stored
		}{{"base", a}, {"head", b}} {
			if len(side.s.Tools) > 1 {
				r.NotComparable = append(r.NotComparable, fmt.Sprintf("the results of %s were made by more than one tool version (%d), so it is not one version to compare", side.name, len(side.s.Tools)))
			}
		}
		if ca.Accuracy != nil && !ca.Accuracy.FPDefined || cb.Accuracy != nil && !cb.Accuracy.FPDefined {
			r.RecallOnly = true
		}
		if !sameMachine {
			r.Note = append(r.Note, "timing conditions: "+strings.Join(timingDiff(a, b), ", "))
		}
		if len(r.NotComparable) == 0 {
			r.comparePerformance(ca, cb, sameMachine, th)
		}
		r.judge(th)
		rep.Corpora = append(rep.Corpora, r)
	}
	for _, n := range sortedKeys(ia) {
		if _, ok := ib[n]; !ok {
			rep.Skipped = append(rep.Skipped, n)
		}
	}
	if len(rep.Corpora) == 0 {
		return nil, fmt.Errorf("no corpus is in both results")
	}
	return rep, nil
}

// regressRuns compares two directories of results, each one run, and writes the comparison to w.
// It returns the exit code of the check. A thresholds file and a JSON path are optional.
func regressRuns(baseDir, headDir, thresholdsFile, jsonPath string, w io.Writer) (int, error) {
	th := defaultThresholds()
	if thresholdsFile != "" {
		var err error
		if th, err = loadThresholds(thresholdsFile); err != nil {
			return exitUnusable, err
		}
	}
	a, err := loadRun(baseDir)
	if err != nil {
		return exitUnusable, err
	}
	b, err := loadRun(headDir)
	if err != nil {
		return exitUnusable, err
	}
	return regressStored(a, b, th, jsonPath, w)
}

func regressStored(a, b stored, th thresholds, jsonPath string, w io.Writer) (int, error) {
	rep, err := regress(a, b, th)
	if err != nil {
		return exitUnusable, err
	}
	md := rep.markdown()
	if _, err := io.WriteString(w, md); err != nil {
		return exitUnusable, err
	}
	if err := appendToSummary(md); err != nil {
		return exitUnusable, err
	}
	if jsonPath != "" {
		out := struct {
			ExitCode   int              `json:"exit_code"`
			Thresholds thresholds       `json:"thresholds"`
			Corpora    []*corpusRegress `json:"corpora"`
			Skipped    []string         `json:"skipped,omitempty"`
		}{rep.exitCode(), th, rep.Corpora, rep.Skipped}
		data, err := json.MarshalIndent(out, "", "  ")
		if err != nil {
			return exitUnusable, err
		}
		if err := os.WriteFile(jsonPath, append(data, '\n'), 0o644); err != nil {
			return exitUnusable, err
		}
	}
	return rep.exitCode(), nil
}

// regressResults compares two results from the output directory, picked as -base and -head do.
func regressResults(dir, base, head, thresholdsFile, jsonPath string, w io.Writer) (int, error) {
	th := defaultThresholds()
	if thresholdsFile != "" {
		var err error
		if th, err = loadThresholds(thresholdsFile); err != nil {
			return exitUnusable, err
		}
	}
	all, err := loadStored(dir)
	if err != nil {
		return exitUnusable, err
	}
	if len(all) == 0 {
		return exitUnusable, fmt.Errorf("no results in %s", dir)
	}
	a, b, err := selectPair(all, base, head)
	if err != nil {
		return exitUnusable, err
	}
	return regressStored(a, b, th, jsonPath, w)
}

func (r corpusRegress) MarshalJSON() ([]byte, error) {
	type wire corpusRegress
	if !r.RecallOnly {
		return json.Marshal(wire(r))
	}
	return json.Marshal(struct {
		wire
		Rise *float64 `json:"fpr_rise_pp"`
	}{wire(r), nil})
}
