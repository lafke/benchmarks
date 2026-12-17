package main

import (
	"encoding/json"
	"math"
	"testing"
)

func near(a, b float64) bool { return math.Abs(a-b) < 1e-9 }

func TestRatesFollowFromTheMatrix(t *testing.T) {
	c := counts{TP: 6, FP: 2, FN: 2, TN: 10}
	c.finish()
	for name, got := range map[string]float64{"recall": c.Recall, "precision": c.Precision, "fpr": c.FPR, "fnr": c.FNR, "f1": c.F1, "youden": c.Youden} {
		want := map[string]float64{"recall": 0.75, "precision": 0.75, "fpr": 2.0 / 12, "fnr": 0.25, "f1": 0.75, "youden": 0.75 - 2.0/12}[name]
		if !near(got, want) {
			t.Errorf("%s = %v, want %v", name, got, want)
		}
	}
	if !near(c.Recall+c.FNR, 1) {
		t.Errorf("recall %v and the false-negative rate %v do not add up to 1", c.Recall, c.FNR)
	}
	empty := counts{}
	empty.finish()
	if empty.Recall != 0 || empty.FNR != 0 || empty.FPR != 0 || empty.F1 != 0 {
		t.Errorf("an empty matrix has rates %+v", empty)
	}
}

func TestJudgeAnUnsupportedCase(t *testing.T) {
	v := judge(testGroups(), &exportedCase{ID: "c-1", CWE: "CWE-89", Status: "vulnerable", Expected: sink("app.py", 3, 3)}, &unitResult{unsupported: "the tool does not read this language"})
	if v.Analysis != analysisUnsupported || v.Outcome != outcomeFN || v.Error == "" {
		t.Fatalf("vulnerable: %+v", v)
	}
	// A case that nothing was run on is not a true negative.
	v = judge(testGroups(), &exportedCase{ID: "c-2", CWE: "CWE-89", Status: "safe", Expected: sink("app.py", 3, 3)}, &unitResult{unsupported: "x"})
	if v.Analysis != analysisUnsupported || v.Outcome != outcomeUnscored {
		t.Fatalf("safe: %+v", v)
	}
}

// states builds the verdicts of a report: n cases of each label and analysis state.
func verdicts(spec []struct {
	status   string
	analysis string
	flagged  bool
	n        int
}) *corpusReport {
	rep := &corpusReport{}
	id := 0
	for _, s := range spec {
		for i := 0; i < s.n; i++ {
			id++
			r := &unitResult{}
			switch s.analysis {
			case analysisIncomplete:
				r.incomplete = 1
			case analysisTimeout:
				r.timedOut = true
			case analysisError:
				r.failed = "boom"
			case analysisUnsupported:
				r.unsupported = "no"
			}
			if s.flagged {
				r.findings = []finding{f(89, 3, "app.py")}
			}
			cs := &exportedCase{ID: "c-" + string(rune('a'+id%26)) + string(rune('a'+id/26)), CWE: "CWE-89", Status: s.status, Expected: sink("app.py", 3, 3)}
			rep.verdicts = append(rep.verdicts, judge(testGroups(), cs, r))
		}
	}
	return rep
}

type vspec = struct {
	status   string
	analysis string
	flagged  bool
	n        int
}

func TestCoverageSeparatesTheStatesOfAnAnalysis(t *testing.T) {
	rep := verdicts([]vspec{
		{"vulnerable", analysisOK, true, 4},           // TP
		{"safe", analysisOK, false, 4},                // TN
		{"vulnerable", analysisIncomplete, false, 1},  // FN, not fully analyzed
		{"safe", analysisTimeout, false, 1},           // unscored
		{"vulnerable", analysisError, false, 1},       // FN, failed
		{"vulnerable", analysisUnsupported, false, 2}, // FN, not attempted
		{"unknown", analysisOK, false, 3},             // out of scope
	})
	rep.computeMetrics()
	c := rep.Metrics.Coverage
	if c.Cases != 16 || c.Unsupported != 2 || c.Attempted != 14 {
		t.Fatalf("coverage %+v", c)
	}
	if c.Complete != 11 || c.Incomplete != 1 || c.TimedOut != 1 || c.Failed != 1 || c.OutOfScope != 3 {
		t.Fatalf("states %+v", c)
	}
	for name, p := range map[string][2]float64{
		"analysis coverage": {c.AnalysisCoverage, 11.0 / 14},
		"support":           {c.SupportCoverage, 14.0 / 16},
		"incomplete rate":   {c.IncompleteRate, 1.0 / 14},
		"timeout rate":      {c.TimeoutRate, 1.0 / 14},
		"error rate":        {c.ErrorRate, 1.0 / 14},
	} {
		if !near(p[0], p[1]) {
			t.Errorf("%s = %v, want %v", name, p[0], p[1])
		}
	}
	if !near(c.AnalysisCoverage+c.IncompleteRate+c.TimeoutRate+c.ErrorRate, 1) {
		t.Errorf("the rates of the attempted cases do not add up to 1: %+v", c)
	}
}

func TestAnalyzedOnlyScoresWhatWasAnalyzed(t *testing.T) {
	rep := verdicts([]vspec{
		{"vulnerable", analysisOK, true, 6},         // TP
		{"vulnerable", analysisOK, false, 2},        // FN
		{"vulnerable", analysisTimeout, false, 2},   // FN in the legacy scheme, not analyzed
		{"vulnerable", analysisIncomplete, true, 1}, // TP in the legacy scheme, analysis not complete
		{"safe", analysisOK, true, 1},               // FP
		{"safe", analysisOK, false, 7},              // TN
		{"safe", analysisIncomplete, false, 2},      // unscored
		{"safe", analysisIncomplete, true, 1},       // FP in the legacy scheme
	})
	rep.computeMetrics()
	m := rep.Metrics
	legacy := counts{}
	for _, v := range rep.verdicts {
		switch v.Outcome {
		case outcomeTP:
			legacy.TP++
		case outcomeFP:
			legacy.FP++
		case outcomeFN:
			legacy.FN++
		case outcomeTN:
			legacy.TN++
		}
	}
	if legacy.TP != 7 || legacy.FN != 4 || legacy.FP != 2 || legacy.TN != 7 {
		t.Fatalf("the legacy scheme counts %+v", legacy)
	}
	a := m.AnalyzedOnly
	if a.TP != 6 || a.FN != 2 || a.FP != 1 || a.TN != 7 {
		t.Fatalf("analyzed only %+v", a.counts)
	}
	if !near(a.Recall, 0.75) || !near(a.FNR, 0.25) || !near(a.Precision, 6.0/7) {
		t.Fatalf("rates %+v", a.counts)
	}
	// What the two schemes disagree on is named, so that the difference is not left to be found.
	d := m.Difference
	if d.VulnerableNotAnalyzed != 3 || d.SafeNotAnalyzed != 3 || d.FNNotAnalyzed != 2 || d.SafeUnscored != 2 {
		t.Fatalf("difference %+v", d)
	}
	if m.Scheme == "" || m.AnalyzedOnly.Cases != 16 {
		t.Fatalf("scheme %q, cases %d", m.Scheme, m.AnalyzedOnly.Cases)
	}
}

func TestMetricsOfAnEmptyReportAreZeroNotNaN(t *testing.T) {
	rep := &corpusReport{}
	rep.computeMetrics()
	c := rep.Metrics.Coverage
	if c.AnalysisCoverage != 0 || c.TimeoutRate != 0 || math.IsNaN(c.SupportCoverage) {
		t.Fatalf("coverage %+v", c)
	}
}

// A mixed run: every analysis state, every label.
func mixedRun() *corpusReport {
	return verdicts([]vspec{
		{"vulnerable", analysisOK, true, 6},         // TP
		{"vulnerable", analysisOK, false, 2},        // FN
		{"vulnerable", analysisTimeout, false, 2},   // FN, not analyzed
		{"vulnerable", analysisIncomplete, true, 1}, // TP, analysis not complete
		{"vulnerable", analysisUnsupported, false, 1},
		{"safe", analysisOK, true, 1},          // FP
		{"safe", analysisOK, false, 7},         // TN
		{"safe", analysisIncomplete, false, 2}, // unscored
		{"safe", analysisIncomplete, true, 1},  // FP
		{"safe", analysisError, false, 1},      // unscored
		{"unknown", analysisOK, false, 4},
		{"unknown", analysisTimeout, true, 1},
	})
}

func TestEveryCaseIsAccountedForInEveryScheme(t *testing.T) {
	rep := mixedRun()
	rep.computeMetrics()
	m := rep.Metrics
	total := len(rep.verdicts)
	if m.Coverage.Cases != total {
		t.Fatalf("coverage counts %d of %d cases", m.Coverage.Cases, total)
	}
	var legacy counts
	unscored, unknown := 0, 0
	for _, v := range rep.verdicts {
		switch v.Outcome {
		case outcomeTP:
			legacy.TP++
		case outcomeFP:
			legacy.FP++
		case outcomeFN:
			legacy.FN++
		case outcomeTN:
			legacy.TN++
		case outcomeUnscored:
			unscored++
		case outcomeUnknown:
			unknown++
		}
	}
	// The scheme of the accuracy: the matrix, the safe cases without a verdict and the unknown ones.
	if got := legacy.TP + legacy.FP + legacy.FN + legacy.TN + unscored + unknown; got != total {
		t.Fatalf("the accuracy accounts for %d of %d cases", got, total)
	}
	// The analyzed-only scheme: its matrix, then what it leaves out.
	a, d := m.AnalyzedOnly, m.Difference
	if got := a.TP + a.FP + a.FN + a.TN + d.VulnerableNotAnalyzed + d.SafeNotAnalyzed + m.Coverage.OutOfScope; got != total {
		t.Fatalf("the analyzed-only scheme accounts for %d of %d cases", got, total)
	}
	// The worst case has every labeled case in its matrix.
	w := m.WorstCase
	if got := w.TP + w.FP + w.FN + w.TN; got != total-m.Coverage.OutOfScope || w.Cases != got {
		t.Fatalf("the worst case counts %d (cases %d) of %d labeled cases", got, w.Cases, total-m.Coverage.OutOfScope)
	}
	if m.Accounting.Cases != total || m.Accounting.Labeled != total-unknown || m.Accounting.Unknown != unknown || !m.Accounting.Balanced {
		t.Fatalf("accounting %+v", m.Accounting)
	}
}

func TestTheWorstCaseCountsAnUnfinishedSafeCaseAgainstTheTool(t *testing.T) {
	rep := mixedRun()
	rep.computeMetrics()
	w := rep.Metrics.WorstCase
	// Vulnerable: 6+1 found, 2+2+1 missed. Safe: 1+1 flagged, 7 cleared, and 2+1 not finished with no
	// finding, which count as false positives here.
	if w.TP != 7 || w.FN != 5 || w.FP != 5 || w.TN != 7 {
		t.Fatalf("worst case %+v", w.counts)
	}
	if !near(w.Recall, 7.0/12) || !near(w.FPR, 5.0/12) {
		t.Fatalf("rates %+v", w.counts)
	}
}

// A tool that stops analyzing the cases it gets wrong looks better in the analyzed-only scheme. The
// accuracy and the worst case never reward it, and the block says how many cases it left out.
func TestGivingUpOnHardCasesDoesNotRaiseTheAccuracyOrTheWorstCase(t *testing.T) {
	before := verdicts([]vspec{
		{"vulnerable", analysisOK, true, 5}, {"vulnerable", analysisOK, false, 5},
		{"safe", analysisOK, false, 8}, {"safe", analysisOK, true, 2},
	})
	after := verdicts([]vspec{
		{"vulnerable", analysisOK, true, 5}, {"vulnerable", analysisTimeout, false, 5},
		{"safe", analysisOK, false, 8}, {"safe", analysisIncomplete, false, 2},
	})
	before.computeMetrics()
	after.computeMetrics()
	b, a := before.Metrics, after.Metrics
	if !(a.AnalyzedOnly.Recall > b.AnalyzedOnly.Recall && a.AnalyzedOnly.Precision >= b.AnalyzedOnly.Precision && a.AnalyzedOnly.FPR < b.AnalyzedOnly.FPR) {
		t.Fatalf("the analyzed-only scheme should look better here: %+v then %+v", b.AnalyzedOnly.counts, a.AnalyzedOnly.counts)
	}
	if a.WorstCase.Recall > b.WorstCase.Recall || a.WorstCase.FPR < b.WorstCase.FPR || a.WorstCase.Precision > b.WorstCase.Precision {
		t.Fatalf("the worst case must not reward giving up: %+v then %+v", b.WorstCase.counts, a.WorstCase.counts)
	}
	if a.Coverage.AnalysisCoverage >= b.Coverage.AnalysisCoverage {
		t.Fatalf("the coverage must show the loss: %v then %v", b.Coverage.AnalysisCoverage, a.Coverage.AnalysisCoverage)
	}
	if a.Difference.VulnerableNotAnalyzed != 5 || a.Difference.SafeNotAnalyzed != 2 {
		t.Fatalf("difference %+v", a.Difference)
	}
}

func TestTheAnalyzedOnlyBlockHoldsNoFieldThatCannotApplyToIt(t *testing.T) {
	rep := mixedRun()
	rep.computeMetrics()
	data, err := json.Marshal(rep.Metrics)
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	for _, block := range []string{"analyzed_only", "worst_case"} {
		var fields map[string]any
		if err := json.Unmarshal(raw[block], &fields); err != nil {
			t.Fatal(block, err)
		}
		m := map[string]map[string]any{block: fields}
		for _, k := range []string{"coverage", "not_complete", "unknown", "unknown_flagged", "fn_not_analyzed", "safe_unscored"} {
			if _, ok := m[block][k]; ok {
				t.Errorf("%s has %q, which is always 0 there", block, k)
			}
		}
		for _, k := range []string{"tp", "fp", "fn", "tn", "recall", "precision", "fpr", "fnr", "f1", "youden_j", "cases"} {
			if _, ok := m[block][k]; !ok {
				t.Errorf("%s lacks %q", block, k)
			}
		}
	}
}
