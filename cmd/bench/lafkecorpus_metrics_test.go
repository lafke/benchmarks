package main

import (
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
