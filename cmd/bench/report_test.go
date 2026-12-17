package main

import (
	"encoding/csv"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func reportOf(t *testing.T) (*accuracy, *corpusReport) {
	t.Helper()
	return runSpecs(t, []spec{
		{tcase{id: id(1), status: "vulnerable", pair: "p", framework: "django"}, flagged()},
		{tcase{id: id(2), status: "safe", pair: "p", framework: "django"}, clean()},
		{tcase{id: id(3), status: "vulnerable", pair: "q", framework: "flask"}, clean()},
		{tcase{id: id(4), status: "safe", pair: "q", framework: "flask"}, flagged()},
		{tcase{id: id(5), status: "vulnerable", pair: "r"}, timeout()},
		{tcase{id: id(6), status: "safe", pair: "r"}, unsupportedResult()},
		{tcase{id: id(7), status: "unknown"}, clean()},
	})
}

func TestTheSummaryShowsBothSchemesAndTheCoverage(t *testing.T) {
	acc, rep := reportOf(t)
	md := lafkeCorpusMarkdown([]corpusResult{{Name: "lc", Accuracy: acc, Report: rep}})
	for _, want := range []string{
		"analysis-state-aware/1", "Analyzed-only", "Analysis coverage", "Incomplete analysis rate", "Timeout rate",
		"Unsupported", "By language", "By weakness", "False positives and false negatives", "`CWE-89`",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("missing %q in\n%s", want, md)
		}
	}
	// The analyzed-only scheme never stands alone: the legacy numbers are in the same table.
	if !strings.Contains(md, "Accuracy of the result") {
		t.Errorf("the scheme of the result is not named:\n%s", md)
	}
}

func TestTheSummaryShowsTheThreeSchemesAndWhereEveryCaseWent(t *testing.T) {
	acc, rep := reportOf(t)
	md := lafkeCorpusMarkdown([]corpusResult{{Name: "lc", Accuracy: acc, Report: rep}})
	for _, want := range []string{
		"| Accuracy of the result", "| Analyzed-only", "| Worst case",
		"Where every case went: 7 cases, 1 unknown",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("missing %q in\n%s", want, md)
		}
	}
	// A report that does not add up says so instead of showing numbers that disagree.
	rep.Metrics.Accounting.Balanced = false
	md = lafkeCorpusMarkdown([]corpusResult{{Name: "lc", Accuracy: acc, Report: rep}})
	if !strings.Contains(md, "do not add up") {
		t.Errorf("an unbalanced report is not flagged:\n%s", md)
	}
}

func TestTheSummaryShowsWhatToolRunAndItsLimits(t *testing.T) {
	acc, rep := reportOf(t)
	r := result{Run: &runInfo{Tool: toolInfo{Name: "semgrep", Version: "1.0", Rules: "r@abc"}, Jobs: 1, Runs: 0, UnitTimeoutSeconds: 600, Scoring: scoringInfo{Scheme: metricsScheme}}, Env: environment{OS: "linux", Arch: "amd64", CPUs: 2},
		Corpora: []corpusResult{{Name: "lc", Kind: kindLafkeCorpus, Accuracy: acc, Report: rep}}}
	md := summaryMarkdown([]result{r})
	for _, want := range []string{"semgrep `1.0`", "rules `r@abc`", "Limits"} {
		if !strings.Contains(md, want) {
			t.Errorf("missing %q in\n%s", want, md)
		}
	}
}

func TestPerformanceInTheSummaryIsNotAScore(t *testing.T) {
	acc, rep := reportOf(t)
	rep.Perf = &perfReport{Jobs: 4, Contended: true, Note: "measured with 4 analyses at a time", Measured: 5, Wall: spread{Median: 1, P95: 2, Max: 3, Sum: 5},
		Scaling: []scaleRow{{By: "files", Bucket: "1", Cases: 5, MedianWall: 1}},
		Samples: []perfSample{{Case: "c-1", Which: "median", Files: 2, Lines: 40, First: runStats{Wall: 2}, Warm: warmStats{Runs: 3, Wall: stats{Median: 1.5}, Stable: true}}}}
	md := lafkeCorpusMarkdown([]corpusResult{{Name: "lc", Accuracy: acc, Report: rep}})
	for _, want := range []string{"Time and memory", "measured with 4 analyses at a time", "First run", "not a score"} {
		if !strings.Contains(md, want) {
			t.Errorf("missing %q in\n%s", want, md)
		}
	}
}

func TestSlicesCSV(t *testing.T) {
	_, rep := reportOf(t)
	p := filepath.Join(t.TempDir(), "s.csv")
	if err := writeSlicesCSV(p, "lc", rep); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	rows, err := csv.NewReader(f).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(rows[0], ",") != "corpus,dimension,key,cases,tp,fp,fn,tn,recall,precision,fpr,fnr,f1,youden_j,coverage,not_complete" {
		t.Fatalf("header %v", rows[0])
	}
	want := 0
	for _, m := range rep.Slices {
		want += len(m)
	}
	if len(rows)-1 != want || want == 0 {
		t.Fatalf("%d rows for %d slices", len(rows)-1, want)
	}
	for _, r := range rows[1:] {
		if r[0] != "lc" || len(r) != 16 {
			t.Fatalf("row %v", r)
		}
		if r[1] == "language" && r[2] == "python" && r[3] != "6" {
			t.Fatalf("the python slice has %s cases: %v", r[3], r)
		}
	}
}

// The same input gives the same result: nothing in the report depends on the order the cases were
// analyzed in or on the time of the run, apart from the time and memory that were measured.
func TestTheSameInputGivesTheSameResult(t *testing.T) {
	specs := []spec{
		{tcase{id: id(1), status: "vulnerable", pair: "p", framework: "django"}, flagged()},
		{tcase{id: id(2), status: "safe", pair: "p", framework: "django"}, clean()},
		{tcase{id: id(3), status: "vulnerable", pair: "q"}, timeout()},
		{tcase{id: id(4), status: "unknown"}, clean()},
	}
	var first []byte
	for i := 0; i < 3; i++ {
		acc, rep := runSpecs(t, specs)
		rep.Perf = nil
		b, err := json.Marshal(struct {
			A *accuracy
			R *corpusReport
			C []caseRecord
			D []discrepancy
		}{acc, rep, rep.caseRecords(), rep.discrepancies()})
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			first = b
			continue
		}
		if string(b) != string(first) {
			t.Fatalf("run %d differs from the first:\n%s\n%s", i, b, first)
		}
	}
}
