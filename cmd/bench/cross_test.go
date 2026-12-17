package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// storeToolRun writes the result of one tool, as storeRun does for lafke.
func storeToolRun(t *testing.T, dir, date string, tool toolInfo, specs []spec) {
	t.Helper()
	acc, rep := runSpecs(t, specs)
	rep.CasesFile = date + ".lc.cases.jsonl"
	if err := writeCasesFile(filepath.Join(dir, rep.CasesFile), rep.caseRecords()); err != nil {
		t.Fatal(err)
	}
	run := runInfo{Tool: tool, Scoring: scoringInfo{Scheme: metricsScheme}}
	c := &corpus{Name: "lc", Kind: kindLafkeCorpus, Command: []string{"sast"}}
	res := result{Schema: resultSchema, Date: date, Env: environment{OS: "linux", Arch: "amd64", CPUs: 4}, Run: &run, Corpora: []corpusResult{
		{Name: "lc", Kind: kindLafkeCorpus, Accuracy: acc, Report: rep, Units: len(specs), Conditions: conditionsOf(c, rep, run)},
	}}
	data, _ := json.Marshal(res)
	if err := os.WriteFile(filepath.Join(dir, date+".json"), data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func unsupportedResult() *unitResult { return &unitResult{unsupported: "no extractor"} }

func crossSpecs(a, b, c, d *unitResult) []spec {
	return []spec{
		{tcase{id: id(1), status: "vulnerable", pair: "p"}, a},
		{tcase{id: id(2), status: "safe", pair: "p"}, b},
		{tcase{id: id(3), status: "vulnerable", pair: "q"}, c},
		{tcase{id: id(4), status: "safe", pair: "q"}, d},
	}
}

func TestCrossToolScoresWhatEveryToolAnalyzed(t *testing.T) {
	x, y := t.TempDir(), t.TempDir()
	// lafke finds both and clears both. The other tool does not read case 3 at all, and flags case 4.
	storeToolRun(t, x, "2026-01-01T00:00:00Z", toolInfo{Name: "lafke", Version: "1"}, crossSpecs(flagged(), clean(), flagged(), clean()))
	storeToolRun(t, y, "2026-01-01T00:00:01Z", toolInfo{Name: "semgrep", Version: "9", Rules: "r@abc"}, crossSpecs(flagged(), clean(), unsupportedResult(), flagged()))
	runs := []stored{mustRun(t, x), mustRun(t, y)}
	rep, err := crossTools(runs)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Corpora) != 1 || len(rep.Corpora[0].Tools) != 2 {
		t.Fatalf("%+v", rep)
	}
	c := rep.Corpora[0]
	if c.Common.Cases != 3 {
		t.Fatalf("%d comparable cases: case 3 is not read by one tool", c.Common.Cases)
	}
	by := map[string]crossTool{}
	for _, tl := range c.Tools {
		by[tl.Name] = tl
	}
	l, s := by["lafke"], by["semgrep"]
	if l.OnCommon.TP != 1 || l.OnCommon.TN != 2 || l.OnCommon.FP != 0 || l.OnCommon.FN != 0 {
		t.Fatalf("lafke %+v", l.OnCommon)
	}
	if s.OnCommon.TP != 1 || s.OnCommon.TN != 1 || s.OnCommon.FP != 1 {
		t.Fatalf("semgrep %+v", s.OnCommon)
	}
	if s.Unsupported != 1 || s.Analyzed != 3 || l.Analyzed != 4 || s.Version != "9" || s.Rules != "r@abc" {
		t.Fatalf("semgrep %+v lafke %+v", s, l)
	}
	if l.Total != 4 || s.Total != 4 {
		t.Fatalf("%d, %d", l.Total, s.Total)
	}
}

func mustRun(t *testing.T, dir string) stored {
	t.Helper()
	r, err := loadRun(dir)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestCrossToolMarkdownRanksNothingAndSaysWhatWasNotRun(t *testing.T) {
	x, y := t.TempDir(), t.TempDir()
	storeToolRun(t, x, "2026-01-01T00:00:00Z", toolInfo{Name: "lafke", Version: "1"}, crossSpecs(flagged(), clean(), flagged(), clean()))
	storeToolRun(t, y, "2026-01-01T00:00:01Z", toolInfo{Name: "semgrep", Version: "9"}, crossSpecs(clean(), clean(), flagged(), clean()))
	rep, err := crossTools([]stored{mustRun(t, y), mustRun(t, x)})
	if err != nil {
		t.Fatal(err)
	}
	md := rep.markdown()
	for _, want := range []string{"comparable subset", "not a ranking", "codeql", "Not run", "unverified", "`semgrep`", "`lafke`"} {
		if !strings.Contains(md, want) {
			t.Errorf("missing %q in\n%s", want, md)
		}
	}
	for _, word := range []string{"winner", "best", "outperform", "faster", "slower", "better than"} {
		if strings.Contains(strings.ToLower(md), word) {
			t.Errorf("the report says %q", word)
		}
	}
	// Tools are listed in alphabetical order, not by score.
	if strings.Index(md, "`lafke`") > strings.Index(md, "`semgrep`") {
		t.Errorf("tools are not in a fixed order:\n%s", md)
	}
}

func TestCrossToolRefusesOtherContent(t *testing.T) {
	x, y := t.TempDir(), t.TempDir()
	storeToolRun(t, x, "2026-01-01T00:00:00Z", toolInfo{Name: "lafke"}, crossSpecs(flagged(), clean(), flagged(), clean()))
	storeToolRun(t, y, "2026-01-01T00:00:01Z", toolInfo{Name: "semgrep"}, []spec{
		{tcase{id: id(1), status: "vulnerable", pair: "p"}, flagged()},
		{tcase{id: id(2), status: "safe", pair: "p"}, clean()},
	})
	rep, err := crossTools([]stored{mustRun(t, x), mustRun(t, y)})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Corpora) != 0 || len(rep.NotCompared) != 1 || !strings.Contains(rep.NotCompared[0], "lc") {
		t.Fatalf("%+v", rep)
	}
	if _, err := crossTools([]stored{mustRun(t, x)}); err == nil {
		t.Fatal("one run is not a comparison")
	}
	same := t.TempDir()
	storeToolRun(t, same, "2026-01-01T00:00:02Z", toolInfo{Name: "lafke"}, crossSpecs(flagged(), clean(), flagged(), clean()))
	if _, err := crossTools([]stored{mustRun(t, x), mustRun(t, same)}); err == nil || !strings.Contains(err.Error(), "twice") {
		t.Fatalf("two runs of one tool are not a cross-tool comparison: %v", err)
	}
}

func TestCrossRunsWritesTheReport(t *testing.T) {
	x, y := t.TempDir(), t.TempDir()
	storeToolRun(t, x, "2026-01-01T00:00:00Z", toolInfo{Name: "lafke", Version: "1"}, crossSpecs(flagged(), clean(), flagged(), clean()))
	storeToolRun(t, y, "2026-01-01T00:00:01Z", toolInfo{Name: "semgrep", Version: "9"}, crossSpecs(flagged(), clean(), flagged(), clean()))
	summary := filepath.Join(t.TempDir(), "summary.md")
	t.Setenv("GITHUB_STEP_SUMMARY", summary)
	p := filepath.Join(t.TempDir(), "cross.json")
	var out strings.Builder
	if err := crossRuns([]string{x, y}, p, &out); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(summary)
	if !strings.Contains(out.String(), "tools side by side") || string(b) != out.String() {
		t.Fatalf("the job summary is not the report:\n%s", b)
	}
	var got crossReport
	data, _ := os.ReadFile(p)
	if err := json.Unmarshal(data, &got); err != nil || len(got.Corpora) != 1 {
		t.Fatalf("%v: %s", err, data)
	}
}
