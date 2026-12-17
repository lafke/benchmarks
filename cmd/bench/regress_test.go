package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func rec(cid, status, outcome string, slices map[string]string) caseRecord {
	return caseRecord{Case: cid, Status: status, Outcome: outcome, Analysis: analysisOK, Slices: slices}
}

func lang(l string) map[string]string { return map[string]string{"language": l, "cwe": "CWE-89"} }

func TestRegressFindsNewMissesAndFalseAlarms(t *testing.T) {
	base := []caseRecord{
		rec("c-1", "vulnerable", outcomeTP, lang("python")), rec("c-2", "safe", outcomeTN, lang("python")),
		rec("c-3", "vulnerable", outcomeFN, lang("python")), rec("c-4", "safe", outcomeFP, lang("python")),
		rec("c-5", "unknown", outcomeUnknown, lang("python")), rec("c-6", "vulnerable", outcomeTP, lang("python")),
	}
	head := []caseRecord{
		rec("c-1", "vulnerable", outcomeFN, lang("python")), rec("c-2", "safe", outcomeFP, lang("python")),
		rec("c-3", "vulnerable", outcomeTP, lang("python")), rec("c-4", "safe", outcomeTN, lang("python")),
		rec("c-5", "unknown", outcomeUnknown, lang("python")), rec("c-6", "vulnerable", outcomeTP, lang("python")),
	}
	r := regressCases("lc", base, head)
	ids := func(cs []caseChange) string {
		var out []string
		for _, c := range cs {
			out = append(out, c.Case)
		}
		return strings.Join(out, ",")
	}
	if ids(r.NewFN) != "c-1" || ids(r.NewFP) != "c-2" || ids(r.FixedFN) != "c-3" || ids(r.FixedFP) != "c-4" {
		t.Fatalf("new FN %s, new FP %s, fixed FN %s, fixed FP %s", ids(r.NewFN), ids(r.NewFP), ids(r.FixedFN), ids(r.FixedFP))
	}
	if r.Unchanged != 2 {
		t.Fatalf("%d unchanged", r.Unchanged)
	}
	if r.NewFN[0].Base != outcomeTP || r.NewFN[0].Head != outcomeFN || r.NewFN[0].Slices["language"] != "python" {
		t.Fatalf("change %+v", r.NewFN[0])
	}
}

func TestRegressSeesAnalysesThatStoppedFinishing(t *testing.T) {
	base := []caseRecord{rec("c-1", "vulnerable", outcomeTP, nil), rec("c-2", "safe", outcomeTN, nil), rec("c-3", "vulnerable", outcomeFN, nil)}
	head := []caseRecord{rec("c-1", "vulnerable", outcomeFN, nil), rec("c-2", "safe", outcomeUnscored, nil), rec("c-3", "vulnerable", outcomeFN, nil)}
	head[0].Analysis, head[1].Analysis, head[2].Analysis = analysisTimeout, analysisError, analysisTimeout
	r := regressCases("lc", base, head)
	if len(r.NewFN) != 1 || len(r.AnalysisLost) != 3 {
		t.Fatalf("new FN %d, analyses lost %d", len(r.NewFN), len(r.AnalysisLost))
	}
	// A safe case that was a true negative and is no longer scored is not a false alarm, and is
	// not a pass either: it is listed on its own.
	if len(r.NewFP) != 0 {
		t.Fatalf("new FP %d", len(r.NewFP))
	}
	back := regressCases("lc", head, base)
	if len(back.AnalysisRestored) != 3 {
		t.Fatalf("analyses restored %d", len(back.AnalysisRestored))
	}
}

func TestRegressRefusesCasesThatDoNotMatch(t *testing.T) {
	a := []caseRecord{rec("c-1", "safe", outcomeTN, nil), rec("c-2", "safe", outcomeTN, nil)}
	b := []caseRecord{rec("c-1", "safe", outcomeTN, nil), rec("c-3", "safe", outcomeTN, nil)}
	r := regressCases("lc", a, b)
	if len(r.OnlyBase) != 1 || len(r.OnlyHead) != 1 {
		t.Fatalf("only in base %v, only in head %v", r.OnlyBase, r.OnlyHead)
	}
	c := regressCases("lc", a, []caseRecord{rec("c-1", "vulnerable", outcomeTP, nil), rec("c-2", "safe", outcomeTN, nil)})
	if len(c.LabelChanged) != 1 {
		t.Fatalf("a label that changed is not named: %+v", c)
	}
}

func many(prefix string, n int, status, outcome, l string) []caseRecord {
	var out []caseRecord
	for i := 0; i < n; i++ {
		out = append(out, rec(prefix+string(rune('a'+i/26))+string(rune('a'+i%26)), status, outcome, lang(l)))
	}
	return out
}

func TestRegressByWeaknessAndLanguage(t *testing.T) {
	base := append(many("j", 20, "vulnerable", outcomeTP, "java"), many("p", 20, "vulnerable", outcomeTP, "python")...)
	head := append(many("j", 20, "vulnerable", outcomeTP, "java"), many("p", 20, "vulnerable", outcomeTP, "python")...)
	for i := 0; i < 4; i++ {
		head[i].Outcome = outcomeFN // 4 of the 20 java cases are lost: recall 100% -> 80%
	}
	head[20].Outcome = outcomeFN // 1 of the 20 python cases: 100% -> 95%
	th := defaultThresholds()
	r := regressCases("lc", base, head)
	r.judge(th)
	got := map[string]float64{}
	for _, s := range r.SliceRegressions {
		got[s.Dim+"="+s.Key] = s.RecallDropPP
	}
	if len(got) < 2 || got["language=java"] != 20 || got["language=python"] != 5 {
		t.Fatalf("slices %v", got)
	}
	// A slice with fewer cases than the minimum is noise, and is not judged.
	th.SliceMinCases = 30
	r.judge(th)
	if len(r.SliceRegressions) != 0 && r.SliceRegressions[0].Dim == "language" {
		t.Fatalf("small slices were judged: %v", r.SliceRegressions)
	}
}

func TestThresholdsDecideWhatFails(t *testing.T) {
	base := many("a", 10, "vulnerable", outcomeTP, "go")
	head := many("a", 10, "vulnerable", outcomeTP, "go")
	head[0].Outcome = outcomeFN
	head[1].Outcome = outcomeFN
	for _, tt := range []struct {
		name   string
		mutate func(th *thresholds)
		fail   bool
	}{
		{"strict by default: any new miss fails", func(th *thresholds) {}, true},
		{"a margin of misses and of recall", func(th *thresholds) { th.MaxNewFN = 2; th.MaxRecallDropPP = 20; th.SliceMaxRecallDropPP = 50 }, false},
		{"misses allowed, recall not", func(th *thresholds) { th.MaxNewFN = 2; th.SliceMaxRecallDropPP = 50 }, true},
		{"one miss too many", func(th *thresholds) { th.MaxNewFN = 1; th.MaxRecallDropPP = 20; th.SliceMaxRecallDropPP = 50 }, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			th := defaultThresholds()
			tt.mutate(&th)
			r := regressCases("lc", base, head)
			r.judge(th)
			if (len(r.Violations) > 0) != tt.fail {
				t.Fatalf("violations %v, want failure %v", r.Violations, tt.fail)
			}
		})
	}
}

func TestNewFalsePositivesAreHeldToTheirOwnThreshold(t *testing.T) {
	base := many("s", 10, "safe", outcomeTN, "go")
	head := many("s", 10, "safe", outcomeTN, "go")
	head[0].Outcome = outcomeFP
	th := defaultThresholds()
	r := regressCases("lc", base, head)
	r.judge(th)
	if len(r.Violations) == 0 || !strings.Contains(strings.Join(r.Violations, " "), "false positive") {
		t.Fatalf("violations %v", r.Violations)
	}
	th.MaxNewFP = 1
	th.MaxFPRRisePP = 20
	th.SliceMaxFPRRisePP = 20
	r = regressCases("lc", base, head)
	r.judge(th)
	if len(r.Violations) != 0 {
		t.Fatalf("violations %v", r.Violations)
	}
}

func TestTimeAndMemoryRegressionsAreJudgedAgainstTheNoise(t *testing.T) {
	th := defaultThresholds()
	run := func(a, b stats, ra, rb stats, same bool) []string {
		x := &corpusRegress{Name: "juliet"}
		ca := corpusResult{Name: "juliet", Wall: &a, RSS: &ra}
		cb := corpusResult{Name: "juliet", Wall: &b, RSS: &rb}
		x.comparePerformance(ca, cb, same, th)
		x.judge(th)
		return x.Violations
	}
	slow := run(stats{Median: 100, Stdev: 2}, stats{Median: 140, Stdev: 2}, stats{Median: 500}, stats{Median: 500}, true)
	if len(slow) != 1 || !strings.Contains(slow[0], "time") {
		t.Fatalf("a 40%% increase was not found: %v", slow)
	}
	if v := run(stats{Median: 100, Stdev: 2}, stats{Median: 108, Stdev: 2}, stats{Median: 500}, stats{Median: 500}, true); len(v) != 0 {
		t.Fatalf("a change inside the threshold failed: %v", v)
	}
	if v := run(stats{Median: 100, Stdev: 30}, stats{Median: 140, Stdev: 30}, stats{Median: 500}, stats{Median: 500}, true); len(v) != 0 {
		t.Fatalf("a change inside the noise failed: %v", v)
	}
	mem := run(stats{Median: 100}, stats{Median: 100}, stats{Median: 500}, stats{Median: 700}, true)
	if len(mem) != 1 || !strings.Contains(mem[0], "memory") {
		t.Fatalf("a 40%% increase of memory was not found: %v", mem)
	}
	// Timings of another machine do not decide anything.
	if v := run(stats{Median: 100}, stats{Median: 300}, stats{Median: 500}, stats{Median: 900}, false); len(v) != 0 {
		t.Fatalf("timings of different machines were compared: %v", v)
	}
}

func TestExitCodes(t *testing.T) {
	ok, bad, refused := &regressReport{}, &regressReport{Corpora: []*corpusRegress{{Violations: []string{"x"}}}}, &regressReport{Corpora: []*corpusRegress{{NotComparable: []string{"files_digest"}}}}
	if ok.exitCode() != exitPass || bad.exitCode() != exitRegression || refused.exitCode() != exitUnusable {
		t.Fatalf("codes %d %d %d", ok.exitCode(), bad.exitCode(), refused.exitCode())
	}
	both := &regressReport{Corpora: []*corpusRegress{{Violations: []string{"x"}}, {NotComparable: []string{"rev"}}}}
	if both.exitCode() != exitUnusable {
		t.Fatalf("a run that could not be judged passed as a regression: %d", both.exitCode())
	}
	if (&regressReport{}).exitCode() != exitPass {
		t.Fatal("nothing to compare is not a failure of the comparison itself")
	}
}

func TestThresholdsFromAFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "t.json")
	os.WriteFile(p, []byte(`{"max_new_fn": 3, "max_time_increase_pct": 50}`), 0o644)
	th, err := loadThresholds(p)
	if err != nil || th.MaxNewFN != 3 || th.MaxTimeIncreasePct != 50 || th.SliceMinCases != defaultThresholds().SliceMinCases {
		t.Fatalf("got %+v, %v", th, err)
	}
	os.WriteFile(p, []byte(`{"max_new_fnn": 3}`), 0o644)
	if _, err := loadThresholds(p); err == nil || !strings.Contains(err.Error(), "max_new_fnn") {
		t.Fatalf("an unknown key was accepted: %v", err)
	}
	os.WriteFile(p, []byte(`{"max_new_fn": -1}`), 0o644)
	if _, err := loadThresholds(p); err == nil {
		t.Fatal("a negative threshold was accepted")
	}
}

func TestCaseRecordsRoundTrip(t *testing.T) {
	_, rep := runSpecs(t, []spec{
		{tcase{id: id(1), status: "vulnerable", pair: "p", framework: "django"}, flagged()},
		{tcase{id: id(2), status: "safe", pair: "p", framework: "django"}, clean()},
		{tcase{id: id(3), status: "unknown"}, clean()},
		{tcase{id: id(4), status: "safe"}, timeout()},
	})
	p := filepath.Join(t.TempDir(), "r.lc.cases.jsonl")
	if err := writeCasesFile(p, rep.caseRecords()); err != nil {
		t.Fatal(err)
	}
	got, err := readCasesFile(p)
	if err != nil || len(got) != 4 {
		t.Fatalf("%d records, %v", len(got), err)
	}
	if got[0].Case != id(1) || got[0].Outcome != outcomeTP || got[0].Status != "vulnerable" || got[0].Slices["language"] != "python" || got[0].Slices["framework"] != "django" {
		t.Fatalf("record %+v", got[0])
	}
	if got[3].Outcome != outcomeUnscored || got[3].Analysis != analysisTimeout {
		t.Fatalf("record %+v", got[3])
	}
	raw, _ := os.ReadFile(p)
	var m map[string]any
	if err := json.Unmarshal([]byte(strings.SplitN(string(raw), "\n", 2)[0]), &m); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"content", "source", "code", "expected", "findings"} {
		if _, has := m[bad]; has {
			t.Fatalf("a case record holds %q", bad)
		}
	}
	if _, err := readCasesFile(filepath.Join(t.TempDir(), "none")); err == nil {
		t.Fatal("a missing file was read")
	}
	os.WriteFile(p, []byte("{\"case\":\"c-1\"}\n{not json}\n"), 0o644)
	if _, err := readCasesFile(p); err == nil || !strings.Contains(err.Error(), ":2") {
		t.Fatalf("a malformed line was not named: %v", err)
	}
	os.WriteFile(p, []byte("{\"case\":\"c-1\",\"outcome\":\"tp\"}\n{\"case\":\"c-1\",\"outcome\":\"fn\"}\n"), 0o644)
	if _, err := readCasesFile(p); err == nil || !strings.Contains(err.Error(), "twice") {
		t.Fatalf("a case listed twice was read: %v", err)
	}
}

// storeRun writes a result with one Lafke corpus and its cases file into dir, as a run does.
func storeRun(t *testing.T, dir, date string, specs []spec) {
	t.Helper()
	acc, rep := runSpecs(t, specs)
	rep.CasesFile = date + ".lc.cases.jsonl"
	if err := writeCasesFile(filepath.Join(dir, rep.CasesFile), rep.caseRecords()); err != nil {
		t.Fatal(err)
	}
	res := result{Schema: resultSchema, Date: date, Env: environment{OS: "linux", Arch: "amd64", CPUs: 4}, Corpora: []corpusResult{
		{Name: "lc", Kind: kindLafkeCorpus, Accuracy: acc, Report: rep, Units: len(specs)},
	}}
	data, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, date+".json"), data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func twoCases(_ *unitResult) []spec {
	return []spec{
		{tcase{id: id(1), status: "vulnerable", pair: "p"}, flagged()},
		{tcase{id: id(2), status: "safe", pair: "p"}, clean()},
	}
}

func TestRegressRunsReadTheStoredResults(t *testing.T) {
	base, head := t.TempDir(), t.TempDir()
	storeRun(t, base, "2026-01-01T00:00:00Z", twoCases(nil))
	storeRun(t, head, "2026-01-02T00:00:00Z", []spec{
		{tcase{id: id(1), status: "vulnerable", pair: "p"}, clean()},
		{tcase{id: id(2), status: "safe", pair: "p"}, clean()},
	})
	var out strings.Builder
	code, err := regressRuns(base, head, "", "", &out)
	if err != nil || code != exitRegression {
		t.Fatalf("code %d, %v\n%s", code, err, out.String())
	}
	for _, want := range []string{"Regression found", c1(), "New false negatives (1)", "tp → fn"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q in\n%s", want, out.String())
		}
	}
	// The same run against itself passes.
	out.Reset()
	if code, err := regressRuns(base, base, "", "", &out); err != nil || code != exitPass {
		t.Fatalf("code %d, %v\n%s", code, err, out.String())
	}
}

func c1() string { return id(1) }

func TestRegressNeedsTheCasesFilesOfBothRuns(t *testing.T) {
	base, head := t.TempDir(), t.TempDir()
	storeRun(t, base, "2026-01-01T00:00:00Z", twoCases(nil))
	storeRun(t, head, "2026-01-02T00:00:00Z", twoCases(nil))
	os.Remove(filepath.Join(head, "2026-01-02T00:00:00Z.lc.cases.jsonl"))
	var out strings.Builder
	if code, err := regressRuns(base, head, "", "", &out); err == nil && code != exitUnusable {
		t.Fatalf("code %d, %v", code, err)
	}
}

func TestRegressWritesJSONWhenAsked(t *testing.T) {
	base, head := t.TempDir(), t.TempDir()
	storeRun(t, base, "2026-01-01T00:00:00Z", twoCases(nil))
	storeRun(t, head, "2026-01-02T00:00:00Z", twoCases(nil))
	p := filepath.Join(t.TempDir(), "regress.json")
	var out strings.Builder
	if code, err := regressRuns(base, head, "", p, &out); err != nil || code != exitPass {
		t.Fatalf("code %d, %v", code, err)
	}
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		ExitCode int `json:"exit_code"`
		Corpora  []struct {
			Name     string `json:"name"`
			Compared int    `json:"cases_compared"`
		} `json:"corpora"`
	}
	if err := json.Unmarshal(data, &got); err != nil || len(got.Corpora) != 1 || got.Corpora[0].Compared != 2 || got.ExitCode != exitPass {
		t.Fatalf("%v: %s", err, data)
	}
}

func TestRegressRefusesResultsOfOtherCases(t *testing.T) {
	base, head := t.TempDir(), t.TempDir()
	storeRun(t, base, "2026-01-01T00:00:00Z", twoCases(nil))
	storeRun(t, head, "2026-01-02T00:00:00Z", []spec{
		{tcase{id: id(1), status: "vulnerable", pair: "p"}, flagged()},
		{tcase{id: id(9), status: "safe", pair: "p"}, clean()},
	})
	var out strings.Builder
	code, err := regressRuns(base, head, "", "", &out)
	if err != nil || code != exitUnusable || !strings.Contains(out.String(), "Not comparable") {
		t.Fatalf("code %d, %v\n%s", code, err, out.String())
	}
	// Counts of cases that were not matched say nothing, so the table does not show them.
	if !strings.Contains(out.String(), "| `lc` | – | – | – | – | – | – | – | – | not comparable |") {
		t.Fatalf("the table shows numbers for results that cannot be compared:\n%s", out.String())
	}
}

func TestCoverageLossIsARegressionOfItsOwn(t *testing.T) {
	base := many("s", 20, "safe", outcomeTN, "go")
	head := many("s", 20, "safe", outcomeTN, "go")
	for i := 0; i < 5; i++ {
		head[i].Outcome, head[i].Analysis = outcomeUnscored, analysisIncomplete
	}
	r := regressCases("lc", base, head)
	if !near(r.BaseCoverage, 1) || !near(r.HeadCoverage, 0.75) || !near(r.CoverageDropPP, 25) {
		t.Fatalf("coverage %v → %v (%v pp)", r.BaseCoverage, r.HeadCoverage, r.CoverageDropPP)
	}
	// The number of cases that are no longer analyzed may be allowed, and the loss of coverage is
	// still judged on its own: a threshold on cases cannot let a large loss through.
	th := defaultThresholds()
	th.MaxAnalysisLost = 100
	r.judge(th)
	if len(r.Violations) != 1 || !strings.Contains(r.Violations[0], "coverage fell by 25.00 pp") {
		t.Fatalf("violations %v", r.Violations)
	}
	th.MaxCoverageDropPP = 30
	r.judge(th)
	if len(r.Violations) != 0 {
		t.Fatalf("a drop within the threshold failed: %v", r.Violations)
	}
	// Coverage rising is not a drop, and cases that were never analyzed do not count as lost.
	r = regressCases("lc", head, base)
	if r.CoverageDropPP > 0 || len(r.AnalysisLost) != 0 {
		t.Fatalf("a rise is a drop: %v %d", r.CoverageDropPP, len(r.AnalysisLost))
	}
}

func TestCoverageCountsCasesWhateverTheirLabel(t *testing.T) {
	base := []caseRecord{rec("c-1", "unknown", outcomeUnknown, nil), rec("c-2", "unknown", outcomeUnknown, nil), rec("c-3", "vulnerable", outcomeTP, nil), rec("c-4", "safe", outcomeTN, nil)}
	head := []caseRecord{rec("c-1", "unknown", outcomeUnknown, nil), rec("c-2", "unknown", outcomeUnknown, nil), rec("c-3", "vulnerable", outcomeTP, nil), rec("c-4", "safe", outcomeTN, nil)}
	head[0].Analysis, head[1].Analysis = analysisTimeout, analysisError
	r := regressCases("lc", base, head)
	if !near(r.CoverageDropPP, 50) || len(r.AnalysisLost) != 2 {
		t.Fatalf("drop %v, lost %d", r.CoverageDropPP, len(r.AnalysisLost))
	}
	r.judge(defaultThresholds())
	if len(r.Violations) == 0 {
		t.Fatal("a loss of coverage on unknown cases passed")
	}
}

func TestThresholdFileAcceptsTheCoverageLimit(t *testing.T) {
	p := filepath.Join(t.TempDir(), "t.json")
	os.WriteFile(p, []byte(`{"max_coverage_drop_pp": 2.5}`), 0o644)
	th, err := loadThresholds(p)
	if err != nil || th.MaxCoverageDropPP != 2.5 {
		t.Fatalf("got %+v, %v", th, err)
	}
	os.WriteFile(p, []byte(`{"max_coverage_drop_pp": -1}`), 0o644)
	if _, err := loadThresholds(p); err == nil {
		t.Fatal("a negative threshold was accepted")
	}
}

func TestTheComparisonShowsTheCoverageOfBothResults(t *testing.T) {
	base := many("s", 20, "safe", outcomeTN, "go")
	head := many("s", 20, "safe", outcomeTN, "go")
	for i := 0; i < 5; i++ {
		head[i].Outcome, head[i].Analysis = outcomeUnscored, analysisTimeout
	}
	r := regressCases("lc", base, head)
	r.judge(defaultThresholds())
	md := (&regressReport{Corpora: []*corpusRegress{r}}).markdown()
	if !strings.Contains(md, "Analysis coverage: 100.00% → 75.00%") || !strings.Contains(md, "analysis coverage fell by 25.00 pp") {
		t.Fatalf("coverage is not shown:\n%s", md)
	}
}

// runWith stores a run of twoCases and reads it back with the given recorded tool and conditions.
func runWith(t *testing.T, date string, tool toolInfo, conditions map[string]string) stored {
	t.Helper()
	dir := t.TempDir()
	storeRun(t, dir, date, twoCases(nil))
	s, err := loadRun(dir)
	if err != nil {
		t.Fatal(err)
	}
	s.Run = &runInfo{Tool: tool, Benchmark: benchInfo{Revision: "0123456789abcdef", Dirty: false}}
	s.Corpora[0].Conditions = conditions
	return s
}

func sameConditions() map[string]string {
	return map[string]string{"kind": kindLafkeCorpus, "tool": "lafke", "rev": "r1", "command": "sast", "unit_timeout_seconds": "600", "scoring": metricsScheme + "/tolerance=0", "files_digest": "d1"}
}

func TestResultsOfTwoEngineVersionsAreCompared(t *testing.T) {
	a := runWith(t, "2026-01-01T00:00:00Z", toolInfo{Name: "lafke", Version: "v0.9.0", Engine: "lafke-engine (v0.1.2)", EngineVersion: "v0.1.2"}, sameConditions())
	b := runWith(t, "2026-01-02T00:00:00Z", toolInfo{Name: "lafke", Version: "v0.9.1", Engine: "lafke-engine (v0.1.3)", EngineVersion: "v0.1.3"}, sameConditions())
	var out strings.Builder
	code, err := regressStored(a, b, defaultThresholds(), "", &out)
	if err != nil || code != exitPass {
		t.Fatalf("code %d, %v\n%s", code, err, out.String())
	}
	md := out.String()
	// The versions are what the check is about, so both are named and the difference is said.
	for _, want := range []string{"v0.1.2", "v0.1.3", "The tool versions differ"} {
		if !strings.Contains(md, want) {
			t.Errorf("missing %q in\n%s", want, md)
		}
	}
	if strings.Contains(md, "Not comparable") {
		t.Fatalf("another version made the results not comparable:\n%s", md)
	}
}

func TestTwoBuildsCalledDevAreToldApartByTheirDigest(t *testing.T) {
	one := toolInfo{Name: "lafke", Version: "dev", Engine: "lafke-engine (dev)", EngineVersion: "dev", EngineSHA256: strings.Repeat("a", 64)}
	two := one
	two.EngineSHA256 = strings.Repeat("b", 64)
	var out strings.Builder
	if _, err := regressStored(runWith(t, "2026-01-01T00:00:00Z", one, sameConditions()), runWith(t, "2026-01-02T00:00:00Z", two, sameConditions()), defaultThresholds(), "", &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "The tool versions differ") || !strings.Contains(out.String(), "aaaaaaaaaaaa") || !strings.Contains(out.String(), "bbbbbbbbbbbb") {
		t.Fatalf("the two builds are not told apart:\n%s", out.String())
	}
	out.Reset()
	if _, err := regressStored(runWith(t, "2026-01-01T00:00:00Z", one, sameConditions()), runWith(t, "2026-01-02T00:00:00Z", one, sameConditions()), defaultThresholds(), "", &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "the same tool version") {
		t.Fatalf("a run against the same build is not said to be one:\n%s", out.String())
	}
}

func TestACheckedConditionMakesResultsNotComparableAndIsNamedWithItsValues(t *testing.T) {
	tool := toolInfo{Name: "lafke", Version: "v1"}
	for key, other := range map[string]string{"unit_timeout_seconds": "300", "scoring": metricsScheme + "/tolerance=2", "files_digest": "d2", "rev": "r2", "tool": "semgrep"} {
		cond := sameConditions()
		cond[key] = other
		var out strings.Builder
		code, err := regressStored(runWith(t, "2026-01-01T00:00:00Z", tool, sameConditions()), runWith(t, "2026-01-02T00:00:00Z", tool, cond), defaultThresholds(), "", &out)
		if err != nil || code != exitUnusable {
			t.Fatalf("%s: code %d, %v", key, code, err)
		}
		want := key + " (" + sameConditions()[key] + " → " + other + ")"
		if !strings.Contains(out.String(), want) {
			t.Errorf("%s: %q is not named in\n%s", key, want, out.String())
		}
	}
}

// One side of a regression check is a directory of results made by several jobs. They have to be
// made by one tool: a side that is two versions is neither of them.
func TestASideMadeByTwoToolVersionsCannotBeJudged(t *testing.T) {
	a := runWith(t, "2026-01-01T00:00:00Z", toolInfo{Name: "lafke", Version: "v1", EngineVersion: "v0.1.2"}, sameConditions())
	b := runWith(t, "2026-01-02T00:00:00Z", toolInfo{Name: "lafke", Version: "v1", EngineVersion: "v0.1.3"}, sameConditions())
	b.Tools = []toolInfo{{Name: "lafke", Version: "v1", EngineVersion: "v0.1.3"}, {Name: "lafke", Version: "v1", EngineVersion: "v0.1.4"}}
	var out strings.Builder
	code, err := regressStored(a, b, defaultThresholds(), "", &out)
	if err != nil || code != exitUnusable || !strings.Contains(out.String(), "more than one tool version") {
		t.Fatalf("code %d, %v\n%s", code, err, out.String())
	}
}

func TestAResultFromAModifiedBenchmarkTreeIsSaidSo(t *testing.T) {
	a := runWith(t, "2026-01-01T00:00:00Z", toolInfo{Name: "lafke", Version: "v1"}, sameConditions())
	b := runWith(t, "2026-01-02T00:00:00Z", toolInfo{Name: "lafke", Version: "v2"}, sameConditions())
	b.Run.Benchmark.Dirty = true
	var out strings.Builder
	if _, err := regressStored(a, b, defaultThresholds(), "", &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "modified") {
		t.Fatalf("a result that cannot be repeated is not marked:\n%s", out.String())
	}
}

// A safe case that was a false positive and is now not analyzed at all has not been fixed: nothing
// was learned about it. It is a lost analysis, never an improvement.
func TestAFalsePositiveThatIsNoLongerAnalyzedIsNotFixed(t *testing.T) {
	base := []caseRecord{rec("c-1", "safe", outcomeFP, nil), rec("c-2", "safe", outcomeFP, nil)}
	head := []caseRecord{rec("c-1", "safe", outcomeUnscored, nil), rec("c-2", "safe", outcomeTN, nil)}
	head[0].Analysis = analysisTimeout
	r := regressCases("lc", base, head)
	if len(r.FixedFP) != 1 || r.FixedFP[0].Case != "c-2" {
		t.Fatalf("fixed false positives %+v", r.FixedFP)
	}
	if len(r.AnalysisLost) != 1 || r.AnalysisLost[0].Case != "c-1" {
		t.Fatalf("analyses lost %+v", r.AnalysisLost)
	}
}
