package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

func TestCoverageEvidence(t *testing.T) {
	skipWithoutShell(t)
	dir := t.TempDir()
	exe := writeScript(t, dir, "tool", `while [ "$1" != "--analysis-output" ]; do shift; done
echo '{"status":"partial","discovered_files":2,"progress":{"source_files_processed":1},"coverage":{"files":[{"path":"/private","status":"incomplete"},{"status":"skipped"}],"unresolved_calls":[{}],"unresolved_imports":{"private":["x","y"]},"solver":{"gaps":[{}],"truncated":true}}}' > "$2"
echo '{"findings":[]}'
exit 2`)
	scratch := t.TempDir()
	r, err := analyzeWith(&lafkeAdapter{exe: exe, command: []string{"sast"}, scratch: scratch}, unit{Dir: dir}, "", "", time.Second, true)
	if err != nil || r.incomplete != 0 || r.diag.Kind != "incomplete" {
		t.Fatal(r, err)
	}
	c := r.diag.Coverage
	if c == nil || c.Files["skipped"] != 1 || c.Imports != 2 || c.Calls != 1 || !c.Truncated || c.Gaps != 1 {
		t.Fatal(c)
	}
	b, _ := json.Marshal(c)
	if strings.Contains(string(b), "private") {
		t.Fatal(string(b))
	}
	if files, err := os.ReadDir(scratch); err != nil || len(files) != 0 {
		t.Fatal(files, err)
	}
}

func TestAnalysisOutcomes(t *testing.T) {
	for _, outcome := range []string{"complete", "partial", "incomplete", "timeout", "cancelled", "failed", "unknown", "/secret", ""} {
		data := `{"status":"finished","discovered_files":1,"progress":{"source_files_processed":1},"coverage":{"files":[{"status":"analyzed"}]}}`
		if outcome != "" {
			data = `{"outcome":"` + outcome + `",` + data[1:]
		}
		if outcome == "failed" {
			data = `{"status":"failed","outcome":"failed"}`
		}
		if outcome == "timeout" {
			data = strings.Replace(strings.Replace(data, "finished", "stopped", 1), `"progress":{`, `"progress":{"stop":{"reason":"deadline_exceeded","stage":"source"},`, 1)
		}
		path := t.TempDir() + "/analysis"
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		c := readCoverage(path)
		want := outcome
		if want == "/secret" {
			want = "unknown"
		}
		if c.Outcome != want || outcome == "timeout" && (c.StopReason != "deadline_exceeded" || c.StopStage != "source") {
			t.Fatal(c)
		}
		r := &unitResult{diag: diagnostic{Coverage: c}}
		v := judge(nil, &exportedCase{Status: "safe"}, r)
		tally := newTally(true)
		tally.record("case", "cat", false, false, false, r)
		a := tally.result()
		if (v.Outcome == outcomeTN) != (outcome == "complete" || outcome == "") || a.records[0].Outcome != v.Outcome || checkRecords(a, a.records) != nil {
			t.Fatal(outcome, v, a)
		}
	}
}

func TestStopAndProcessEvidence(t *testing.T) {
	skipWithoutShell(t)
	for _, tc := range []struct {
		detail, stdout string
		exit           int
		state, reason  string
	}{
		{`{"status":"stopped","outcome":"incomplete","discovered_files":0,"progress":{"source_files_processed":0,"stop":{"stage":"dataflow","reason":{"work_budget_exceeded":"project"}}},"coverage":{"files":[]}}`, `{"findings":[]}`, 2, analysisIncomplete, "work_budget_exceeded"},
		{`{"status":"failed","outcome":"failed"}`, "", 2, analysisError, ""},
		{`{"status":"legacy","outcome":"unknown"}`, `{"findings":[]}`, 0, analysisIncomplete, ""},
		{`{"status":"finished","outcome":"complete","discovered_files":0,"progress":{"source_files_processed":0},"coverage":{"files":[]}}`, `{"findings":[]}`, 2, analysisError, ""},
		{`{"status":"stopped","outcome":"cancelled","progress":{"stop":{"stage":"private","reason":"cancelled"}}}`, `{"findings":[]}`, 2, analysisIncomplete, "cancelled"},
	} {
		dir := t.TempDir()
		exe := writeScript(t, dir, "cli", fmt.Sprintf(`while [ "$1" != "--analysis-output" ]; do shift; done
echo '%s' > "$2"
echo '%s'
exit %d`, tc.detail, tc.stdout, tc.exit))
		r, err := analyzeWith(&lafkeAdapter{exe: exe, command: []string{"sast"}, scratch: dir}, unit{Dir: dir}, "", "", time.Second, true)
		if err != nil || r.diag.Exit == nil || *r.diag.Exit != tc.exit || r.analysisState() != tc.state || r.diag.Coverage.StopReason != tc.reason {
			t.Fatal(tc, r, err)
		}
		b, _ := json.Marshal(r.diag)
		if strings.Contains(string(b), "private") {
			t.Fatal(string(b))
		}
	}
}

func TestLegacyCannotEstablishCompletion(t *testing.T) {
	for _, outcome := range []string{"", "unknown"} {
		r := &unitResult{diag: diagnostic{Coverage: &sourceCoverage{Status: "legacy", Outcome: outcome}}}
		if v := judge(nil, &exportedCase{Status: "safe"}, r); v.Outcome != outcomeUnscored {
			t.Fatal(v)
		}
	}
}

func TestPartialUnitKeepsDetections(t *testing.T) {
	r := &unitResult{diag: diagnostic{Coverage: &sourceCoverage{Status: "partial", Outcome: "partial", Files: map[string]int{"analyzed": 10, "incomplete": 1}}}}
	tally := newTally(true)
	for i, want := range []string{outcomeTP, outcomeFN, outcomeFP, outcomeUnscored} {
		tally.record(want, "x", i < 2, i%2 == 0, false, r)
		if rec := tally.acc.records[i]; rec.Analysis != analysisIncomplete || rec.Outcome != want {
			t.Fatal(rec)
		}
	}
}
