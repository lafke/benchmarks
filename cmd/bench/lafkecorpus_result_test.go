package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestDiscrepanciesAreMachineReadableAndHoldNoCode(t *testing.T) {
	_, rep := runSpecs(t, []spec{
		{tcase{id: id(1), status: "vulnerable", pair: "p", framework: "django", split: "evaluation"}, flagged()},                                  // TP: not listed
		{tcase{id: id(2), status: "safe", pair: "p", framework: "django", split: "evaluation"}, clean()},                                          // TN: not listed
		{tcase{id: id(3), status: "vulnerable", pair: "q", parent: "", framework: "flask"}, &unitResult{findings: []finding{f(89, 9, "app.py")}}}, // FN, finding elsewhere
		{tcase{id: id(4), status: "safe", pair: "q", framework: "flask"}, flagged()},                                                              // FP
		{tcase{id: id(5), status: "safe", pair: "r"}, timeout()},                                                                                  // unscored
		{tcase{id: id(6), status: "unknown"}, flagged()},                                                                                          // observation
		{tcase{id: id(7), status: "unknown"}, clean()},                                                                                            // not listed
		{tcase{id: id(8), status: "vulnerable", pair: "r"}, &unitResult{failed: "lafke exited with status 3"}},                                    // FN, error
	})
	records := rep.discrepancies()
	var got []string
	for _, d := range records {
		got = append(got, d.Case[len(d.Case)-1:]+":"+d.Outcome)
	}
	want := "3:fn 4:fp 5:safe-unscored 6:unknown-flagged 8:fn"
	if strings.Join(got, " ") != want {
		t.Fatalf("got %v, want %s", got, want)
	}

	var buf bytes.Buffer
	if err := writeDiscrepancies(&buf, records); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 5 {
		t.Fatalf("%d lines", len(lines))
	}
	var fn map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &fn); err != nil {
		t.Fatal(err)
	}
	exp := fn["expected"].(map[string]any)
	if exp["status"] != "vulnerable" || exp["cwe"] != "CWE-89" || exp["framework"] != "flask" || exp["generation"] != "template" || exp["pair_id"] != "q" {
		t.Fatalf("expected: %v", exp)
	}
	loc := exp["locations"].([]any)[0].(map[string]any)
	if loc["file"] != "app.py" || loc["start_line"] != float64(3) {
		t.Fatalf("location: %v", loc)
	}
	found := fn["findings"].([]any)[0].(map[string]any)
	if found["match"] != matchOff || found["line_distance"] != float64(6) {
		t.Fatalf("finding: %v", found)
	}
	if a := fn["analysis"].(map[string]any); a["status"] != analysisOK {
		t.Fatalf("analysis: %v", a)
	}
	var failed map[string]any
	json.Unmarshal([]byte(lines[4]), &failed)
	if a := failed["analysis"].(map[string]any); a["status"] != analysisError || a["error"] != "lafke exited with status 3" {
		t.Fatalf("analysis: %v", a)
	}
	for _, l := range lines {
		for _, word := range []string{"holdout", "key", "content", "line1"} {
			if strings.Contains(l, word) {
				t.Errorf("%q appears in %s", word, l)
			}
		}
	}
}

func TestFailuresAreResultsForACorpusAndErrorsForTheRest(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the fake lafke is a shell script")
	}
	dir := t.TempDir()
	script := filepath.Join(dir, "lafke")
	// The behavior is chosen by the name of the directory lafke is given.
	body := `#!/bin/sh
case "$2" in
  *found) echo '{"findings":[{"id":"sast:py/sql-injection","title":"SQL injection (CWE-89)","location":{"file":"app.py","line":3}}]}' ;;
  *incomplete) echo '{"findings":[{"id":"sast:analysis-incomplete","location":{"file":"app.py","line":1}}]}'; exit 2 ;;
  *clean) echo '{"findings":[]}' ;;
  *garbage) echo 'not json' ;;
  *crash) echo boom >&2; exit 3 ;;
  *slow) sleep 5 ;;
esac
`
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	c := &corpus{Command: []string{"sast"}}
	for _, tt := range []struct {
		name       string
		tolerant   bool
		wantErr    bool
		findings   int
		incomplete int
		timedOut   bool
		failed     bool
	}{
		{"found", true, false, 1, 0, false, false},
		{"clean", true, false, 0, 0, false, false},
		{"incomplete", true, false, 0, 1, false, false},
		{"garbage", true, false, 0, 0, false, true},
		{"crash", true, false, 0, 0, false, true},
		{"slow", true, false, 0, 0, true, false},
		{"garbage", false, true, 0, 0, false, false},
		{"crash", false, true, 0, 0, false, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			target := filepath.Join(t.TempDir(), tt.name)
			if err := os.Mkdir(target, 0700); err != nil {
				t.Fatal(err)
			}
			r, err := analyze(script, c, unit{Name: tt.name, Dir: target}, 300*time.Millisecond, tt.tolerant)
			if (err != nil) != tt.wantErr {
				t.Fatalf("error %v, want error %v", err, tt.wantErr)
			}
			if err != nil {
				return
			}
			if len(r.findings) != tt.findings || r.incomplete != tt.incomplete || r.timedOut != tt.timedOut || (r.failed != "") != tt.failed {
				t.Fatalf("result %+v", r)
			}
		})
	}
}

func TestAResultNeverHoldsTheHoldoutKeyId(t *testing.T) {
	dir := writeExport(t, basic(), func(m map[string]any) {
		m["holdout"] = map[string]any{"key_id": "key-id-that-must-not-leak", "included": false}
		m["config"].(map[string]any)["holdout_key_id"] = "key-id-that-must-not-leak"
	})
	x, err := loadExport(dir)
	if err != nil {
		t.Fatal(err)
	}
	var units []unit
	for _, c := range x.Cases {
		units = append(units, unit{Name: c.ID, Meta: &corpusUnit{x, c}})
	}
	_, rep, err := (lafkeCorpusSuite{}).evaluate(&env{groups: testGroups()}, nil, units, map[string]*unitResult{})
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	b, _ := json.Marshal(rep)
	buf.Write(b)
	if err := writeDiscrepancies(&buf, rep.discrepancies()); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), "key-id-that-must-not-leak") {
		t.Fatalf("the key id is in the output: %s", buf.String())
	}
}
