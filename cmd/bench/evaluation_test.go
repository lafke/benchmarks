package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEvaluationBoundary(t *testing.T) {
	current := sameConditions()
	current["scoring"] = "analysis-state-aware/2/tolerance=0"
	a := runWith(t, "2026-01-01T00:00:00Z", toolInfo{Name: "lafke"}, current)
	for _, scheme := range []string{"", "analysis-state-aware/1/tolerance=0", current["scoring"]} {
		other := sameConditions()
		if scheme == "" {
			delete(other, "scoring")
		} else {
			other["scoring"] = scheme
		}
		b := runWith(t, "2026-01-02T00:00:00Z", toolInfo{Name: "lafke"}, other)
		for _, pair := range [][2]stored{{a, b}, {b, a}} {
			r, err := regress(pair[0], pair[1], defaultThresholds())
			if err != nil {
				t.Fatal(err)
			}
			if scheme == current["scoring"] {
				if r.exitCode() != exitPass {
					t.Fatal(r.markdown())
				}
				continue
			}
			if r.exitCode() != exitUnusable || len(r.Corpora[0].Violations) != 0 || r.Corpora[0].Compared != 0 {
				t.Fatalf("scheme %q: %s", scheme, r.markdown())
			}
			if !strings.Contains(compareMarkdown(pair[0], pair[1]), "Not compared") {
				t.Fatal("comparison omitted scheme mismatch")
			}
			if len(comparableAcrossTools(pair[0].Corpora[0].conditions(), pair[1].Corpora[0].conditions())) == 0 {
				t.Fatalf("scheme %q: %s", scheme, r.markdown())
			}
		}
	}
}

func TestScoringMetadata(t *testing.T) {
	run := &runInfo{Scoring: scoringInfo{Scheme: scoringScheme}}
	c := corpusResult{Conditions: conditionsOf(&corpus{}, nil, *run)}
	r := result{Schema: resultSchema, Run: run, Corpora: []corpusResult{c}}
	if c.Conditions["scoring"] != "analysis-state-aware/2/tolerance=0" || checkResultSchema("current", r) != nil {
		t.Fatal(c.Conditions)
	}
	for _, bad := range []string{"", "analysis-state-aware/1/tolerance=0", "analysis-state-aware/2/tolerance=1"} {
		c.Conditions["scoring"] = bad
		if checkResultSchema("inconsistent", r) == nil {
			t.Fatal(bad)
		}
	}
	r.Run = nil
	if checkResultSchema("missing run", r) == nil {
		t.Fatal("accepted missing scoring metadata")
	}
	c.Conditions["scoring"] = "analysis-state-aware/1/tolerance=0"
	if err := checkResultSchema("older", r); err != nil {
		t.Fatal(err)
	}
}

func TestCurrentScoringStillDetectsRegression(t *testing.T) {
	makeRun := func(miss bool) stored {
		dir := t.TempDir()
		specs := twoCases(nil)
		if miss {
			specs[0].res = clean()
		}
		storeRun(t, dir, "2026-01-01T00:00:00Z", specs)
		s, err := loadRun(dir)
		if err != nil {
			t.Fatal(err)
		}
		s.Run = &runInfo{Scoring: scoringInfo{Scheme: scoringScheme}}
		s.Corpora[0].Conditions = conditionsOf(&corpus{}, nil, *s.Run)
		return s
	}
	report, err := regress(makeRun(false), makeRun(true), defaultThresholds())
	if err != nil || report.exitCode() != exitRegression || len(report.Corpora[0].NewFN) != 1 {
		t.Fatal(report, err)
	}
}

func TestTransitionDoesNotCompareAsOriginalScoring(t *testing.T) {
	load := func(engineInfo string) stored {
		s := runWith(t, "2026-01-01T00:00:00Z", toolInfo{Name: "lafke", EngineInfo: engineInfo}, sameConditions())
		s.Run.Scoring.Scheme = "analysis-state-aware/1"
		raw, err := json.Marshal(s.result)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(filepath.Join(s.Path, "2026-01-01T00:00:00Z.json"), raw, 0600); err != nil {
			t.Fatal(err)
		}
		run, err := loadRun(s.Path)
		if err != nil {
			t.Fatal(err)
		}
		return run
	}
	original, transition := load(""), load("reported")
	report, err := regress(original, transition, defaultThresholds())
	if err != nil || report.exitCode() != exitUnusable {
		t.Fatal(report, err)
	}
}
