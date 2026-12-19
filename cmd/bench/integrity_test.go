package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSidecarIntegrity(t *testing.T) {
	for _, kind := range []string{"truncated", "label", "analysis", "escape", "link"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			storeRun(t, dir, "result", twoCases(nil))
			s, err := loadRun(dir)
			if err != nil {
				t.Fatal(err)
			}
			c := &s.Corpora[0]
			path := filepath.Join(dir, c.Report.CasesFile)
			rows, err := readCasesFile(path)
			if err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "truncated":
				rows = rows[:1]
			case "label":
				rows[0].Status = "safe"
			case "analysis":
				rows[0].Analysis = "bogus"
			case "escape", "link":
				outside := filepath.Join(t.TempDir(), "cases.jsonl")
				if err := writeCasesFile(outside, rows); err != nil {
					t.Fatal(err)
				}
				c.Report.CasesFile, err = filepath.Rel(dir, outside)
				if err != nil {
					t.Fatal(err)
				}
				if kind == "link" {
					c.Report.CasesFile = "link"
					if err := os.Symlink(outside, filepath.Join(dir, "link")); err != nil {
						t.Skip(err)
					}
				}
			}
			if err := writeCasesFile(path, rows); err != nil {
				t.Fatal(err)
			}
			rep, err := regress(s, s, defaultThresholds())
			if err == nil && rep.exitCode() != exitUnusable {
				t.Fatal("accepted invalid case evidence")
			}
		})
	}
}

func TestOffsettingFalsePositives(t *testing.T) {
	a := []caseRecord{rec("x", "safe", outcomeTN, nil), rec("y", "safe", outcomeFP, nil)}
	b := []caseRecord{rec("x", "safe", outcomeFP, nil), rec("y", "safe", outcomeTN, nil)}
	r := regressCases("same", a, b)
	r.judge(defaultThresholds())
	if len(r.NewFP) != 1 || len(r.FixedFP) != 1 || len(r.Violations) == 0 {
		t.Fatal(r)
	}
}

func TestDuplicateSuite(t *testing.T) {
	dir := t.TempDir()
	storeRun(t, dir, "first", twoCases(nil))
	storeRun(t, dir, "second", twoCases(nil))
	if _, err := loadRun(dir); err == nil {
		t.Fatal("duplicate suite silently overwrites verdicts")
	}
}
