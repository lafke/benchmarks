package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

type iacCase struct {
	id, rule, format, cwe, status, split string
	file, content                        string
	line                                 int // the setting of a vulnerable case
}

// writeIaCExport writes the tree export that `corpus iac export` writes.
func writeIaCExport(t *testing.T, cases []iacCase, mutate func(m map[string]any)) string {
	t.Helper()
	dir := t.TempDir()
	var index, expect []map[string]any
	var files []map[string]any
	status, splits := map[string]int{}, map[string]int{}
	for _, c := range cases {
		if c.split == "" {
			c.split = "evaluation"
		}
		b := []byte(c.content)
		writeFile(t, filepath.Join(dir, "cases", c.id, c.file), b)
		files = append(files, map[string]any{"path": "cases/" + c.id + "/" + c.file, "sha256": sum(b), "bytes": len(b)})
		index = append(index, map[string]any{"id": c.id, "format": c.format, "files": []string{c.file}})
		var locs []any
		var expected []string
		switch c.status {
		case "vulnerable":
			locs = []any{map[string]any{"id": "setting", "role": "setting", "file": c.file, "start_line": c.line, "end_line": c.line}}
			expected = []string{"setting"}
		case "safe":
			locs = []any{map[string]any{"id": "scope-0", "role": "scope", "file": c.file, "start_line": 1, "end_line": strings.Count(c.content, "\n") + 1}}
			expected = []string{"scope-0"}
		}
		if locs == nil {
			locs, expected = []any{}, []string{}
		}
		hash := iacContentHash(c.rule, []string{sum(b)})
		expect = append(expect, map[string]any{
			"id": c.id, "rule": c.rule, "format": c.format, "cwe": c.cwe, "status": c.status,
			"expected_locations": expected, "locations": locs, "label_basis": "construction", "pair_id": nil,
			"split": c.split, "review_status": "unreviewed", "content_hash": hash,
		})
		status[c.status]++
		splits[c.split]++
	}
	idx, exp := jsonl(t, index), jsonl(t, expect)
	writeFile(t, filepath.Join(dir, "index.jsonl"), idx)
	writeFile(t, filepath.Join(dir, "expectations.jsonl"), exp)
	files = append(files,
		map[string]any{"path": "index.jsonl", "sha256": sum(idx), "bytes": len(idx), "cases": len(cases)},
		map[string]any{"path": "expectations.jsonl", "sha256": sum(exp), "bytes": len(exp), "cases": len(cases)})
	sort.Slice(files, func(i, j int) bool { return files[i]["path"].(string) < files[j]["path"].(string) })
	var list []exportFile
	for _, f := range files {
		list = append(list, exportFile{Path: f["path"].(string), SHA256: f["sha256"].(string), Bytes: int64(f["bytes"].(int))})
	}
	manifest := map[string]any{
		"kind": "iac-export", "format": "tree", "schema_version": 1, "iac_version": 1, "corpus_version": "0.1.0",
		"license": "Apache-2.0", "counts": map[string]any{"cases": len(cases), "files": len(cases), "by_status": status},
		"splits": splits, "files": files, "files_digest": filesDigest(list),
	}
	if mutate != nil {
		mutate(manifest)
	}
	b, _ := json.MarshalIndent(manifest, "", "  ")
	writeFile(t, filepath.Join(dir, "manifest.json"), b)
	return dir
}

func iacBasic() []iacCase {
	return []iacCase{
		{id: "iac-00000000000000a1", rule: "dockerfile-root-user", format: "dockerfile", cwe: "CWE-250", status: "vulnerable", file: "Dockerfile", content: "FROM x\nUSER root\nCMD y\n", line: 2},
		{id: "iac-00000000000000a2", rule: "dockerfile-root-user", format: "dockerfile", cwe: "CWE-250", status: "safe", file: "Dockerfile", content: "FROM x\nUSER app\nCMD y\n"},
		{id: "iac-00000000000000a3", rule: "compose-open-database", format: "compose", cwe: "CWE-306", status: "unknown", file: "compose.yaml", content: "services: {}\n"},
	}
}

func TestLoadIaCExport(t *testing.T) {
	x, err := loadExport(writeIaCExport(t, iacBasic(), nil))
	if err != nil {
		t.Fatal(err)
	}
	if !x.IaC || len(x.Cases) != 3 {
		t.Fatalf("iac %v, %d cases", x.IaC, len(x.Cases))
	}
	v, s, u := x.Cases[0], x.Cases[1], x.Cases[2]
	if v.Language != "iac" || v.Framework != "dockerfile" || v.Category != "dockerfile-root-user" || v.CWE != "CWE-250" {
		t.Fatalf("case %+v", v)
	}
	if len(v.Expected) != 1 || v.Expected[0].StartLine != 2 || len(s.Expected) != 1 || s.Expected[0].EndLine != 4 {
		t.Fatalf("expected locations %+v %+v", v.Expected, s.Expected)
	}
	if u.Status != "unknown" || len(u.Expected) != 0 {
		t.Fatalf("unknown case %+v", u)
	}
	if x.FilesDigest == "" || x.Manifest.CorpusVersion != "0.1.0" {
		t.Fatalf("digest %q", x.FilesDigest)
	}
}

func TestLoadIaCExportRefusesWhatIsBroken(t *testing.T) {
	for _, tt := range []struct {
		name   string
		mutate func(m map[string]any)
		want   string
	}{
		{"another iac version", func(m map[string]any) { m["iac_version"] = 2 }, "iac_version"},
		{"another schema version", func(m map[string]any) { m["schema_version"] = 2 }, "schema_version"},
		{"not a tree", func(m map[string]any) { m["format"] = "jsonl" }, "tree export"},
		{"a digest that is not the files'", func(m map[string]any) { m["files_digest"] = strings.Repeat("a", 64) }, "files_digest"},
		{"a count that differs", func(m map[string]any) { m["counts"] = map[string]any{"cases": 9} }, "counts.cases"},
		{"a split that differs", func(m map[string]any) { m["splits"] = map[string]any{"evaluation": 1} }, "splits"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := loadExport(writeIaCExport(t, iacBasic(), tt.mutate))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("got %v, want an error about %q", err, tt.want)
			}
		})
	}
	t.Run("holdout", func(t *testing.T) {
		cases := iacBasic()
		cases[0].split = "holdout"
		if _, err := loadExport(writeIaCExport(t, cases, nil)); err == nil || !strings.Contains(err.Error(), "holdout") {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("a content hash that is not the case's", func(t *testing.T) {
		dir := writeIaCExport(t, iacBasic(), nil)
		p := filepath.Join(dir, "cases", "iac-00000000000000a1", "Dockerfile")
		if err := os.WriteFile(p, []byte("FROM x\nUSER root\nCMD z\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := loadExport(dir); err == nil {
			t.Fatal("a changed file was accepted")
		}
	})
	t.Run("a source id in an iac export", func(t *testing.T) {
		cases := iacBasic()
		cases[0].id = "c-00000000000000000001"
		if _, err := loadExport(writeIaCExport(t, cases, nil)); err == nil || !strings.Contains(err.Error(), "invalid") {
			t.Fatalf("got %v", err)
		}
	})
}

func TestIaCCasesAreScoredLikeTheOthers(t *testing.T) {
	x, err := loadExport(writeIaCExport(t, iacBasic(), nil))
	if err != nil {
		t.Fatal(err)
	}
	fd := finding{ID: "sast:iac/docker-root", CWEs: []int{250}, File: "Dockerfile", Line: 2}
	v := judge(testGroups(), x.Cases[0], &unitResult{findings: []finding{fd}})
	if v.Outcome != outcomeTP {
		t.Fatalf("vulnerable case: %s", v.Outcome)
	}
	// A safe case expects the weakness nowhere in its files: a finding on any line is a FP.
	v = judge(testGroups(), x.Cases[1], &unitResult{findings: []finding{fd}})
	if v.Outcome != outcomeFP {
		t.Fatalf("safe case: %s", v.Outcome)
	}
	v = judge(testGroups(), x.Cases[2], &unitResult{})
	if v.Outcome != outcomeUnknown {
		t.Fatalf("unknown case: %s", v.Outcome)
	}
}

func TestIaCPinNeedsNoSeedOrConfiguration(t *testing.T) {
	dir := writeIaCExport(t, iacBasic(), nil)
	x, err := loadExport(dir)
	if err != nil {
		t.Fatal(err)
	}
	p := pinOf(x, "iac")
	if p.Seed != nil || p.ConfigHash != "" || p.FilesDigest != x.FilesDigest || p.Cases != 3 {
		t.Fatalf("pin %+v", p)
	}
	if err := p.validateFor(kindLafkeCorpusIaC); err != nil {
		t.Fatal(err)
	}
	if err := x.checkPin(p); err != nil {
		t.Fatal(err)
	}
	p.FilesDigest = strings.Repeat("0", 64)
	if err := x.checkPin(p); err == nil || !strings.Contains(err.Error(), "files_digest") {
		t.Fatalf("got %v", err)
	}
	if err := (&corpusPin{Suite: "default", ConfigHash: strings.Repeat("a", 64), FilesDigest: strings.Repeat("a", 64), Cases: 1, CorpusVersion: "0.1.0"}).validateFor(kindLafkeCorpusIaC); err == nil {
		t.Fatal("an iac pin with a source suite was accepted")
	}
}

// BENCH_CORPUS_IAC names an export written by `corpus iac export`.
func TestARealIaCExportLoads(t *testing.T) {
	dir := os.Getenv("BENCH_CORPUS_IAC")
	if dir == "" {
		t.Skip("BENCH_CORPUS_IAC is not set")
	}
	x, err := loadExport(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !x.IaC || len(x.Cases) == 0 {
		t.Fatalf("iac %v, %d cases", x.IaC, len(x.Cases))
	}
}
