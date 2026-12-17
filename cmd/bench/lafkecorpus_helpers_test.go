package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"testing"
)

// tcase describes one case of a synthetic tree export. Only what a test sets is written.
type tcase struct {
	id        string
	framework string
	status    string // vulnerable, safe or unknown
	cwe       string
	category  string // sql-injection by default
	split     string
	pair      string
	parent    string
	files     map[string]string
	file      string // the file of the expected location; the first file by default
	start     int
	end       int
}

func jsonl(t *testing.T, records []map[string]any) []byte {
	t.Helper()
	var out []byte
	for _, r := range records {
		b, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		out = append(append(out, b...), '\n')
	}
	return out
}

func writeFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

// writeExport writes a tree export the way the corpus tool does and returns its directory.
// mutate may change the manifest before it is written, to build a broken export.
func writeExport(t *testing.T, cases []tcase, mutate func(manifest map[string]any)) string {
	t.Helper()
	dir := t.TempDir()
	var index, expect []map[string]any
	var files []map[string]any
	status := map[string]int{}
	splits := map[string]int{}
	nfiles := 0
	for _, c := range cases {
		if c.framework == "" {
			c.framework = "flask"
		}
		if c.cwe == "" {
			c.cwe = "CWE-89"
		}
		if c.split == "" {
			c.split = "evaluation"
		}
		if c.category == "" {
			c.category = "sql-injection"
		}
		if c.files == nil {
			c.files = map[string]string{"app.py": "line1\nline2\nline3\nline4\nline5\n"}
		}
		names := make([]string, 0, len(c.files))
		for n := range c.files {
			names = append(names, n)
		}
		sort.Strings(names)
		if c.file == "" {
			c.file = names[0]
		}
		if c.start == 0 {
			c.start, c.end = 3, 3
		}
		for _, n := range names {
			b := []byte(c.files[n])
			writeFile(t, filepath.Join(dir, "cases", c.id, n), b)
			files = append(files, map[string]any{"path": "cases/" + c.id + "/" + n, "sha256": sum(b), "bytes": len(b)})
			nfiles++
		}
		index = append(index, map[string]any{
			"id": c.id, "language": "python", "language_version": "3.10", "framework": c.framework,
			"entrypoints": []any{}, "files": names,
		})
		var parent, pair any
		if c.parent != "" {
			parent = c.parent
		}
		if c.pair != "" {
			pair = c.pair
		}
		expect = append(expect, map[string]any{
			"id": c.id, "cwe": c.cwe, "category": c.category, "status": c.status,
			"expected_locations": []string{"sink"},
			"locations":          []any{map[string]any{"id": "sink", "role": "sink", "file": c.file, "start_line": c.start, "end_line": c.end}},
			"label_basis":        "construction", "pair_id": pair, "parent_id": parent, "split": c.split, "review_status": "unreviewed",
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
	manifest := map[string]any{
		"manifest_version": 1, "kind": "export", "format": "tree",
		"corpus_version": "0.1.0", "schema_version": 1, "generator_version": "0.1.0", "template_version": 1,
		"source_revision": map[string]any{"git": "3e776a4f870bf01d41dc357ab9b44f4ab0c71525", "dirty": false},
		"config":          map[string]any{"seed": 0, "limit": 2, "holdout_ratio": 0.0},
		"config_hash":     "7b0c48bbdd910f22c522e1a5e59fea66ae3277693e47346aba54437cb5e40662",
		"seed":            0,
		"holdout":         map[string]any{"key_id": nil, "included": false},
		"splits":          splits,
		"counts":          map[string]any{"cases": len(cases), "files": nfiles, "by_status": status},
		"licenses":        map[string]any{"Apache-2.0": len(cases)},
		"files":           files,
		"notes":           []string{},
	}
	if mutate != nil {
		mutate(manifest)
	}
	b, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "manifest.json"), append(b, '\n'))
	return dir
}

// basic is a pair with a derived case of each, and an unknown case.
func basic() []tcase {
	return []tcase{
		{id: "c-00000000000000000001", status: "vulnerable", pair: "p-1"},
		{id: "c-00000000000000000002", status: "safe", pair: "p-1"},
		{id: "c-00000000000000000003", status: "vulnerable", pair: "p-1", parent: "c-00000000000000000001"},
		{id: "c-00000000000000000004", status: "safe", pair: "p-1", parent: "c-00000000000000000002"},
		{id: "c-00000000000000000005", status: "unknown"},
	}
}
