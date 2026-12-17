package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// A fake lafke records everything a tool could read about a case: its arguments, its environment,
// its working directory, and the names and content of every file in the directory it is given.
const fakeTool = `#!/bin/sh
{
  echo "ARGV: $*"
  env
  echo "PWD: $(pwd)"
  for a in "$@"; do
    if [ -d "$a" ]; then
      echo "DIR: $a"
      find "$a" | sort
      find "$a" -type f -exec cat {} +
    fi
  done
} >> "$FAKE_DUMP"
echo '{"tool":"fake","findings":[]}'
`

func TestNoLabelReachesTheTool(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the fake tool is a shell script")
	}
	const canary = "7f3c"
	cases := []tcase{
		{id: "c-00000000000000000001", status: "vulnerable", cwe: "CWE-4242", category: "canary-category-" + canary, pair: "p-canary-" + canary},
		{id: "c-00000000000000000002", status: "safe", cwe: "CWE-4242", category: "canary-category-" + canary, pair: "p-canary-" + canary},
		{id: "c-00000000000000000003", status: "vulnerable", cwe: "CWE-4242", category: "canary-category-" + canary, pair: "p-canary-" + canary, parent: "c-00000000000000000001",
			files: map[string]string{"app.py": "line1\nline2\nline3\n", "util.py": "x = 1\n"}, file: "app.py"},
		{id: "c-00000000000000000004", status: "unknown", cwe: "CWE-4242", category: "canary-category-" + canary},
	}
	treeDir := writeExport(t, cases, nil)
	x, err := loadExport(treeDir)
	if err != nil {
		t.Fatal(err)
	}
	metaDir := metaFor(t, x, func(r []map[string]any, m map[string]any) {
		for _, rec := range r {
			rec["data_flow"], rec["control_flow"] = "canary-flow-"+canary, "canary-control-"+canary
			rec["hard_negative_category"], rec["unknown_reason"] = "canary-technique-"+canary, "canary-reason-"+canary
			rec["scenario_family"], rec["project_structure"] = "canary-family-"+canary, "canary-layout-"+canary
			rec["label_detail"], rec["split_group"] = "canary-detail-"+canary, "g-canary-"+canary
		}
	})

	dir := t.TempDir()
	tool := filepath.Join(dir, "lafke")
	if err := os.WriteFile(tool, []byte(fakeTool), 0o755); err != nil {
		t.Fatal(err)
	}
	dump := filepath.Join(dir, "dump.txt")
	t.Setenv("FAKE_DUMP", dump)

	e := &env{cache: filepath.Join(dir, "cache")}
	c := &corpus{Name: "canary-corpus-" + canary, Kind: kindLafkeCorpus, Command: []string{"sast"}, Pin: pinFor(t, treeDir)}
	units, opened, err := e.openCorpus(c, treeDir, metaDir)
	if err != nil {
		t.Fatal(err)
	}
	if opened.Cases[0].Meta == nil {
		t.Fatal("the metadata was not joined: the test would prove nothing")
	}
	for _, u := range units {
		if _, err := analyze(tool, c, u, time.Minute, true); err != nil {
			t.Fatal(err)
		}
	}
	b, err := os.ReadFile(dump)
	if err != nil {
		t.Fatal(err)
	}
	seen := string(b)
	// The tool is given the files it analyzes, and is told where they are.
	for _, want := range []string{"ARGV: sast ", "line1", "x = 1", "c-00000000000000000003", "--format json"} {
		if !strings.Contains(seen, want) {
			t.Errorf("the tool was not given %q: the test would prove nothing", want)
		}
	}
	// It is not given what the case is: neither the label, the weakness, the pair, the technique,
	// nor the name of the corpus entry, which says what the suite is for.
	for _, secret := range []string{canary, "CWE-4242", "vulnerable", "unknown", "-reason-", "manifest.json", "expectations", "index.jsonl", "eval-metadata"} {
		if strings.Contains(seen, secret) {
			i := strings.Index(seen, secret)
			t.Errorf("%q reached the tool: ...%s...", secret, seen[max(0, i-60):min(len(seen), i+60)])
		}
	}
}

func TestStagedFilesAreExactlyTheFilesOfTheIndex(t *testing.T) {
	treeDir := writeExport(t, basic(), nil)
	e := &env{cache: t.TempDir()}
	c := &corpus{Name: "lc", Kind: kindLafkeCorpus, Pin: pinFor(t, treeDir)}
	units, x, err := e.openCorpus(c, treeDir, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := x.verifyStaged(units); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(units[0].Dir, "expectations.jsonl"), []byte("{}\n"))
	if err := x.verifyStaged(units); err == nil || !strings.Contains(err.Error(), "expectations.jsonl") {
		t.Fatalf("an extra file was not found: %v", err)
	}
	os.Remove(filepath.Join(units[0].Dir, "expectations.jsonl"))
	os.Remove(filepath.Join(units[1].Dir, "app.py"))
	if err := x.verifyStaged(units); err == nil || !strings.Contains(err.Error(), "app.py") {
		t.Fatalf("a missing file was not found: %v", err)
	}
}

func TestAPathThatNamesTheLabelIsRefused(t *testing.T) {
	for _, tt := range []struct {
		name  string
		files map[string]string
		cwe   string
		want  string
	}{
		{"a neutral path", map[string]string{"app.py": "x\n"}, "CWE-89", ""},
		{"the status", map[string]string{"vulnerable_app.py": "x\n"}, "CWE-89", "vulnerable"},
		{"the status in a directory", map[string]string{"safe/app.py": "x\n"}, "CWE-89", "safe"},
		{"the weakness", map[string]string{"cwe-89.py": "x\n"}, "CWE-89", "cwe"},
		{"the category", map[string]string{"sql-injection.py": "x\n"}, "CWE-89", "sql-injection"},
		{"a word that only contains a status", map[string]string{"unsafe_utils.py": "x\n"}, "CWE-89", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := &exportedCase{ID: "c-1", Status: "vulnerable", CWE: tt.cwe, Category: "sql-injection"}
			for name := range tt.files {
				c.Files = append(c.Files, name)
			}
			err := c.checkPathsAreNeutral()
			if tt.want == "" && err != nil {
				t.Fatal(err)
			}
			if tt.want != "" && (err == nil || !strings.Contains(err.Error(), tt.want)) {
				t.Fatalf("got %v, want an error naming %q", err, tt.want)
			}
		})
	}
}
