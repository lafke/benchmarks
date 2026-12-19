package main

import (
	"encoding/json"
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
