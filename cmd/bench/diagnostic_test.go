package main

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestLafkeDiagnostics(t *testing.T) {
	skipWithoutShell(t)
	dir := t.TempDir()
	for want, body := range map[string]string{"empty_stdout": "exit 0", "invalid_json": "echo '{'", "invalid_report": "echo '{}'", "execution_failed": "exit 3", "incomplete": `echo '{"findings":[{"id":"sast:analysis-incomplete"}]}'; exit 2`, "timeout": "sleep 3"} {
		exe := writeScript(t, dir, want, "echo 'token=private /home/a permission denied' >&2\n"+body)
		r, err := analyze(exe, &corpus{}, unit{Dir: dir}, 500*time.Millisecond, true)
		if err != nil || r.diag.Kind != want || r.diag.Exit == nil || r.diag.Stderr != "permission denied" {
			t.Fatalf("%s: %+v %v", want, r, err)
		}
		b, _ := json.Marshal(r.diag)
		if strings.Contains(string(b), "private") || strings.Contains(string(b), "/home") {
			t.Fatal(string(b))
		}
	}
}

func TestEngineFailureKeepsOutputState(t *testing.T) {
	skipWithoutShell(t)
	dir := t.TempDir()
	exe := writeScript(t, dir, "failure", "echo 'lafke: engine failed: exit status 9 /private' >&2; exit 2")
	r, err := analyze(exe, &corpus{}, unit{Dir: dir}, time.Second, true)
	if err != nil || r.diag.Kind != "empty_stdout" || r.diag.Stderr != "engine failed" || *r.diag.Exit != 2 {
		t.Fatal(r, err)
	}
	status := "engine: /home/private/lafke-engine (start engine: /home/private/a: permission denied)\ninstalled in /home/a private/engine:"
	if strings.Contains(publicStatus(status), "private") || strings.Contains(parseToolInfo("lafke", "dev", status).Engine, "private") {
		t.Fatal("status leaked paths")
	}
}
