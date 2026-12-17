package main

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
)

func skipWithoutShell(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the fake tools are shell scripts")
	}
}

func writeScript(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestAToolIsGivenNothingButTheFilesTheirLocationAndTheLanguage(t *testing.T) {
	typ := reflect.TypeOf(toolInput{})
	var fields []string
	for i := 0; i < typ.NumField(); i++ {
		fields = append(fields, typ.Field(i).Name)
	}
	if strings.Join(fields, ",") != "Dir,Prefix,Language" {
		t.Fatalf("a tool input holds %v: every field is something the tool can read", fields)
	}
}

const semgrepOutput = `{"version":"1.0","results":[
 {"check_id":"rules.python.sqli","path":"app.py","start":{"line":3,"col":1},"end":{"line":4,"col":9},
  "extra":{"message":"sql","metadata":{"cwe":["CWE-89: Improper Neutralization of Special Elements used in an SQL Command"]}}},
 {"check_id":"rules.python.hash","path":"./lib/util.py","start":{"line":9},"end":{"line":9},
  "extra":{"message":"weak","metadata":{"cwe":"CWE-328: Use of Weak Hash"}}},
 {"check_id":"rules.python.nocwe","path":"app.py","start":{"line":1},"end":{"line":1},"extra":{"message":"x","metadata":{}}}
],"errors":[{"code":3,"level":"warn","type":["PartialParsing",[]],"message":"x","path":"app.py"},{"code":2,"level":"error","type":"Syntax error","path":"bad.py"}],"paths":{"scanned":["app.py"]}}`

func TestParseSemgrep(t *testing.T) {
	fs, incomplete, err := parseSemgrep([]byte(semgrepOutput), "cases/c-1")
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 3 || incomplete != 2 {
		t.Fatalf("%d findings, %d incomplete: %+v", len(fs), incomplete, fs)
	}
	if fs[0].File != "cases/c-1/app.py" || fs[0].Line != 3 || !reflect.DeepEqual(fs[0].CWEs, []int{89}) || fs[0].ID != "rules.python.sqli" {
		t.Fatalf("finding 0: %+v", fs[0])
	}
	if fs[1].File != "cases/c-1/lib/util.py" || !reflect.DeepEqual(fs[1].CWEs, []int{328}) {
		t.Fatalf("finding 1: %+v", fs[1])
	}
	if len(fs[2].CWEs) != 0 {
		t.Fatalf("finding 2: %+v", fs[2])
	}
	if _, _, err := parseSemgrep([]byte("not json"), ""); err == nil {
		t.Fatal("a report that is not JSON was read")
	}
	if _, _, err := parseSemgrep([]byte(`{"errors":[]}`), ""); err == nil {
		t.Fatal("a report without results was read as a clean analysis")
	}
}

const sarifOutput = `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"CodeQL","rules":[
  {"id":"py/sql-injection","properties":{"tags":["security","external/cwe/cwe-089","external/cwe/cwe-090"]}},
  {"id":"py/other","properties":{"tags":["maintainability"]}}]}},
 "results":[
  {"ruleId":"py/sql-injection","message":{"text":"x"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"app.py"},"region":{"startLine":7}}}],
   "codeFlows":[{"threadFlows":[{"locations":[{"location":{"physicalLocation":{"artifactLocation":{"uri":"app.py"},"region":{"startLine":2}}}}]}]}]},
  {"ruleId":"py/other","message":{"text":"y"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"file:///work/case/lib/u.py"},"region":{"startLine":1}}}]}
 ],
 "invocations":[{"toolExecutionNotifications":[{"level":"error","message":{"text":"extraction failed"}},{"level":"note","message":{"text":"ok"}}]}]}]}`

func TestParseSARIF(t *testing.T) {
	fs, incomplete, err := parseSARIF([]byte(sarifOutput), "/work/case", "p")
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 2 || incomplete != 1 {
		t.Fatalf("%d findings, %d incomplete", len(fs), incomplete)
	}
	if fs[0].File != "p/app.py" || fs[0].Line != 7 || !reflect.DeepEqual(fs[0].CWEs, []int{89, 90}) || len(fs[0].Trace) != 1 || fs[0].Trace[0].Line != 2 {
		t.Fatalf("finding 0: %+v", fs[0])
	}
	if fs[1].File != "p/lib/u.py" || len(fs[1].CWEs) != 0 {
		t.Fatalf("finding 1: %+v", fs[1])
	}
	if _, _, err := parseSARIF([]byte(`{"runs":[]}`), "", ""); err == nil {
		t.Fatal("a SARIF file without a run was read as a clean analysis")
	}
}

func TestWhatEachToolReads(t *testing.T) {
	sg, cq := &semgrepAdapter{}, &codeqlAdapter{}
	for _, l := range corpusLanguages {
		if r := sg.Supports(l); r != "" {
			t.Errorf("semgrep: %s: %s", l, r)
		}
	}
	for _, l := range []string{"python", "typescript", "tsx", "javascript", "go", "java", "csharp", "ruby"} {
		if r := cq.Supports(l); r != "" {
			t.Errorf("codeql: %s: %s", l, r)
		}
	}
	// Kotlin is analyzed by CodeQL only from a build. The adapter creates databases with build mode
	// none for java-kotlin, which skips Kotlin with a warning, so a Kotlin case would come back with
	// no findings and look like a finished analysis. It is not analyzed: it is unsupported.
	if r := cq.Supports("kotlin"); !strings.Contains(r, "build") {
		t.Errorf("codeql claims to read kotlin without a build: %q", r)
	}
	for _, l := range []string{"php", "iac", ""} {
		if cq.Supports(l) == "" {
			t.Errorf("codeql does not read %q, and says it does", l)
		}
	}
	if (&lafkeAdapter{}).Supports("php") != "" {
		t.Error("lafke is asked about its own languages by the engine, not here")
	}
}

func TestAnalyzeWithAFakeSemgrep(t *testing.T) {
	skipWithoutShell(t)
	dir := t.TempDir()
	dump := filepath.Join(dir, "dump")
	t.Setenv("FAKE_DUMP", dump)
	exe := writeScript(t, dir, "semgrep", `
echo "PWD: $(pwd)" >> "$FAKE_DUMP"; echo "ARGV: $*" >> "$FAKE_DUMP"; env >> "$FAKE_DUMP"
case "$1" in --version) echo 1.99.0; exit 0;; esac
cat <<'JSON'
`+semgrepOutput+`
JSON
`)
	a := &semgrepAdapter{exe: exe, configs: []string{"/rules/python", "/rules/generic"}}
	if v, err := a.Version(); err != nil || v != "1.99.0" {
		t.Fatalf("version %q, %v", v, err)
	}
	src := t.TempDir()
	res, err := analyzeWith(a, unit{Name: "c-1", Dir: src, Meta: nil}, "python", "pre", time.Minute, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.findings) != 3 || res.incomplete != 2 || res.findings[0].File != "pre/app.py" {
		t.Fatalf("result %+v", res)
	}
	if res.wall <= 0 {
		t.Fatalf("no time was recorded: %+v", res)
	}
	b, _ := os.ReadFile(dump)
	seen := string(b)
	for _, want := range []string{"--json", "--metrics=off", "--config /rules/python", "--config /rules/generic", "PWD: " + src} {
		if !strings.Contains(seen, want) {
			t.Errorf("the command line has no %q:\n%s", want, seen)
		}
	}
	if !strings.Contains(seen, "SEMGREP_SEND_METRICS=off") {
		t.Errorf("metrics are not turned off:\n%s", seen)
	}
}

func TestAToolThatCannotReadTheLanguageIsNotRun(t *testing.T) {
	skipWithoutShell(t)
	dir := t.TempDir()
	ran := filepath.Join(dir, "ran")
	exe := writeScript(t, dir, "codeql", `touch `+ran+`; echo '{}'`)
	a := &codeqlAdapter{exe: exe}
	res, err := analyzeWith(a, unit{Name: "c-1", Dir: dir}, "php", "", time.Minute, true)
	if err != nil {
		t.Fatal(err)
	}
	if res.unsupported == "" || len(res.findings) != 0 || res.failed != "" || res.timedOut {
		t.Fatalf("result %+v", res)
	}
	if _, err := os.Stat(ran); err == nil {
		t.Fatal("the tool was run on a language it does not read")
	}
	// Not being able to read a case is also an error where a failure would stop the run.
	if _, err := analyzeWith(a, unit{Name: "c-1", Dir: dir}, "php", "", time.Minute, false); err != nil {
		t.Fatalf("an unsupported case stopped the run: %v", err)
	}
}

func TestAnalyzeWithAFakeCodeQL(t *testing.T) {
	skipWithoutShell(t)
	dir := t.TempDir()
	dump := filepath.Join(dir, "dump")
	t.Setenv("FAKE_DUMP", dump)
	sarif := filepath.Join(dir, "fixed.sarif")
	os.WriteFile(sarif, []byte(sarifOutput), 0o644)
	exe := writeScript(t, dir, "codeql", `
echo "ARGV: $*" >> "$FAKE_DUMP"
case "$1 $2" in
  "version "*|"--version "*) echo "CodeQL command-line toolchain release 2.99.0."; exit 0;;
  "database create") mkdir -p "$3"; exit 0;;
  "database analyze")
    for a in "$@"; do case "$a" in --output=*) cp `+sarif+` "${a#--output=}";; esac; done; exit 0;;
esac
exit 9
`)
	a := &codeqlAdapter{exe: exe}
	src := t.TempDir()
	res, err := analyzeWith(a, unit{Name: "c-1", Dir: src}, "typescript", "p", time.Minute, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.findings) != 2 || res.findings[0].ID != "py/sql-injection" {
		t.Fatalf("result %+v", res)
	}
	b, _ := os.ReadFile(dump)
	seen := string(b)
	for _, want := range []string{"database create", "--language=javascript-typescript", "--source-root=" + src, "database analyze", "--format=sarif-latest", "codeql/javascript-queries:codeql-suites/javascript-security-extended.qls"} {
		if !strings.Contains(seen, want) {
			t.Errorf("the command lines have no %q:\n%s", want, seen)
		}
	}
	if v, err := a.Version(); err != nil || v != "2.99.0" {
		t.Fatalf("version %q, %v", v, err)
	}
}

func TestAToolFailureIsTheCasesResultOnlyWhenTolerated(t *testing.T) {
	skipWithoutShell(t)
	dir := t.TempDir()
	for name, body := range map[string]string{
		"crash": `echo boom >&2; exit 3`,
		"junk":  `echo not json`,
		"slow":  `sleep 5`,
	} {
		exe := writeScript(t, dir, name, body)
		a := &semgrepAdapter{exe: exe}
		res, err := analyzeWith(a, unit{Name: name, Dir: dir}, "python", "", 300*time.Millisecond, true)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		switch name {
		case "slow":
			if !res.timedOut {
				t.Errorf("%s: %+v", name, res)
			}
		default:
			if res.failed == "" || strings.Contains(res.failed, dir) {
				t.Errorf("%s: failure text %q", name, res.failed)
			}
		}
		if name != "slow" {
			if _, err := analyzeWith(a, unit{Name: name, Dir: dir}, "python", "", time.Minute, false); err == nil {
				t.Errorf("%s: a failure did not stop a run that does not tolerate it", name)
			}
		}
	}
}

func TestNoLabelReachesAnotherTool(t *testing.T) {
	skipWithoutShell(t)
	const canary = "9d2e"
	cases := []tcase{
		{id: "c-00000000000000000001", status: "vulnerable", cwe: "CWE-4242", category: "canary-category-" + canary, pair: "p-canary-" + canary},
		{id: "c-00000000000000000002", status: "safe", cwe: "CWE-4242", category: "canary-category-" + canary, pair: "p-canary-" + canary, framework: "canary-framework-" + canary},
	}
	treeDir := writeExport(t, cases, nil)
	x, err := loadExport(treeDir)
	if err != nil {
		t.Fatal(err)
	}
	metaDir := metaFor(t, x, func(r []map[string]any, m map[string]any) {
		for _, rec := range r {
			rec["data_flow"], rec["hard_negative_category"] = "canary-flow-"+canary, "canary-technique-"+canary
		}
	})
	dir := t.TempDir()
	dump := filepath.Join(dir, "dump")
	t.Setenv("FAKE_DUMP", dump)
	exe := writeScript(t, dir, "semgrep", `
{ echo "ARGV: $*"; env; echo "PWD: $(pwd)"; find . | sort; find . -type f -exec cat {} +; } >> "$FAKE_DUMP"
echo '{"results":[],"errors":[]}'
`)
	e := &env{cache: filepath.Join(dir, "cache")}
	c := &corpus{Name: "canary-corpus-" + canary, Kind: kindLafkeCorpus, Command: []string{"sast"}, Pin: pinFor(t, treeDir)}
	units, opened, err := e.openCorpus(c, treeDir, metaDir)
	if err != nil {
		t.Fatal(err)
	}
	if opened.Cases[0].Meta == nil {
		t.Fatal("the metadata was not joined: the test would prove nothing")
	}
	a := &semgrepAdapter{exe: exe, configs: []string{"rules"}}
	for _, u := range units {
		if _, err := analyzeUnit(a, c, u, time.Minute, true); err != nil {
			t.Fatal(err)
		}
	}
	b, err := os.ReadFile(dump)
	if err != nil {
		t.Fatal(err)
	}
	seen := string(b)
	if !strings.Contains(seen, "--json") || !strings.Contains(seen, "c-0000000000000000000") {
		t.Fatalf("the tool was not run on the cases: the test would prove nothing:\n%s", seen)
	}
	for _, secret := range []string{canary, "CWE-4242", "vulnerable", "holdout", "expectations", "eval-metadata"} {
		if strings.Contains(seen, secret) {
			t.Errorf("%q reached the tool", secret)
		}
	}
}

func TestToolsConfig(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "tools.json")
	write := func(s string) { os.WriteFile(p, []byte(s), 0o644) }
	write(`{"semgrep":{"exe":"/opt/semgrep","version":"1.99.0","config":["p/python"]},"codeql":{"queries":"codeql/python-queries:codeql-suites/python-code-scanning.qls"}}`)
	cfg, err := loadTools(p)
	if err != nil || cfg["semgrep"].Exe != "/opt/semgrep" || cfg["semgrep"].Version != "1.99.0" || cfg["codeql"].Queries == "" {
		t.Fatalf("%+v, %v", cfg, err)
	}
	for _, bad := range []string{
		`{"semgrep":{"exe":"x","nope":1}}`,
		`{"unknowntool":{"exe":"x"}}`,
		`{"semgrep":{"rules":{"repo":"https://example.org/r","rev":"main"}}}`,
		`{"semgrep":{"rules":{"repo":"https://example.org/r","rev":"0123456789abcdef0123456789abcdef01234567","paths":["../x"]}}}`,
	} {
		write(bad)
		if _, err := loadTools(p); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	if _, err := newAdapter("nope", nil, "", nil); err == nil {
		t.Error("an unknown tool was accepted")
	}
	one := toolConfig{Config: []string{"p/default"}}
	a, err := newAdapter("semgrep", &one, "", nil)
	if err != nil || a.Name() != "semgrep" {
		t.Fatalf("%v", err)
	}
	if got := a.(*semgrepAdapter).configs; len(got) != 1 || got[0] != "p/default" {
		t.Fatalf("configs %v", got)
	}
}

func TestSemgrepWithoutRulesIsNotRunWithAnImplicitSet(t *testing.T) {
	if _, err := newAdapter("semgrep", &toolConfig{}, "", nil); err == nil || !strings.Contains(err.Error(), "rules") {
		t.Fatalf("semgrep was set up without rules: %v", err)
	}
}

func TestLafkeAdapterIsWhatAnalyzeUses(t *testing.T) {
	skipWithoutShell(t)
	dir := t.TempDir()
	exe := writeScript(t, dir, "lafke", `echo '{"findings":[{"id":"sast:py/sql-injection","title":"SQL injection (CWE-89)","location":{"file":"app.py","line":3}}]}'`)
	a := &lafkeAdapter{exe: exe, command: []string{"sast"}}
	out, err := a.Analyze(context.Background(), toolInput{Dir: dir, Prefix: "x"})
	if err != nil || len(out.Findings) != 1 || out.Findings[0].File != "x/app.py" {
		t.Fatalf("%+v, %v", out, err)
	}
}

func TestSetupToolRecordsTheVersionAndTheRules(t *testing.T) {
	skipWithoutShell(t)
	dir := t.TempDir()
	exe := writeScript(t, dir, "semgrep", `echo 1.99.0`)
	cfg := toolsConfig{"semgrep": {Exe: exe, Config: []string{"/r/python"}}}
	a, info, err := setupTool("semgrep", cfg, nil, nil)
	if err != nil || a.Name() != "semgrep" {
		t.Fatal(err)
	}
	if info.Name != "semgrep" || info.Version != "1.99.0" || info.Rules != "unpinned: /r/python" {
		t.Fatalf("%+v", info)
	}
	cfg["semgrep"] = toolConfig{Exe: exe, Config: []string{"/r/python"}, Version: "1.50.0"}
	if _, _, err := setupTool("semgrep", cfg, nil, nil); err == nil || !strings.Contains(err.Error(), "1.50.0") {
		t.Fatalf("a version other than the one asked for was accepted: %v", err)
	}
	// A tool that is not installed is an error that says so: nothing is reported for it.
	cfg["semgrep"] = toolConfig{Exe: filepath.Join(dir, "missing"), Config: []string{"x"}}
	if _, _, err := setupTool("semgrep", cfg, nil, nil); err == nil || !strings.Contains(err.Error(), "not available") {
		t.Fatalf("%v", err)
	}
}

func TestResultsOfOtherToolsAreNotCompared(t *testing.T) {
	c := &corpus{Name: "x", Kind: kindLafkeCorpus}
	a := conditionsOf(c, nil, runInfo{Tool: toolInfo{Name: "lafke", Version: "1"}})
	b := conditionsOf(c, nil, runInfo{Tool: toolInfo{Name: "semgrep", Version: "1"}})
	if d := diffConditions(a, b); len(d) != 1 || d[0] != "tool" {
		t.Fatalf("%v", d)
	}
	// A version of a tool is not a condition: comparing two versions is what a comparison is for.
	v2 := conditionsOf(c, nil, runInfo{Tool: toolInfo{Name: "lafke", Version: "2"}})
	if d := diffConditions(a, v2); len(d) != 0 {
		t.Fatalf("%v", d)
	}
	// Rules are: other rules are another tool.
	r1 := conditionsOf(c, nil, runInfo{Tool: toolInfo{Name: "semgrep", Rules: "r@1"}})
	r2 := conditionsOf(c, nil, runInfo{Tool: toolInfo{Name: "semgrep", Rules: "r@2"}})
	if d := diffConditions(r1, r2); len(d) != 1 || d[0] != "tool_rules" {
		t.Fatalf("%v", d)
	}
}

func TestToolLine(t *testing.T) {
	r := result{Env: environment{Lafke: "v1", Engine: "engine: /x/e 1.0"}, Run: &runInfo{Tool: toolInfo{Name: "lafke"}}}
	if got := toolLine(r); got != "lafke `v1`, engine `/x/e 1.0`" {
		t.Fatalf("%q", got)
	}
	r = result{Run: &runInfo{Tool: toolInfo{Name: "semgrep", Version: "1.99.0", Rules: "r@abc"}}}
	if got := toolLine(r); got != "semgrep `1.99.0`, rules `r@abc`" {
		t.Fatalf("%q", got)
	}
	if got := toolLine(result{Env: environment{Lafke: "old"}}); !strings.HasPrefix(got, "lafke `old`") {
		t.Fatalf("%q", got)
	}
}

// The files the workflows read must load with the code that reads them.
func TestTheFilesOfTheRepositoryLoad(t *testing.T) {
	cfg, err := loadTools(filepath.Join("..", "..", "tools.json"))
	if err != nil {
		t.Fatal(err)
	}
	s := cfg["semgrep"]
	if s.Version == "" || s.Rules == nil || !fullRevRe.MatchString(s.Rules.Rev) {
		t.Fatalf("semgrep is not pinned: %+v", s)
	}
	th, err := loadThresholds(filepath.Join("..", "..", "regression-thresholds.json"))
	if err != nil {
		t.Fatal(err)
	}
	if th.MaxNewFN != 0 || th.MaxNewFP != 0 {
		t.Fatalf("the regression check is not strict: %+v", th)
	}
}
