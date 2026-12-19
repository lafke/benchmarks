package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

func TestConditionsNameWhatWasScored(t *testing.T) {
	seed := int64(0)
	c := &corpus{Name: "lc", Kind: kindLafkeCorpus, Rev: strings.Repeat("a", 40), Command: []string{"sast"},
		Pin: &corpusPin{Suite: "default", Seed: &seed, ConfigHash: strings.Repeat("b", 64), FilesDigest: strings.Repeat("c", 64), Cases: 5, CorpusVersion: "0.1.0"}}
	run := runInfo{UnitTimeoutSeconds: 600, Scoring: scoringInfo{Scheme: metricsScheme, CWEGroupsSHA256: strings.Repeat("d", 64)}}
	rep := &corpusReport{Export: &exportInfo{ConfigHash: c.Pin.ConfigHash, FilesDigest: c.Pin.FilesDigest, CorpusVersion: "0.1.0", SchemaVersion: 1,
		GeneratorVersion: "0.1.0", Metadata: &metadataInfo{FileSHA256: strings.Repeat("e", 64)}}}
	base := conditionsOf(c, rep, run)
	for _, part := range []string{"kind", "rev", "command", "unit_timeout_seconds", "scoring", "cwe_groups", "config_hash", "files_digest", "metadata_digest", "corpus_version", "schema_version", "generator_version"} {
		if base[part] == "" {
			t.Errorf("the conditions do not name %s: %v", part, base)
		}
	}
	// What decides how a case is scored decides whether two results compare.
	for name, mutate := range map[string]func(c *corpus, rep *corpusReport, run *runInfo){
		"revision":       func(c *corpus, _ *corpusReport, _ *runInfo) { c.Rev = strings.Repeat("f", 40) },
		"content":        func(_ *corpus, r *corpusReport, _ *runInfo) { r.Export.FilesDigest = strings.Repeat("0", 64) },
		"configuration":  func(_ *corpus, r *corpusReport, _ *runInfo) { r.Export.ConfigHash = strings.Repeat("0", 64) },
		"metadata":       func(_ *corpus, r *corpusReport, _ *runInfo) { r.Export.Metadata.FileSHA256 = strings.Repeat("0", 64) },
		"schema":         func(_ *corpus, r *corpusReport, _ *runInfo) { r.Export.SchemaVersion = 2 },
		"unit timeout":   func(_ *corpus, _ *corpusReport, r *runInfo) { r.UnitTimeoutSeconds = 5 },
		"scoring scheme": func(_ *corpus, _ *corpusReport, r *runInfo) { r.Scoring.Scheme = "other/2" },
		"cwe groups":     func(_ *corpus, _ *corpusReport, r *runInfo) { r.Scoring.CWEGroupsSHA256 = strings.Repeat("0", 64) },
		"tool command":   func(c *corpus, _ *corpusReport, _ *runInfo) { c.Command = []string{"sast", "--assume-params"} },
	} {
		t.Run(name, func(t *testing.T) {
			c2, rep2, run2 := *c, *rep, run
			e2 := *rep.Export
			m2 := *rep.Export.Metadata
			e2.Metadata = &m2
			rep2.Export = &e2
			mutate(&c2, &rep2, &run2)
			if d := diffConditions(base, conditionsOf(&c2, &rep2, run2)); len(d) == 0 {
				t.Fatal("a change of the evaluation left the conditions equal")
			}
		})
	}
	// What does not change a score does not change the conditions: where the export came from,
	// how many jobs ran, and the versions of the tool under test.
	run2 := run
	run2.Jobs = 99
	run2.Tool.Version = "other"
	if d := diffConditions(base, conditionsOf(c, rep, run2)); len(d) != 0 {
		t.Fatalf("conditions differ on %v", d)
	}
}

func TestDiffConditionsNamesTheParts(t *testing.T) {
	a := map[string]string{"rev": "1", "files_digest": "x", "kind": "k"}
	b := map[string]string{"rev": "2", "files_digest": "x", "kind": "k", "metadata_digest": "m"}
	// A part that only one side recorded is unknown, not different: results written before a part
	// was recorded still compare on the parts they have.
	if got := diffConditions(a, b); !slices.Equal(got, []string{"rev"}) {
		t.Fatalf("got %v", got)
	}
	if got := diffConditions(a, a); len(got) != 0 {
		t.Fatalf("got %v", got)
	}
}

func TestOlderResultsHaveConditionsToo(t *testing.T) {
	// A result written before conditions were recorded has the revision and, for a Lafke corpus,
	// the digests of its export. That is enough to refuse a comparison with another corpus.
	old := corpusResult{Name: "lc", Kind: kindLafkeCorpus, Rev: "r1", Command: []string{"lafke", "sast"},
		Report: &corpusReport{Export: &exportInfo{FilesDigest: "d1", ConfigHash: "h1"}}}
	got := old.conditions()
	if got["rev"] != "r1" || got["files_digest"] != "d1" || got["config_hash"] != "h1" {
		t.Fatalf("conditions %v", got)
	}
	recorded := old
	recorded.Conditions = map[string]string{"rev": "r2"}
	if recorded.conditions()["rev"] != "r2" {
		t.Fatal("recorded conditions were not used")
	}
}

func TestCompareDoesNotMixOtherContent(t *testing.T) {
	mk := func(digest string, tp int) stored {
		acc := &accuracy{Labeled: 10, FPDefined: true, counts: counts{TP: tp, TN: 5, FN: 5 - tp}}
		acc.counts.finish()
		cr := corpusResult{Name: "lc", Kind: kindLafkeCorpus, Rev: strings.Repeat("a", 40), Accuracy: acc,
			Report:     &corpusReport{Export: &exportInfo{FilesDigest: digest, ConfigHash: "h"}},
			Conditions: map[string]string{"files_digest": digest, "rev": "a"}}
		cr2 := corpusResult{Name: "same", Kind: "juliet", Rev: strings.Repeat("a", 40), Accuracy: acc, Conditions: map[string]string{"rev": "a"}}
		return stored{Label: "#1", result: result{Date: "d", Env: environment{OS: "linux", Arch: "amd64", CPUs: 4}, Corpora: []corpusResult{cr, cr2}}}
	}
	md := compareMarkdown(mk("d1", 3), mk("d2", 4))
	if !strings.Contains(md, "Not compared") || !strings.Contains(md, "files_digest") {
		t.Fatalf("the other content is not named:\n%s", md)
	}
	if strings.Contains(md, "| `lc` | 3 → 4") {
		t.Fatalf("results of other content were compared:\n%s", md)
	}
	if !strings.Contains(md, "`same`") {
		t.Fatalf("the corpus whose conditions agree is gone:\n%s", md)
	}
	md = compareMarkdown(mk("d1", 3), mk("d1", 4))
	if !strings.Contains(md, "| `lc` | 3 → 4") || strings.Contains(md, "Not compared") {
		t.Fatalf("results of the same content were not compared:\n%s", md)
	}
}

func TestResultSchemaIsRecordedAndANewerOneRefused(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, r map[string]any) {
		b, _ := json.Marshal(r)
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("a.json", map[string]any{"date": "2026-01-01", "corpora": []any{}}) // from before the schema was recorded
	write("b.json", map[string]any{"date": "2026-01-02", "result_schema": resultSchema, "corpora": []any{}})
	if _, err := loadStored(dir); err != nil {
		t.Fatal(err)
	}
	write("c.json", map[string]any{"date": "2026-01-03", "result_schema": resultSchema + 1, "corpora": []any{}})
	if _, err := loadStored(dir); err == nil || !strings.Contains(err.Error(), "result_schema") {
		t.Fatalf("got %v", err)
	}
	if _, err := loadRun(dir); err == nil || !strings.Contains(err.Error(), "result_schema") {
		t.Fatalf("loadRun: %v", err)
	}
}

func TestTheEnvironmentIsDescribed(t *testing.T) {
	e := describeEnvironment()
	if e.OS != runtime.GOOS || e.Arch != runtime.GOARCH || e.CPUs != runtime.NumCPU() || e.Go != runtime.Version() {
		t.Fatalf("environment %+v", e)
	}
	if runtime.GOOS == "linux" && (e.CPUModel == "" || e.MemoryMiB <= 0 || e.Kernel == "") {
		t.Fatalf("a linux machine is described by its cpu, memory and kernel: %+v", e)
	}
}

func TestVersionsAreReadFromTheStatusOfTheTool(t *testing.T) {
	status := "protocol: 1\nengine:   /home/someone/lafke-engine (v0.3.1)\ninstalled in /home/someone/.cache/lafke/engine:\n  none"
	info := parseToolInfo("lafke", "v0.9.0 (commit abc, built 2026-12-01)", status)
	if info.Protocol != 1 || info.EngineVersion != "v0.3.1" || info.Version != "v0.9.0 (commit abc, built 2026-12-01)" {
		t.Fatalf("info %+v", info)
	}
	if strings.Contains(info.Engine, "/home/") {
		t.Fatalf("the engine line holds a path of this machine: %q", info.Engine)
	}
	if got := parseToolInfo("lafke", "dev", "engine: none"); got.EngineVersion != "" || got.Protocol != 0 {
		t.Fatalf("info %+v", got)
	}
}

func TestEvaluationIsDeterministic(t *testing.T) {
	x, err := loadExport(writeExport(t, basic(), nil))
	if err != nil {
		t.Fatal(err)
	}
	res := map[string]*unitResult{
		"c-00000000000000000001": {findings: []finding{f(89, 3, "app.py")}},
		"c-00000000000000000002": {findings: []finding{f(89, 9, "app.py")}},
		"c-00000000000000000003": {},
		"c-00000000000000000004": {timedOut: true},
		"c-00000000000000000005": {},
	}
	run := func(order []int) []byte {
		var units []unit
		for _, i := range order {
			c := x.Cases[i]
			units = append(units, unit{Name: c.ID, Meta: &corpusUnit{x, c}})
		}
		acc, rep, err := (lafkeCorpusSuite{}).evaluate(&env{groups: testGroups()}, nil, units, res)
		if err != nil {
			t.Fatal(err)
		}
		b, err := json.Marshal(struct {
			A *accuracy
			R *corpusReport
		}{acc, rep})
		if err != nil {
			t.Fatal(err)
		}
		var d strings.Builder
		if err := writeDiscrepancies(&d, rep.discrepancies()); err != nil {
			t.Fatal(err)
		}
		return append(b, d.String()...)
	}
	a, b := run([]int{0, 1, 2, 3, 4}), run([]int{4, 2, 0, 3, 1})
	if string(a) != string(b) {
		t.Fatalf("the order of the units changed the result:\n%s\n%s", a, b)
	}
}

// Whether two corpora compare is decided once, from their conditions, before the tables are
// written. The table of the Lafke corpus runs only on corpora that passed, so it does not judge
// their content again: a note about other content there could never be reached.
func TestTheLafkeCorpusTableLeavesTheConditionsToTheCaller(t *testing.T) {
	mk := func(digest string) map[string]corpusResult {
		return map[string]corpusResult{"lc": {Name: "lc", Kind: kindLafkeCorpus, Report: &corpusReport{Export: &exportInfo{FilesDigest: digest}}}}
	}
	if md := lafkeCorpusCompare(mk("d1"), mk("d2"), []string{"lc"}); strings.Contains(md, "different content") {
		t.Fatalf("the table judges the content again:\n%s", md)
	}
}

const statusWithPaths = "protocol: 1\nengine:   /home/someone/work/lafke-engine (v0.3.1)\ninstalled in /home/someone/.cache/lafke/engine:\n  v0.3.0\n  v0.3.1"

func TestTheEnvironmentHoldsNoPathOfThisMachine(t *testing.T) {
	got := publicStatus(statusWithPaths)
	if strings.Contains(got, "/home/") || strings.Contains(got, "someone") {
		t.Fatalf("a path of this machine is kept:\n%s", got)
	}
	// What tells two engines apart is kept: the name of the binary, its version, and the versions installed.
	for _, want := range []string{"protocol: 1", "lafke-engine (v0.3.1)", "v0.3.0", "v0.3.1"} {
		if !strings.Contains(got, want) {
			t.Errorf("%q is gone from\n%s", want, got)
		}
	}
	if engineName(got) != "lafke-engine (v0.3.1)" {
		t.Errorf("engine name %q", engineName(got))
	}
	if win := publicStatus(`engine: C:\Users\someone\bin\lafke-engine.exe (v1)`); strings.Contains(win, "someone") {
		t.Errorf("a Windows path is kept: %s", win)
	}
}

func TestTheBuildOfTheEngineIsToldApartByItsDigest(t *testing.T) {
	dir := t.TempDir()
	os.Mkdir(filepath.Join(dir, "a"), 0o755)
	os.Mkdir(filepath.Join(dir, "b"), 0o755)
	one, two := filepath.Join(dir, "a", "lafke-engine"), filepath.Join(dir, "b", "lafke-engine")
	os.WriteFile(one, []byte("engine build 1"), 0o755)
	os.WriteFile(two, []byte("engine build 2"), 0o755)
	status := func(p string) string { return "protocol: 1\nengine:   " + p + " (dev)\n" }
	a, b := engineDigest(status(one)), engineDigest(status(two))
	if len(a) != 64 || a == b || a != engineDigest(status(one)) {
		t.Fatalf("digests %q %q", a, b)
	}
	// Two builds that both call themselves "dev" are the same version for every other field.
	if parseToolInfo("lafke", "dev", status(one)) != parseToolInfo("lafke", "dev", status(two)) {
		t.Fatal("the builds differ in a field other than the digest")
	}
	if got := engineDigest("engine: none"); got != "" {
		t.Fatalf("digest %q of an engine that is not there", got)
	}
	if got := engineDigest(status(filepath.Join(dir, "missing"))); got != "" {
		t.Fatalf("digest %q of a file that is not there", got)
	}
}

func TestBinaryIdentity(t *testing.T) {
	p := filepath.Join(t.TempDir(), "engine with spaces")
	if err := os.WriteFile(p, []byte("one"), 0700); err != nil {
		t.Fatal(err)
	}
	status := "engine: " + p + " (dev)"
	a := parseToolInfo("lafke", "dev (commit 0123456789abcdef0123456789abcdef01234567, built unknown)", status)
	if a.CLIRevision == "" || strings.Contains(a.Engine, filepath.Dir(p)) || engineDigest(status) != sum([]byte("one")) {
		t.Fatal(a)
	}
	a.CLIHash = fileDigest(p)
	a.EngineSHA256 = engineDigest(status)
	if err := a.verify(p, status); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("two"), 0700); err != nil {
		t.Fatal(err)
	}
	if a.verify(p, status) == nil {
		t.Fatal("accepted changed binary")
	}
}

func TestTimingConditions(t *testing.T) {
	a := stored{result: result{Env: environment{OS: "linux", Arch: "amd64", CPUs: 4, CPUModel: "A", Kernel: "x", MemoryMiB: 10}, Runs: 5, Jobs: 2}}
	b := a
	b.Env.Kernel = "y"
	b.Runs++
	b.Jobs++
	if got := timingDiff(a, b); len(got) != 3 {
		t.Fatal(got)
	}
	b = a
	b.mixedTiming = true
	if len(timingDiff(a, b)) == 0 {
		t.Fatal("mixed machines accepted")
	}
}

func TestDeclaredRevisionHasProvenance(t *testing.T) {
	rev := strings.Repeat("a", 40)
	info := parseToolInfo("lafke", "dev (commit abcdef1, built unknown)", "")
	if err := info.identify(filepath.Join(t.TempDir(), "absent"), rev); err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(info)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := json.Unmarshal(data, &fields); err != nil {
		t.Fatal(err)
	}
	if fields["engine_revision_source"] != "declared" || fields["cli_revision_source"] != "version_output" {
		t.Fatalf("%s", data)
	}
}
