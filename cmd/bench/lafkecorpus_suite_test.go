package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestLoadCorporaChecksTheLafkeCorpusPin(t *testing.T) {
	good := `{"name":"lc","kind":"lafke-corpus","repo":"https://example.com/corpus.git","rev":"` + strings.Repeat("a", 40) + `","command":["sast"],
	  "pin":{"suite":"default","seed":0,"config_hash":"` + strings.Repeat("b", 64) + `","files_digest":"` + strings.Repeat("c", 64) + `","cases":5,"corpus_version":"0.1.0"}}`
	for _, tt := range []struct {
		name, entry, want string
	}{
		{"valid", good, ""},
		{"no pin", `{"name":"lc","kind":"lafke-corpus","repo":"https://example.com/c.git","rev":"` + strings.Repeat("a", 40) + `","command":["sast"]}`, "pin is missing"},
		{"no seed", strings.Replace(good, `"seed":0,`, ``, 1), "pin.seed"},
		{"short digest", strings.Replace(good, strings.Repeat("c", 64), "abc", 1), "pin.files_digest"},
		{"no repository", strings.Replace(good, `"repo":"https://example.com/corpus.git",`, ``, 1), "repo"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "corpora.json")
			if err := os.WriteFile(p, []byte(`{"cwe_groups":[[89]],"corpora":[`+tt.entry+`]}`), 0o644); err != nil {
				t.Fatal(err)
			}
			_, err := loadCorpora(p)
			if tt.want == "" && err != nil {
				t.Fatal(err)
			}
			if tt.want != "" && (err == nil || !strings.Contains(err.Error(), tt.want)) {
				t.Fatalf("got %v, want an error about %q", err, tt.want)
			}
		})
	}
}

func TestPrepareUsesALocalExportWithoutTheNetwork(t *testing.T) {
	dir := writeExport(t, basic(), nil)
	e := &env{cache: t.TempDir(), exports: map[string]string{"lc": dir}}
	c := &corpus{Name: "lc", Kind: kindLafkeCorpus, Rev: strings.Repeat("a", 40), Pin: pinFor(t, dir)}
	units, err := (lafkeCorpusSuite{}).prepare(e, c)
	if err != nil {
		t.Fatal(err)
	}
	if len(units) != 5 {
		t.Fatalf("%d units", len(units))
	}
	x := units[0].Meta.(*corpusUnit).export
	if x.Source != sourceLocal || x.Dir != dir {
		t.Fatalf("source %q, dir %q", x.Source, x.Dir)
	}
}

func TestACorpusToolCommandNeverTakesAHoldoutKey(t *testing.T) {
	seed := int64(7)
	cmds := corpusToolCommands("/src", "/gen", "/export", &corpusPin{Suite: "default", Seed: &seed})
	if len(cmds) != 3 {
		t.Fatalf("%v", cmds)
	}
	all := strings.Join(slices.Concat(cmds...), " ")
	for _, want := range []string{"--locked", "--project /src", "generate --suite default --seed 7 --out /gen", "validate /gen", "export /gen --format tree --out /export"} {
		if !strings.Contains(all, want) {
			t.Errorf("%q is missing from %s", want, all)
		}
	}
	for _, bad := range []string{"holdout", "--force", "--resume"} {
		if strings.Contains(all, bad) {
			t.Errorf("%q must not be given: %s", bad, all)
		}
	}
}

func TestGeneratingNeedsUvAndSaysSo(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	e := &env{cache: t.TempDir()}
	seed := int64(0)
	_, err := e.generateExport(&corpus{Name: "lc", Kind: kindLafkeCorpus, Pin: &corpusPin{Suite: "default", Seed: &seed}})
	if err == nil || !strings.Contains(err.Error(), "uv") || !strings.Contains(err.Error(), "-corpus-export") {
		t.Fatalf("got %v", err)
	}
}

func TestAnExportThatMatchesThePinIsReused(t *testing.T) {
	dir := writeExport(t, basic(), nil)
	e := &env{cache: t.TempDir()}
	c := &corpus{Name: "lc", Kind: kindLafkeCorpus, Pin: pinFor(t, dir)}
	if err := os.CopyFS(filepath.Join(e.cache, "lc", "export"), os.DirFS(dir)); err != nil {
		t.Fatal(err)
	}
	got, err := e.generateExport(c) // no uv and no network are needed
	if err != nil || got != filepath.Join(e.cache, "lc", "export") {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestPrintPinIsWhatTheEntryNeeds(t *testing.T) {
	dir := writeExport(t, basic(), nil)
	pin, err := pinText(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"suite": "default"`, `"seed": 0`, `"cases": 5`, `"corpus_version": "0.1.0"`, `"files_digest": "`, `"config_hash": "`} {
		if !strings.Contains(pin, want) {
			t.Errorf("%q is missing from %s", want, pin)
		}
	}
}
