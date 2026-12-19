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
	cmds := corpusToolCommands("/src", "/gen", "/export", "/meta", &corpusPin{Suite: "default", Seed: &seed})
	if len(cmds) != 4 {
		t.Fatalf("%v", cmds)
	}
	all := strings.Join(slices.Concat(cmds...), " ")
	for _, want := range []string{"--locked", "--project /src", "generate --suite default --seed 7 --out /gen", "validate /gen", "export /gen --format tree --out /export", "export /gen --format metadata --out /meta"} {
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
	_, _, err := e.generateExport(&corpus{Name: "lc", Kind: kindLafkeCorpus, Pin: &corpusPin{Suite: "default", Seed: &seed}})
	if err == nil || !strings.Contains(err.Error(), "uv") || !strings.Contains(err.Error(), "-corpus-export") {
		t.Fatalf("got %v", err)
	}
}

func TestAnExportThatMatchesThePinIsReused(t *testing.T) {
	dir := writeExport(t, basic(), nil)
	e := &env{cache: t.TempDir()}
	// writeExport records the revision of the corpus tool that the pin below names.
	c := &corpus{Name: "lc", Kind: kindLafkeCorpus, Rev: "3e776a4f870bf01d41dc357ab9b44f4ab0c71525", Pin: pinFor(t, dir)}
	if err := os.CopyFS(filepath.Join(e.cache, "lc", "export"), os.DirFS(dir)); err != nil {
		t.Fatal(err)
	}
	x, err := loadExport(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.CopyFS(filepath.Join(e.cache, "lc", "metadata"), os.DirFS(metaFor(t, x, nil))); err != nil {
		t.Fatal(err)
	}
	got, meta, err := e.generateExport(c) // no uv and no network are needed
	if err != nil || got != filepath.Join(e.cache, "lc", "export") || meta != filepath.Join(e.cache, "lc", "metadata") {
		t.Fatalf("got %q, %q, %v", got, meta, err)
	}
}

func TestPrintPinIsWhatTheEntryNeeds(t *testing.T) {
	dir := writeExport(t, basic(), nil)
	pin, err := pinText(dir, "", "default")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"suite": "default"`, `"seed": 0`, `"cases": 5`, `"corpus_version": "0.1.0"`, `"files_digest": "`, `"config_hash": "`} {
		if !strings.Contains(pin, want) {
			t.Errorf("%q is missing from %s", want, pin)
		}
	}
}

func TestPinNamesTheGenerationAndTheVersions(t *testing.T) {
	seed := int64(0)
	base := func() *corpusPin {
		return &corpusPin{Suite: "smoke", Seed: &seed, ConfigHash: strings.Repeat("b", 64), FilesDigest: strings.Repeat("c", 64), Cases: 1, CorpusVersion: "0.1.0"}
	}
	for _, tt := range []struct {
		name   string
		mutate func(p *corpusPin)
		want   string
	}{
		{"plain", func(p *corpusPin) {}, ""},
		{"a language and the scenario generator", func(p *corpusPin) { p.Language, p.Generator = "java", "scenario" }, ""},
		{"an unknown language", func(p *corpusPin) { p.Language = "cobol" }, "pin.language"},
		{"an unknown generator", func(p *corpusPin) { p.Generator = "random" }, "pin.generator"},
		{"a negative schema version", func(p *corpusPin) { p.SchemaVersion = -1 }, "pin.schema_version"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := base()
			tt.mutate(p)
			err := p.validate()
			if tt.want == "" && err != nil {
				t.Fatal(err)
			}
			if tt.want != "" && (err == nil || !strings.Contains(err.Error(), tt.want)) {
				t.Fatalf("got %v, want an error about %q", err, tt.want)
			}
		})
	}
}

func TestCorpusToolCommandsPassTheLanguageAndTheGenerator(t *testing.T) {
	seed := int64(3)
	p := &corpusPin{Suite: "hard-negative", Seed: &seed, Language: "java", Generator: "scenario"}
	gen := corpusToolCommands("/src", "/gen", "/export", "/meta", p)[0]
	line := strings.Join(gen, " ")
	for _, want := range []string{"generate --suite hard-negative --seed 3", "--language java", "--generator scenario", "--out /gen"} {
		if !strings.Contains(line, want) {
			t.Errorf("%q is missing from %s", want, line)
		}
	}
	// The classic default suite is generated as before.
	plain := strings.Join(corpusToolCommands("/src", "/gen", "/export", "/meta", &corpusPin{Suite: "default", Seed: &seed})[0], " ")
	if strings.Contains(plain, "--language") || strings.Contains(plain, "--generator") {
		t.Errorf("a plain pin must not add options: %s", plain)
	}
}

func TestPinOfRecordsWhatTheManifestSays(t *testing.T) {
	dir := writeExport(t, basic(), func(m map[string]any) {
		m["config"] = map[string]any{"seed": 0, "limit": 2, "language": "go", "generator": "scenario"}
	})
	x, err := loadExport(dir)
	if err != nil {
		t.Fatal(err)
	}
	p := pinOf(x, "smoke")
	if p.Language != "go" || p.Generator != "scenario" || p.GeneratorVersion != "0.1.0" || p.SchemaVersion != 1 || p.TemplateVersion != 1 {
		t.Fatalf("pin %+v", p)
	}
	if err := x.checkPin(p); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name   string
		mutate func(p *corpusPin)
		want   string
	}{
		{"generator version", func(p *corpusPin) { p.GeneratorVersion = "0.2.0" }, "generator_version"},
		{"template version", func(p *corpusPin) { p.TemplateVersion = 2 }, "template_version"},
		{"schema version", func(p *corpusPin) { p.SchemaVersion = 2 }, "schema_version"},
		{"language", func(p *corpusPin) { p.Language = "java" }, "language"},
		{"generator", func(p *corpusPin) { p.Generator = "classic" }, "generator is"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			q := *p
			tt.mutate(&q)
			err := x.checkPin(&q)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("got %v, want an error about %q", err, tt.want)
			}
		})
	}
}

func TestAGeneratedExportMustComeFromThePinnedRevision(t *testing.T) {
	rev := strings.Repeat("a", 40)
	for _, tt := range []struct {
		name   string
		mutate func(m map[string]any)
		want   string
	}{
		{"pinned revision", func(m map[string]any) { m["source_revision"] = map[string]any{"git": rev, "dirty": false} }, ""},
		{"another revision", func(m map[string]any) {
			m["source_revision"] = map[string]any{"git": strings.Repeat("d", 40), "dirty": false}
		}, "revision"},
		{"a dirty tree", func(m map[string]any) { m["source_revision"] = map[string]any{"git": rev, "dirty": true} }, "uncommitted"},
		{"no revision", func(m map[string]any) { m["source_revision"] = map[string]any{"git": nil, "dirty": nil} }, "revision"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			x, err := loadExport(writeExport(t, basic(), tt.mutate))
			if err != nil {
				t.Fatal(err)
			}
			err = x.checkGenerated(rev)
			if tt.want == "" && err != nil {
				t.Fatal(err)
			}
			if tt.want != "" && (err == nil || !strings.Contains(err.Error(), tt.want)) {
				t.Fatalf("got %v, want an error about %q", err, tt.want)
			}
		})
	}
}

func writeCorpora(t *testing.T, text string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "corpora.json")
	if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLegacyIaCCacheNeedsNoMetadata(t *testing.T) {
	dir := writeIaCExport(t, iacBasic(), nil)
	e := &env{cache: t.TempDir()}
	c := &corpus{Name: "iac", Kind: kindLafkeCorpusIaC, Pin: pinFor(t, dir)}
	if err := os.CopyFS(filepath.Join(e.cache, c.Name, "export"), os.DirFS(dir)); err != nil {
		t.Fatal(err)
	}
	if _, err := (lafkeCorpusSuite{}).prepare(e, c); err != nil {
		t.Fatal(err)
	}
}

func TestKeyedCacheChecksProducer(t *testing.T) {
	dir := writeExport(t, basic(), nil)
	e := &env{cache: t.TempDir()}
	c := &corpus{Name: "lc", Kind: kindLafkeCorpus, Rev: strings.Repeat("b", 40), Pin: pinFor(t, dir)}
	base := filepath.Join(e.cache, "export-"+cacheKey(c))
	x, err := loadExport(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.CopyFS(filepath.Join(base, "export"), os.DirFS(dir)); err != nil {
		t.Fatal(err)
	}
	if err := os.CopyFS(filepath.Join(base, "metadata"), os.DirFS(metaFor(t, x, nil))); err != nil {
		t.Fatal(err)
	}
	if _, err := (lafkeCorpusSuite{}).prepare(e, c); err == nil {
		t.Fatal("wrong producer accepted")
	}
}
