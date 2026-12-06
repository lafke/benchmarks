package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadExportJoinsIndexAndExpectations(t *testing.T) {
	dir := writeExport(t, basic(), nil)
	x, err := loadExport(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(x.Cases) != 5 {
		t.Fatalf("got %d cases, want 5", len(x.Cases))
	}
	c := x.byID["c-00000000000000000003"]
	if c.Status != "vulnerable" || c.Framework != "flask" || c.ParentID != "c-00000000000000000001" || c.PairID != "p-1" {
		t.Fatalf("case not joined: %+v", c)
	}
	if len(c.Files) != 1 || c.Files[0] != "app.py" {
		t.Fatalf("files: %v", c.Files)
	}
	if got := x.Manifest.SourceRevision.Git; got == nil || *got != "3e776a4f870bf01d41dc357ab9b44f4ab0c71525" {
		t.Fatalf("revision: %v", got)
	}
}

func TestLoadExportRejectsABrokenExport(t *testing.T) {
	for _, tt := range []struct {
		name    string
		want    string
		cases   func() []tcase
		mutate  func(m map[string]any)
		corrupt func(t *testing.T, dir string)
	}{
		{name: "changed code", want: "sha256", corrupt: func(t *testing.T, dir string) {
			writeFile(t, filepath.Join(dir, "cases", "c-00000000000000000001", "app.py"), []byte("changed\n"))
		}},
		{name: "changed expectations", want: "expectations.jsonl", corrupt: func(t *testing.T, dir string) {
			p := filepath.Join(dir, "expectations.jsonl")
			b, _ := os.ReadFile(p)
			writeFile(t, p, []byte(strings.Replace(string(b), `"safe"`, `"vulnerable"`, 1)))
		}},
		{name: "extra file in a case", want: "not in the manifest", corrupt: func(t *testing.T, dir string) {
			writeFile(t, filepath.Join(dir, "cases", "c-00000000000000000001", "extra.py"), []byte("x\n"))
		}},
		{name: "extra entry at the root", want: "not in the manifest", corrupt: func(t *testing.T, dir string) {
			writeFile(t, filepath.Join(dir, "holdout", "cases.jsonl"), []byte("{}\n"))
		}},
		{name: "missing file", want: "missing", corrupt: func(t *testing.T, dir string) {
			os.Remove(filepath.Join(dir, "cases", "c-00000000000000000002", "app.py"))
		}},
		{name: "symbolic link", want: "not a regular file", corrupt: func(t *testing.T, dir string) {
			p := filepath.Join(dir, "cases", "c-00000000000000000001", "app.py")
			os.Remove(p)
			if err := os.Symlink("/etc/hosts", p); err != nil {
				t.Skip(err)
			}
		}},
		{name: "unknown manifest version", want: "manifest_version", mutate: func(m map[string]any) { m["manifest_version"] = 2 }},
		{name: "unknown schema version", want: "schema_version", mutate: func(m map[string]any) { m["schema_version"] = 2 }},
		{name: "not a tree export", want: "format", mutate: func(m map[string]any) { m["format"] = "jsonl" }},
		{name: "holdout included", want: "holdout", mutate: func(m map[string]any) { m["holdout"] = map[string]any{"included": true, "key_id": "k"} }},
		{name: "case count", want: "counts", mutate: func(m map[string]any) { m["counts"].(map[string]any)["cases"] = 4 }},
		{name: "label count", want: "by_status", mutate: func(m map[string]any) { m["counts"].(map[string]any)["by_status"] = map[string]any{"safe": 5} }},
		{name: "file path escapes", want: "invalid path", mutate: func(m map[string]any) {
			f := m["files"].([]map[string]any)
			f[0]["path"] = "cases/../../secret"
		}},
		{name: "holdout case", want: "holdout", cases: func() []tcase {
			c := basic()
			c[4].split = "holdout"
			return c
		}},
		{name: "unknown split", want: "split", cases: func() []tcase {
			c := basic()
			c[4].split = "secret"
			return c
		}},
		{name: "unknown status", want: "status", cases: func() []tcase {
			c := basic()
			c[4].status = "maybe"
			return c
		}},
		{name: "duplicate id", want: "duplicate", cases: func() []tcase {
			c := basic()
			c[4].id = c[0].id
			return c
		}},
		{name: "missing parent", want: "parent", cases: func() []tcase {
			c := basic()
			c[2].parent = "c-99999999999999999999"
			return c
		}},
		{name: "parent that is derived", want: "parent", cases: func() []tcase {
			c := basic()
			c[2].parent = c[3].id
			return c
		}},
		{name: "bad cwe", want: "cwe", cases: func() []tcase {
			c := basic()
			c[0].cwe = "89"
			return c
		}},
		{name: "location outside the case", want: "location", cases: func() []tcase {
			c := basic()
			c[0].file = "other.py"
			return c
		}},
		{name: "reversed location", want: "location", cases: func() []tcase {
			c := basic()
			c[0].start, c[0].end = 4, 2
			return c
		}},
		{name: "opaque id", want: "id", cases: func() []tcase {
			c := basic()
			c[4].id = "vulnerable-sql"
			return c
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cases := basic()
			if tt.cases != nil {
				cases = tt.cases()
			}
			dir := writeExport(t, cases, tt.mutate)
			if tt.corrupt != nil {
				tt.corrupt(t, dir)
			}
			_, err := loadExport(dir)
			if err == nil {
				t.Fatal("a broken export was accepted")
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error %q does not mention %q", err, tt.want)
			}
		})
	}
}

func TestFilesDigestIsStableAndSensitive(t *testing.T) {
	a, err := loadExport(writeExport(t, basic(), nil))
	if err != nil {
		t.Fatal(err)
	}
	b, err := loadExport(writeExport(t, basic(), nil))
	if err != nil {
		t.Fatal(err)
	}
	if a.FilesDigest != b.FilesDigest || len(a.FilesDigest) != 64 {
		t.Fatalf("the same export gives %q and %q", a.FilesDigest, b.FilesDigest)
	}
	changed := basic()
	changed[0].files = map[string]string{"app.py": "other\n"}
	c, err := loadExport(writeExport(t, changed, nil))
	if err != nil {
		t.Fatal(err)
	}
	if c.FilesDigest == a.FilesDigest {
		t.Fatal("the digest ignores the content of a case")
	}
}

func TestCheckPin(t *testing.T) {
	x, err := loadExport(writeExport(t, basic(), nil))
	if err != nil {
		t.Fatal(err)
	}
	seed := int64(0)
	pin := corpusPin{Suite: "default", Seed: &seed, ConfigHash: x.Manifest.ConfigHash, FilesDigest: x.FilesDigest, Cases: 5, CorpusVersion: "0.1.0"}
	if err := x.checkPin(&pin); err != nil {
		t.Fatalf("a matching pin was refused: %v", err)
	}
	for _, tt := range []struct {
		name   string
		change func(p *corpusPin)
		want   string
	}{
		{"seed", func(p *corpusPin) { s := int64(1); p.Seed = &s }, "seed"},
		{"configuration", func(p *corpusPin) { p.ConfigHash = strings.Repeat("a", 64) }, "config_hash"},
		{"manifest files", func(p *corpusPin) { p.FilesDigest = strings.Repeat("b", 64) }, "files_digest"},
		{"case count", func(p *corpusPin) { p.Cases = 6 }, "cases"},
		{"corpus version", func(p *corpusPin) { p.CorpusVersion = "0.2.0" }, "corpus_version"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := pin
			tt.change(&p)
			err := x.checkPin(&p)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("got %v, want an error about %s", err, tt.want)
			}
		})
	}
}
