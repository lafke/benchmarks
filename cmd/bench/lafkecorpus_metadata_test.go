package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// metaFor writes the evaluation metadata of the cases of an export the way the corpus tool does:
// one record per case, joined by id, with the content hash of the case's files.
func metaFor(t *testing.T, x *treeExport, mutate func(records []map[string]any, manifest map[string]any)) string {
	t.Helper()
	dir := t.TempDir()
	var records []map[string]any
	for _, c := range x.Cases {
		var pairs [][2]string
		for _, name := range c.Files {
			b, err := os.ReadFile(filepath.Join(x.Dir, "cases", c.ID, name))
			if err != nil {
				t.Fatal(err)
			}
			pairs = append(pairs, [2]string{name, string(b)})
		}
		records = append(records, map[string]any{
			"id": c.ID, "language": c.Language, "framework": c.Framework, "cwe": c.CWE, "category": "sql-injection",
			"input_channel": "query", "data_flow": "local-chain", "control_flow": "branch",
			"project_structure": "single", "hard_negative_category": nil, "scenario_family": "scenario|python|CWE-89|mitigation",
			"transformation": []string{}, "unknown_reason": nil, "label": c.Status, "label_basis": "construction",
			"label_detail": "x", "weakness_premise": nil, "label_limits": nil, "review_status": "unreviewed",
			"generation": c.Generation(), "pair_id": nilIfEmpty(c.PairID), "parent_id": nilIfEmpty(c.ParentID),
			"split": c.Split, "split_group": "g-1", "content_hash": contentHash(pairs), "structure_hash": strings.Repeat("0", 64),
		})
	}
	manifest := map[string]any{
		"manifest_version": 1, "kind": "export", "format": "metadata", "schema_version": 1,
		"corpus_version": "0.1.0", "generator_version": "0.1.0", "template_version": 1,
		"config_hash": x.Manifest.ConfigHash, "seed": 0, "holdout": map[string]any{"key_id": nil, "included": false},
		"counts": map[string]any{"cases": len(records)},
	}
	if mutate != nil {
		mutate(records, manifest)
	}
	var data []byte
	for _, r := range records {
		b, _ := json.Marshal(r)
		data = append(append(data, b...), '\n')
	}
	writeFile(t, filepath.Join(dir, "eval-metadata.jsonl"), data)
	if _, set := manifest["files"]; !set {
		manifest["files"] = []map[string]any{{"path": "eval-metadata.jsonl", "sha256": sum(data), "bytes": len(data), "cases": len(records)}}
	}
	b, _ := json.MarshalIndent(manifest, "", "  ")
	writeFile(t, filepath.Join(dir, "manifest.json"), b)
	return dir
}

func nilIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func loadedBasic(t *testing.T) *treeExport {
	t.Helper()
	x, err := loadExport(writeExport(t, basic(), nil))
	if err != nil {
		t.Fatal(err)
	}
	return x
}

func TestContentHashIsTheCorpusToolsHash(t *testing.T) {
	// The value is what corpus.hashing.content_hash returns for the same files: the sha256 of the
	// canonical JSON of the sorted (path, content) pairs. The text holds what an encoder usually
	// gets wrong: non-ASCII text, quotes, a backslash, <>&, U+2028, DEL and control characters.
	files := [][2]string{{"b.py", "x = 1\n"}, {"a.py", "é\t\"q\" \\ <>&/ \u2028 \x01 日本\n\x7f\x0c\x08\r"}}
	const want = "89fde2a4b5af089ee150b1be7e92757ecbbb4abf663919614dabe30f1ecc78ba"
	if got := contentHash(files); got != want {
		t.Fatalf("hash %s, want %s", got, want)
	}
	if got := contentHash([][2]string{files[1], files[0]}); got != want {
		t.Fatalf("the order of the files changed the hash: %s", got)
	}
	if contentHash([][2]string{{"a.py", "é"}, files[0]}) == want {
		t.Fatal("the hash ignores the content")
	}
}

func TestLoadMetadataJoinsTheTreeExport(t *testing.T) {
	x := loadedBasic(t)
	m, err := loadMetadata(metaFor(t, x, nil), x)
	if err != nil {
		t.Fatal(err)
	}
	if len(m.byID) != 5 || m.Info.Cases != 5 || m.Info.FileSHA256 == "" {
		t.Fatalf("%d records, info %+v", len(m.byID), m.Info)
	}
	r := m.byID["c-00000000000000000001"]
	if r == nil || r.DataFlow != "local-chain" || r.ControlFlow != "branch" || r.ProjectStructure != "single" || r.InputChannel != "query" {
		t.Fatalf("record %+v", r)
	}
}

func TestLoadMetadataRefusesWhatDoesNotJoin(t *testing.T) {
	for _, tt := range []struct {
		name   string
		mutate func(records []map[string]any, manifest map[string]any)
		want   string
	}{
		{"another manifest version", func(r []map[string]any, m map[string]any) { m["manifest_version"] = 2 }, "manifest_version"},
		{"another schema version", func(r []map[string]any, m map[string]any) { m["schema_version"] = 2 }, "schema_version"},
		{"not a metadata export", func(r []map[string]any, m map[string]any) { m["format"] = "tree" }, "metadata export"},
		{"holdout", func(r []map[string]any, m map[string]any) { m["holdout"] = map[string]any{"included": true} }, "holdout"},
		{"another configuration", func(r []map[string]any, m map[string]any) { m["config_hash"] = strings.Repeat("e", 64) }, "config_hash"},
		{"a record is missing", func(r []map[string]any, m map[string]any) {
			r[4] = r[0]
		}, "duplicate"},
		{"an unknown case", func(r []map[string]any, m map[string]any) { r[0]["id"] = "c-ffffffffffffffffffff" }, "not in the tree export"},
		{"another label", func(r []map[string]any, m map[string]any) { r[0]["label"] = "safe" }, "label"},
		{"another weakness", func(r []map[string]any, m map[string]any) { r[0]["cwe"] = "CWE-78" }, "cwe"},
		{"another language", func(r []map[string]any, m map[string]any) { r[0]["language"] = "java" }, "language"},
		{"another split", func(r []map[string]any, m map[string]any) { r[0]["split"] = "regression" }, "split"},
		{"another content", func(r []map[string]any, m map[string]any) { r[0]["content_hash"] = strings.Repeat("0", 64) }, "content_hash"},
		{"another parent", func(r []map[string]any, m map[string]any) { r[2]["parent_id"] = "c-00000000000000000002" }, "parent_id"},
		{"a count that differs", func(r []map[string]any, m map[string]any) {
			m["counts"] = map[string]any{"cases": 9}
		}, "counts.cases"},
		{"a damaged file", func(r []map[string]any, m map[string]any) {
			m["files"] = []map[string]any{{"path": "eval-metadata.jsonl", "sha256": strings.Repeat("a", 64), "bytes": 1, "cases": 5}}
		}, "does not match the manifest"},
		{"an extra file", func(r []map[string]any, m map[string]any) {
			m["files"] = []map[string]any{{"path": "eval-metadata.jsonl", "sha256": strings.Repeat("a", 64), "bytes": 1, "cases": 5}, {"path": "../x", "sha256": strings.Repeat("a", 64), "bytes": 1}}
		}, "invalid path"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			x := loadedBasic(t)
			_, err := loadMetadata(metaFor(t, x, tt.mutate), x)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("got %v, want an error about %q", err, tt.want)
			}
		})
	}
}

func TestLoadMetadataRefusesAnUnlistedFile(t *testing.T) {
	x := loadedBasic(t)
	dir := metaFor(t, x, nil)
	writeFile(t, filepath.Join(dir, "notes.txt"), []byte("x"))
	if _, err := loadMetadata(dir, x); err == nil || !strings.Contains(err.Error(), "not in the manifest") {
		t.Fatalf("got %v", err)
	}
}

func TestMetadataIsNeverPartOfATreeExport(t *testing.T) {
	// A tree export that holds the metadata file is refused by the loader, so the file cannot
	// travel inside what a tool is given.
	dir := writeExport(t, basic(), nil)
	x, err := loadExport(dir)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "eval-metadata.jsonl"), []byte("{}\n"))
	if _, err := loadExport(dir); err == nil || !strings.Contains(err.Error(), "not in the manifest") {
		t.Fatalf("got %v", err)
	}
	_ = x
}

func TestOpenCorpusJoinsTheMetadataAndNeverStagesIt(t *testing.T) {
	treeDir := writeExport(t, basic(), nil)
	x, err := loadExport(treeDir)
	if err != nil {
		t.Fatal(err)
	}
	metaDir := metaFor(t, x, nil)
	e := &env{cache: t.TempDir()}
	c := &corpus{Name: "lc", Kind: kindLafkeCorpus, Pin: pinFor(t, treeDir)}
	units, opened, err := e.openCorpus(c, treeDir, metaDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, cs := range opened.Cases {
		if cs.Meta == nil || cs.Meta.ID != cs.ID {
			t.Fatalf("case %s has metadata %+v", cs.ID, cs.Meta)
		}
	}
	if opened.info().Metadata == nil || opened.info().Metadata.Cases != 5 {
		t.Fatalf("info %+v", opened.info().Metadata)
	}
	for _, u := range units {
		entries, _ := os.ReadDir(u.Dir)
		for _, en := range entries {
			if strings.Contains(en.Name(), "metadata") || en.Name() == "manifest.json" {
				t.Fatalf("%s holds %s", u.Dir, en.Name())
			}
		}
	}
	// The pin names the metadata too, and refuses other metadata.
	pin := pinOf(opened, "default")
	if pin.MetadataDigest == "" {
		t.Fatal("the pin of an export with metadata has no metadata_digest")
	}
	c.Pin = pin
	if _, _, err := e.openCorpus(c, treeDir, metaDir); err != nil {
		t.Fatal(err)
	}
	other := metaFor(t, x, func(r []map[string]any, m map[string]any) { r[0]["data_flow"] = "closure" })
	if _, _, err := e.openCorpus(c, treeDir, other); err == nil || !strings.Contains(err.Error(), "not the pinned one") {
		t.Fatalf("got %v", err)
	}
}

// BENCH_CORPUS_TREE and BENCH_CORPUS_META name a tree export and its metadata export written by
// the corpus tool. The test shows that the real files, not only the synthetic ones above, load,
// join and hash to the same content.
func TestARealCorpusExportJoinsItsMetadata(t *testing.T) {
	tree, meta := os.Getenv("BENCH_CORPUS_TREE"), os.Getenv("BENCH_CORPUS_META")
	if tree == "" || meta == "" {
		t.Skip("BENCH_CORPUS_TREE and BENCH_CORPUS_META are not set")
	}
	x, err := loadExport(tree)
	if err != nil {
		t.Fatal(err)
	}
	if err := x.attachMetadata(meta, nil); err != nil {
		t.Fatal(err)
	}
	if x.Metadata.Info.Cases != len(x.Cases) {
		t.Fatalf("%d records for %d cases", x.Metadata.Info.Cases, len(x.Cases))
	}
}
