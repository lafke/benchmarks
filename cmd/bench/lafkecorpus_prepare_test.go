package main

import (
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

func pinFor(t *testing.T, dir string) *corpusPin {
	t.Helper()
	x, err := loadExport(dir)
	if err != nil {
		t.Fatal(err)
	}
	return pinOf(x, "default")
}

func TestPrepareMakesEveryCaseAUnitWithoutLabels(t *testing.T) {
	cases := basic()
	cases[0].files = map[string]string{"app.py": "a\nb\nc\n", "util.py": "x\n"}
	dir := writeExport(t, cases, nil)
	e := &env{cache: t.TempDir()}
	c := &corpus{Name: "lc", Kind: "lafke-corpus", Pin: pinFor(t, dir)}

	units, x, err := e.openCorpus(c, dir, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(units) != len(cases) || len(x.Cases) != len(cases) {
		t.Fatalf("got %d units for %d cases", len(units), len(cases))
	}
	seen := map[string]bool{}
	for _, u := range units {
		if seen[u.Name] || !filepath.IsAbs(u.Dir) || filepath.Base(u.Dir) != u.Name {
			t.Fatalf("unit %+v", u)
		}
		seen[u.Name] = true
	}

	// What the engine is given is exactly the files of the cases, as the manifest hashed them,
	// and nothing that says what a case is: no expectations, no manifest, no index.
	var staged []string
	root := filepath.Dir(units[0].Dir)
	filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			rel, _ := filepath.Rel(root, p)
			staged = append(staged, filepath.ToSlash(rel))
			b, _ := os.ReadFile(p)
			for _, word := range []string{"vulnerable", "safe", "unknown", "CWE-", "expected"} {
				if strings.Contains(string(b), word) {
					t.Errorf("%s contains %q", rel, word)
				}
			}
		}
		return nil
	})
	sort.Strings(staged)
	want := []string{}
	for _, c := range x.Cases {
		for _, f := range c.Files {
			want = append(want, c.ID+"/"+f)
		}
	}
	sort.Strings(want)
	if strings.Join(staged, ",") != strings.Join(want, ",") {
		t.Fatalf("staged files:\n%v\nwant:\n%v", staged, want)
	}
	if strings.HasPrefix(root, dir) {
		t.Fatalf("the cases are staged inside the export (%s)", root)
	}
}

func TestPrepareStagesAgainWhenCalledAgain(t *testing.T) {
	dir := writeExport(t, basic(), nil)
	e := &env{cache: t.TempDir()}
	c := &corpus{Name: "lc", Kind: "lafke-corpus", Pin: pinFor(t, dir)}
	units, _, err := e.openCorpus(c, dir, "")
	if err != nil {
		t.Fatal(err)
	}
	stray := filepath.Join(units[0].Dir, "stray.py")
	writeFile(t, stray, []byte("left over\n"))
	if _, _, err := e.openCorpus(c, dir, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(stray); err == nil {
		t.Fatal("a file that is not part of the case survived a new staging")
	}
}

func TestPrepareRefusesAnExportThatIsNotPinned(t *testing.T) {
	dir := writeExport(t, basic(), nil)
	pin := pinFor(t, dir)
	other := writeExport(t, basic()[:4], nil)
	e := &env{cache: t.TempDir()}
	_, _, err := e.openCorpus(&corpus{Name: "lc", Kind: "lafke-corpus", Pin: pin}, other, "")
	if err == nil || !strings.Contains(err.Error(), "not the pinned one") {
		t.Fatalf("got %v", err)
	}
}

func TestParseExportFlags(t *testing.T) {
	m, err := parseExportFlags([]string{"a=/x/y", "b=rel/dir"})
	if err != nil || m["a"] != "/x/y" || m["b"] != "rel/dir" {
		t.Fatalf("%v, %v", m, err)
	}
	for _, bad := range []string{"", "a", "=dir", "a="} {
		if _, err := parseExportFlags([]string{bad}); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
	if _, err := parseExportFlags([]string{"a=/x", "a=/y"}); err == nil {
		t.Error("a repeated name was accepted")
	}
}
