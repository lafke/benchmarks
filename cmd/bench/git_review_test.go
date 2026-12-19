package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDamagedCheckout(t *testing.T) {
	dir := t.TempDir()
	run := func(args ...string) string {
		t.Helper()
		out, err := git(dir, args...)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	run("init", "-q")
	for _, name := range []string{"one", "two"} {
		writeFile(t, filepath.Join(dir, name, "source"), []byte(name))
	}
	run("add", ".")
	run("-c", "user.name=Test", "-c", "user.email=test@example.invalid", "-c", "commit.gpgSign=false", "commit", "-qm", "test: create local checkout fixture")
	rev := run("rev-parse", "HEAD")
	e := &env{cache: t.TempDir(), sem: make(chan struct{}, 1)}
	check := func(sparse []string) error { return e.fetchRepo(dir, "unused", rev, sparse) }
	if err := check(nil); err != nil {
		t.Fatal(err)
	}
	run("sparse-checkout", "set", "one")
	if check(nil) == nil || check([]string{"two"}) == nil {
		t.Fatal("accepted wrong sparse selection")
	}
	if err := check([]string{"one"}); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, "one", "source")); err != nil {
		t.Fatal(err)
	}
	if check([]string{"one"}) == nil {
		t.Fatal("accepted missing source")
	}
}
