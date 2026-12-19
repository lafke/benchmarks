package main

import (
	"flag"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestBinaryPreflight(t *testing.T) {
	if os.Getenv("BENCH_TEST_START") == "1" {
		flag.CommandLine = flag.NewFlagSet("bench", flag.ContinueOnError)
		os.Args = []string{"bench", "-lafke", os.Getenv("BENCH_TEST_CLI"), "-lafke-sha256", strings.Repeat("0", 64), "-cache", t.TempDir(), "-out", t.TempDir(), "-corpora", "../../corpora.json", "-only", "lafke-corpus-smoke", "-runs", "0"}
		if err := run(); err == nil || !strings.Contains(err.Error(), "digest") {
			t.Fatal(err)
		}
		return
	}
	skipWithoutShell(t)
	dir := t.TempDir()
	exe := writeScript(t, dir, "cli", `echo started > "$BENCH_TEST_MARKER"; echo dev`)
	marker := filepath.Join(dir, "marker")
	cmd := exec.Command(os.Args[0], "-test.run=^TestBinaryPreflight$")
	cmd.Env = append(os.Environ(), "BENCH_TEST_START=1", "BENCH_TEST_CLI="+exe, "BENCH_TEST_MARKER="+marker)
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%s %v", b, err)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatal("executed CLI before checking its pin")
	}
}

func TestPrivateBinarySurvivesReplacement(t *testing.T) {
	skipWithoutShell(t)
	dir := t.TempDir()
	original := writeScript(t, dir, "cli", "echo original")
	digest := fileDigest(original)
	copy, err := snapshotExecutable(t.TempDir(), original, digest)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(original, []byte("changed"), 0700); err != nil {
		t.Fatal(err)
	}
	if got, err := output(copy); err != nil || got != "original" {
		t.Fatal(got, err)
	}
	if _, err := snapshotExecutable(t.TempDir(), original, digest); err == nil {
		t.Fatal("accepted replacement")
	}
}
