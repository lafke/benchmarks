package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

const kindLafkeCorpus = "lafke-corpus"

// check validates a lafke-corpus entry of corpora.json.
func (lafkeCorpusSuite) check(c *corpus) error {
	if c.Repo == "" {
		return fmt.Errorf("repo is missing: it names where the corpus tool is fetched at rev")
	}
	return c.Pin.validateFor(c.Kind)
}

// prepare verifies the export, either the one given with -corpus-export or the one generated
// from the pinned revision of the corpus tool, and makes every case a unit.
func (lafkeCorpusSuite) prepare(e *env, c *corpus) ([]unit, error) {
	dir, source := e.exports[c.Name], sourceLocal
	metaDir := e.metadata[c.Name]
	if dir == "" {
		var err error
		if dir, metaDir, err = e.generateExport(c); err != nil {
			return nil, err
		}
		source = sourceGenerated
	} else {
		abs, err := filepath.Abs(dir)
		if err != nil {
			return nil, err
		}
		dir = abs
	}
	if metaDir != "" {
		abs, err := filepath.Abs(metaDir)
		if err != nil {
			return nil, err
		}
		metaDir = abs
	}
	units, x, err := e.openCorpus(c, dir, metaDir)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", dir, err)
	}
	if source == sourceGenerated {
		if err := x.checkGenerated(c.Rev); err != nil {
			return nil, err
		}
	}
	x.Source = source
	if g := x.Manifest.SourceRevision.Git; source == sourceLocal && (g == nil || *g != c.Rev) {
		// The content is the pinned content, so the scores are comparable; the history is not.
		logf("%s: the local export was written by revision %s, the pin names %s", c.Name, valueOr(g, "unknown"), c.Rev)
	}
	return units, nil
}

func valueOr(s *string, other string) string {
	if s == nil {
		return other
	}
	return *s
}

// corpusToolCommands are the arguments of uv that generate the pinned configuration into gen,
// check it, and export it as a tree. No holdout key is given: the corpus is public, and
// the export is refused if it holds a holdout case.
func corpusToolCommands(src, gen, export, metadata string, p *corpusPin) [][]string {
	if p.Suite == "iac" { // the infrastructure fixtures are a fixed catalog: nothing to generate or seed
		return [][]string{{"run", "--locked", "--project", src, "corpus", "iac", "export", "--out", export}}
	}
	base := []string{"run", "--locked", "--project", src, "corpus"}
	cmd := func(args ...string) []string { return append(append([]string{}, base...), args...) }
	generate := cmd("generate", "--suite", p.Suite, "--seed", strconv.FormatInt(*p.Seed, 10), "--out", gen)
	if p.Language != "" {
		generate = append(generate, "--language", p.Language)
	}
	if p.Generator != "" {
		generate = append(generate, "--generator", p.Generator)
	}
	return [][]string{
		append(generate, "--quiet"),
		cmd("validate", gen),
		cmd("export", gen, "--format", "tree", "--out", export),
		// The evaluation metadata is a separate export: a tool is never given it.
		cmd("export", gen, "--format", "metadata", "--out", metadata),
	}
}

// generateExport returns the tree export of the pinned corpus and its evaluation metadata,
// generating them into the cache from the pinned revision of the corpus tool unless exports that
// match the pin are already there.
func (e *env) generateExport(c *corpus) (string, string, error) {
	base := filepath.Join(e.cache, c.Name)
	export, metadata := filepath.Join(base, "export"), filepath.Join(base, "metadata")
	iac := c.Kind == kindLafkeCorpusIaC
	if x, err := loadExport(export); err == nil && x.checkPin(c.Pin) == nil && x.checkGenerated(c.Rev) == nil &&
		(iac || x.attachMetadata(metadata, c.Pin) == nil) {
		if iac {
			return export, "", nil
		}
		return export, metadata, nil
	}
	base = filepath.Join(e.cache, "export-"+cacheKey(c))
	err := e.publish(base, func(tmp string) error {
		_, _, err := e.buildExport(c, tmp)
		return err
	})
	if err != nil {
		return "", "", err
	}
	metadata = filepath.Join(base, "metadata")
	if iac {
		metadata = ""
	}
	return filepath.Join(base, "export"), metadata, nil
}
func (e *env) buildExport(c *corpus, base string) (string, string, error) {
	export, metadata := filepath.Join(base, "export"), filepath.Join(base, "metadata")
	iac := c.Kind == kindLafkeCorpusIaC
	uv, err := exec.LookPath("uv")
	if err != nil {
		return "", "", fmt.Errorf("uv is needed to generate the corpus from %s (https://docs.astral.sh/uv/); or give an export with -corpus-export %s=<directory>", c.Repo, c.Name)
	}
	src, gen := filepath.Join(base, "source"), filepath.Join(base, "generated")
	if err := e.fetchRepo(src, c.Repo, c.Rev, nil); err != nil {
		return "", "", fmt.Errorf("%w (for a repository you cannot fetch, give an export with -corpus-export %s=<directory>)", err, c.Name)
	}
	for _, args := range corpusToolCommands(src, gen, export, metadata, c.Pin) {
		cmd := exec.Command(uv, args...)
		cmd.Env = append(os.Environ(), "UV_NO_PROGRESS=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			return "", "", fmt.Errorf("corpus %s: %w: %s", strings.Join(args[5:7], " "), err, tail(string(out), 2000))
		}
	}
	// The export must be what the pinned revision wrote, not what an earlier checkout left.
	x, err := loadExport(export)
	if err != nil {
		return "", "", err
	}
	if err := x.checkPin(c.Pin); err != nil {
		return "", "", err
	}
	if err := x.checkGenerated(c.Rev); err != nil {
		return "", "", err
	}
	if iac { // fixed catalog: no metadata export, and the pin names the digest of the files
		return export, "", nil
	}
	if err := x.attachMetadata(metadata, c.Pin); err != nil {
		return "", "", err
	}
	return export, metadata, nil
}

func tail(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) > n {
		s = "…" + s[len(s)-n:]
	}
	return s
}

// pinText verifies the export in dir, and its evaluation metadata in metaDir when there is one,
// and returns the pin that names them, for corpora.json. The suite is the one the export was
// generated with; the manifest does not record its name.
func pinText(dir, metaDir, suite string) (string, error) {
	x, err := loadExport(dir)
	if err != nil {
		return "", err
	}
	if metaDir != "" {
		if err := x.attachMetadata(metaDir, nil); err != nil {
			return "", err
		}
	}
	b, err := json.MarshalIndent(pinOf(x, suite), "", "  ")
	return string(b), err
}

func printPin(dir, metaDir, suite string) error {
	text, err := pinText(dir, metaDir, suite)
	if err != nil {
		return err
	}
	fmt.Println(text)
	return nil
}
