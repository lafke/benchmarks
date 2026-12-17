package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// corpusUnit is the Meta of a unit of a Lafke corpus: the case and the export it is from.
type corpusUnit struct {
	export *treeExport
	c      *exportedCase
}

// pinOf is the pin that fits an export, for a maintainer to put in corpora.json.
func pinOf(x *treeExport, suite string) *corpusPin {
	if x.IaC {
		return &corpusPin{Suite: "iac", FilesDigest: x.FilesDigest, Cases: len(x.Cases), CorpusVersion: x.Manifest.CorpusVersion}
	}
	seed := *x.Manifest.Seed
	m := &x.Manifest
	return &corpusPin{
		Suite: suite, Seed: &seed, ConfigHash: m.ConfigHash, FilesDigest: x.FilesDigest,
		Cases: len(x.Cases), CorpusVersion: m.CorpusVersion,
		Language: m.configString("language", "python"), Generator: m.configString("generator", "classic"),
		GeneratorVersion: m.GeneratorVersion, SchemaVersion: m.SchemaVersion, TemplateVersion: m.TemplateVersion,
		MetadataDigest: x.Metadata.digest(),
	}
}

// parseExportFlags reads the name=directory values of -corpus-export and -corpus-metadata.
func parseExportFlags(values []string) (map[string]string, error) {
	out := map[string]string{}
	for _, v := range values {
		name, dir, ok := strings.Cut(v, "=")
		if !ok || name == "" || dir == "" {
			return nil, fmt.Errorf("the flag wants name=directory, got %q", v)
		}
		if _, dup := out[name]; dup {
			return nil, fmt.Errorf("the flag names %q twice", name)
		}
		out[name] = dir
	}
	return out, nil
}

// openCorpus verifies the export in dir against the pin of c and stages its cases, one unit each.
// metaDir is the evaluation metadata of the export, or empty when there is none; it is verified
// and joined to the cases, and is never staged.
func (e *env) openCorpus(c *corpus, dir, metaDir string) ([]unit, *treeExport, error) {
	x, err := loadExport(dir)
	if err != nil {
		return nil, nil, err
	}
	if err := x.checkPin(c.Pin); err != nil {
		return nil, nil, err
	}
	if metaDir != "" {
		if err := x.attachMetadata(metaDir, c.Pin); err != nil {
			return nil, nil, err
		}
	}
	stage := filepath.Join(e.cache, c.Name, "cases")
	if err := x.stage(stage); err != nil {
		return nil, nil, err
	}
	units := make([]unit, 0, len(x.Cases))
	for _, cs := range x.Cases {
		units = append(units, unit{Name: cs.ID, Dir: filepath.Join(stage, cs.ID), Meta: &corpusUnit{x, cs}})
	}
	return units, x, nil
}

// stage copies the files of every case into dest/<id>, and only those. This is all that lafke is
// given: the expectations, the index and the manifest stay in the export. Every file is hashed
// as it is copied and must match the manifest, so the bytes that are analyzed are the bytes that
// were verified. An earlier staging is removed first.
func (x *treeExport) stage(dest string) error {
	if err := os.RemoveAll(dest); err != nil {
		return err
	}
	want := map[string]string{}
	for _, f := range x.Manifest.Files {
		want[f.Path] = f.SHA256
	}
	for _, c := range x.Cases {
		for _, name := range c.Files {
			src := filepath.Join(x.Dir, "cases", c.ID, filepath.FromSlash(name))
			dst := filepath.Join(dest, c.ID, filepath.FromSlash(name))
			if err := copyVerified(src, dst, want["cases/"+c.ID+"/"+name]); err != nil {
				return fmt.Errorf("case %s: %s: %w", c.ID, name, err)
			}
		}
	}
	return nil
}

func copyVerified(src, dst, wantSum string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	h := sha256.New()
	_, err = io.Copy(io.MultiWriter(out, h), in)
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != wantSum {
		return fmt.Errorf("changed while it was read: sha256 %s, the manifest says %s", got, wantSum)
	}
	return nil
}
