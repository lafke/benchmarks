package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
)

// A Lafke corpus tree export is what `corpus export --format tree` writes:
//
//	cases/<id>/<file paths>   the code of each case, and nothing else
//	index.jsonl               what a tool may be told about a case: no label, weakness or split
//	expectations.jsonl        the labels, kept apart from the code
//	manifest.json             versions, configuration, counts, and the sha256 of every file
//
// loadExport reads one and refuses it unless the manifest and every hash in it hold.

const (
	sourceGenerated = "generated"    // generated from the pinned revision of the corpus tool
	sourceLocal     = "local-export" // an export given on the command line
	manifestVersion = 1
	schemaVersion   = 1
)

var (
	caseIDRe    = regexp.MustCompile(`^c-[0-9a-f]{20}$`)
	iacIDRe     = regexp.MustCompile(`^iac-[0-9a-f]{16}$`)
	corpusCWERe = regexp.MustCompile(`^CWE-[0-9]+$`)
	sha256Re    = regexp.MustCompile(`^[0-9a-f]{64}$`)
	statuses    = []string{"vulnerable", "safe", "unknown"}
	scoredIn    = []string{"development", "regression", "evaluation"}
	rootFiles   = []string{"index.jsonl", "expectations.jsonl"}
)

// exportManifest is the part of manifest.json that the benchmark reads. The holdout key id is
// deliberately not decoded: nothing here can carry it into a result.
type exportManifest struct {
	ManifestVersion  int    `json:"manifest_version"`
	Kind             string `json:"kind"`
	Format           string `json:"format"`
	CorpusVersion    string `json:"corpus_version"`
	SchemaVersion    int    `json:"schema_version"`
	GeneratorVersion string `json:"generator_version"`
	TemplateVersion  int    `json:"template_version"`
	SourceRevision   struct {
		Git   *string `json:"git"`
		Dirty *bool   `json:"dirty"`
	} `json:"source_revision"`
	Config     map[string]any `json:"config"`
	ConfigHash string         `json:"config_hash"`
	Seed       *int64         `json:"seed"`
	Holdout    struct {
		Included bool `json:"included"`
	} `json:"holdout"`
	Splits map[string]int `json:"splits"`
	Counts struct {
		Cases    *int           `json:"cases"`
		Files    int            `json:"files"`
		ByStatus map[string]int `json:"by_status"`
	} `json:"counts"`
	Files []exportFile `json:"files"`

	// An infrastructure export (kind iac-export) has no seed or configuration: its catalog is
	// fixed by the corpus version, and it states the digest of its own files.
	IaCVersion  int    `json:"iac_version"`
	FilesDigest string `json:"files_digest"`
}

type exportFile struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Bytes  int64  `json:"bytes"`
	Cases  *int   `json:"cases,omitempty"`
}

type entrypoint struct {
	File     string `json:"file"`
	Function string `json:"function"`
	Kind     string `json:"kind"`
}

type caseLocation struct {
	ID        string `json:"id"`
	Role      string `json:"role"`
	File      string `json:"file"`
	StartLine int    `json:"start_line"`
	EndLine   int    `json:"end_line"`
}

// exportedCase is one case: the index record (what a tool may know) joined with its expectation
// (what only the scorer may know).
type exportedCase struct {
	ID          string
	Framework   string
	Language    string
	Entrypoints []entrypoint
	Files       []string // paths relative to the case directory

	CWE       string
	Category  string
	Status    string
	Expected  []caseLocation // the locations the label is about
	LabelBase string
	PairID    string
	ParentID  string
	Split     string

	// Meta is the evaluation metadata of the case, when it was given. Only the scorer reads it.
	Meta *caseMeta
}

// Generation is how the case was made: written by a template, or derived from a parent.
func (c *exportedCase) Generation() string {
	if c.ParentID == "" {
		return "template"
	}
	return "transformation"
}

type treeExport struct {
	Dir string
	// Source says where the export came from: sourceGenerated or sourceLocal.
	Source      string
	Manifest    exportManifest
	ManifestSHA string // sha256 of manifest.json
	FilesDigest string // see filesDigest
	Cases       []*exportedCase
	byID        map[string]*exportedCase
	// IaC is true for the infrastructure fixtures (`corpus iac export`): cases are configuration
	// files, with no language or framework, and an id of the form iac-<hex>.
	IaC bool
	// Metadata is the evaluation metadata, when it was given with the export.
	Metadata *metadataExport
}

type indexRecord struct {
	ID          string       `json:"id"`
	Format      string       `json:"format"` // an infrastructure case
	Language    string       `json:"language"`
	Framework   string       `json:"framework"`
	Entrypoints []entrypoint `json:"entrypoints"`
	Files       []string     `json:"files"`
}

type expectationRecord struct {
	ID          string         `json:"id"`
	Rule        string         `json:"rule"`   // an infrastructure case
	Format      string         `json:"format"` // an infrastructure case
	ContentHash string         `json:"content_hash"`
	CWE         string         `json:"cwe"`
	Category    string         `json:"category"`
	Status      string         `json:"status"`
	Expected    []string       `json:"expected_locations"`
	Locations   []caseLocation `json:"locations"`
	LabelBase   string         `json:"label_basis"`
	PairID      *string        `json:"pair_id"`
	ParentID    *string        `json:"parent_id"`
	Split       string         `json:"split"`
}

// filesDigest identifies the content of an export: the sha256 over one line per file of the
// manifest, "<path> NUL <sha256> NUL <bytes> LF", in the order of the paths. Two exports with
// the same digest hold the same bytes, whatever revision or machine wrote them.
func filesDigest(files []exportFile) string {
	sorted := slices.Clone(files)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Path < sorted[j].Path })
	h := sha256.New()
	for _, f := range sorted {
		fmt.Fprintf(h, "%s\x00%s\x00%d\n", f.Path, f.SHA256, f.Bytes)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func sum(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func hashFile(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	return hex.EncodeToString(h.Sum(nil)), n, err
}

func decodeLines[T any](data []byte, name string) ([]T, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	var out []T
	for {
		var v T
		if err := dec.Decode(&v); err == io.EOF {
			return out, nil
		} else if err != nil {
			return nil, fmt.Errorf("%s: record %d: %w", name, len(out)+1, err)
		}
		out = append(out, v)
	}
}

// loadExport reads the tree export in dir and verifies it.
func loadExport(dir string) (*treeExport, error) {
	raw, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", dir, err)
	}
	x := &treeExport{Dir: dir, ManifestSHA: sum(raw), byID: map[string]*exportedCase{}}
	if err := json.Unmarshal(raw, &x.Manifest); err != nil {
		return nil, fmt.Errorf("manifest.json: %w", err)
	}
	m := &x.Manifest
	if m.Kind == "iac-export" {
		return x.loadIaC()
	}
	switch {
	case m.ManifestVersion != manifestVersion:
		return nil, fmt.Errorf("manifest.json: manifest_version %d is not supported (want %d)", m.ManifestVersion, manifestVersion)
	case m.SchemaVersion != schemaVersion:
		return nil, fmt.Errorf("manifest.json: schema_version %d is not supported (want %d)", m.SchemaVersion, schemaVersion)
	case m.Kind != "export" || m.Format != "tree":
		return nil, fmt.Errorf("manifest.json: kind %q and format %q: a tree export is needed (corpus export --format tree)", m.Kind, m.Format)
	case m.Holdout.Included:
		return nil, fmt.Errorf("manifest.json: the export includes holdout cases, which are never scored here: export without --include-holdout")
	case !sha256Re.MatchString(m.ConfigHash):
		return nil, fmt.Errorf("manifest.json: config_hash is not a sha256")
	case m.Seed == nil:
		return nil, fmt.Errorf("manifest.json: seed is missing")
	case m.Counts.Cases == nil:
		return nil, fmt.Errorf("manifest.json: counts.cases is missing")
	}
	if err := x.verifyFiles(); err != nil {
		return nil, err
	}
	x.FilesDigest = filesDigest(m.Files)
	if err := x.readCases(); err != nil {
		return nil, err
	}
	return x, nil
}

// verifyFiles checks every file the manifest lists, and that the directory holds nothing else.
func (x *treeExport) verifyFiles() error {
	listed := map[string]bool{}
	for _, f := range x.Manifest.Files {
		if !x.validExportPath(f.Path) {
			return fmt.Errorf("manifest.json: invalid path %q", f.Path)
		}
		if listed[f.Path] {
			return fmt.Errorf("manifest.json: duplicate path %q", f.Path)
		}
		listed[f.Path] = true
		if !sha256Re.MatchString(f.SHA256) {
			return fmt.Errorf("%s: sha256 in the manifest is not a sha256", f.Path)
		}
		p := filepath.Join(x.Dir, filepath.FromSlash(f.Path))
		info, err := os.Lstat(p)
		if os.IsNotExist(err) {
			return fmt.Errorf("%s: missing", f.Path)
		} else if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("%s: not a regular file", f.Path)
		}
		got, n, err := hashFile(p)
		if err != nil {
			return err
		}
		if got != f.SHA256 || n != f.Bytes {
			return fmt.Errorf("%s: sha256 %s (%d bytes) does not match the manifest (%s, %d bytes)", f.Path, got, n, f.SHA256, f.Bytes)
		}
	}
	for _, name := range rootFiles {
		if !listed[name] {
			return fmt.Errorf("manifest.json: %s is not listed", name)
		}
	}
	return filepath.WalkDir(x.Dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(x.Dir, p)
		rel = filepath.ToSlash(rel)
		if d.IsDir() || rel == "manifest.json" {
			return nil
		}
		if !listed[rel] {
			return fmt.Errorf("%s: not in the manifest", rel)
		}
		return nil
	})
}

// validExportPath accepts index.jsonl, expectations.jsonl, and cases/<id>/<relative path>.
func (x *treeExport) validExportPath(p string) bool {
	idRe := caseIDRe
	if x.IaC {
		idRe = iacIDRe
	}
	if !fs.ValidPath(p) || strings.Contains(p, `\`) {
		return false
	}
	if slices.Contains(rootFiles, p) {
		return true
	}
	parts := strings.SplitN(p, "/", 3)
	return len(parts) == 3 && parts[0] == "cases" && idRe.MatchString(parts[1])
}

func (x *treeExport) file(name string) *exportFile {
	for i := range x.Manifest.Files {
		if x.Manifest.Files[i].Path == name {
			return &x.Manifest.Files[i]
		}
	}
	return nil
}

func (x *treeExport) readCases() error {
	idxData, err := os.ReadFile(filepath.Join(x.Dir, "index.jsonl"))
	if err != nil {
		return err
	}
	expData, err := os.ReadFile(filepath.Join(x.Dir, "expectations.jsonl"))
	if err != nil {
		return err
	}
	index, err := decodeLines[indexRecord](idxData, "index.jsonl")
	if err != nil {
		return err
	}
	expect, err := decodeLines[expectationRecord](expData, "expectations.jsonl")
	if err != nil {
		return err
	}
	for name, n := range map[string]int{"index.jsonl": len(index), "expectations.jsonl": len(expect)} {
		if f := x.file(name); f.Cases == nil || *f.Cases != n {
			return fmt.Errorf("%s: %d records, the manifest says %v", name, n, f.Cases)
		}
	}
	if len(index) != len(expect) {
		return fmt.Errorf("index.jsonl has %d cases and expectations.jsonl has %d", len(index), len(expect))
	}
	if *x.Manifest.Counts.Cases != len(index) {
		return fmt.Errorf("manifest.json: counts.cases is %d, the export has %d", *x.Manifest.Counts.Cases, len(index))
	}
	onDisk := map[string][]string{}
	for _, f := range x.Manifest.Files {
		if rest, ok := strings.CutPrefix(f.Path, "cases/"); ok {
			id, name, _ := strings.Cut(rest, "/")
			onDisk[id] = append(onDisk[id], name)
		}
	}
	for i, ix := range index {
		e := expect[i]
		idRe := caseIDRe
		if x.IaC {
			idRe = iacIDRe
		}
		if !idRe.MatchString(ix.ID) {
			return fmt.Errorf("index.jsonl: invalid id %q", ix.ID)
		}
		if ix.ID != e.ID {
			return fmt.Errorf("record %d: index.jsonl has %s, expectations.jsonl has %s", i+1, ix.ID, e.ID)
		}
		if _, dup := x.byID[ix.ID]; dup {
			return fmt.Errorf("duplicate case %s", ix.ID)
		}
		c := &exportedCase{
			ID: ix.ID, Framework: ix.Framework, Language: ix.Language, Entrypoints: ix.Entrypoints,
			Files: slices.Clone(ix.Files), CWE: e.CWE, Category: e.Category, Status: e.Status,
			LabelBase: e.LabelBase, Split: e.Split,
		}
		if x.IaC {
			// A configuration case has no language of its own: its format is what a tool needs to
			// know, and its rule is its category.
			c.Language, c.Framework, c.Category = "iac", ix.Format, e.Rule
			if ix.Format == "" || e.Rule == "" || e.Format != ix.Format {
				return fmt.Errorf("case %s: format %q (index) and %q (expectations), rule %q", c.ID, ix.Format, e.Format, e.Rule)
			}
		}
		if e.PairID != nil {
			c.PairID = *e.PairID
		}
		if e.ParentID != nil {
			c.ParentID = *e.ParentID
		}
		sort.Strings(c.Files)
		want := slices.Clone(onDisk[c.ID])
		sort.Strings(want)
		if len(c.Files) == 0 || !slices.Equal(c.Files, want) {
			return fmt.Errorf("case %s: index.jsonl lists %v but the manifest has files %v", c.ID, c.Files, want)
		}
		if err := c.check(e); err != nil {
			return err
		}
		x.Cases = append(x.Cases, c)
		x.byID[c.ID] = c
	}
	for _, c := range x.Cases {
		if c.ParentID == "" {
			continue
		}
		p := x.byID[c.ParentID]
		switch {
		case p == nil:
			return fmt.Errorf("case %s: parent %s is not in the export", c.ID, c.ParentID)
		case p.ParentID != "":
			return fmt.Errorf("case %s: parent %s is itself derived", c.ID, c.ParentID)
		}
	}
	return x.checkCounts()
}

// check validates the expectation of one case against its files.
func (c *exportedCase) check(e expectationRecord) error {
	if !slices.Contains(statuses, c.Status) {
		return fmt.Errorf("case %s: unknown status %q", c.ID, c.Status)
	}
	if c.Split == "holdout" {
		return fmt.Errorf("case %s is in the holdout split, which is never scored here", c.ID)
	}
	if !slices.Contains(scoredIn, c.Split) {
		return fmt.Errorf("case %s: unknown split %q", c.ID, c.Split)
	}
	if !corpusCWERe.MatchString(c.CWE) {
		return fmt.Errorf("case %s: cwe %q is not of the form CWE-<n>", c.ID, c.CWE)
	}
	if c.ParentID == c.ID {
		return fmt.Errorf("case %s is its own parent", c.ID)
	}
	if len(e.Expected) == 0 && !(c.Language == "iac" && c.Status == "unknown") {
		return fmt.Errorf("case %s: no expected location", c.ID)
	}
	for _, id := range e.Expected {
		i := slices.IndexFunc(e.Locations, func(l caseLocation) bool { return l.ID == id })
		if i < 0 {
			return fmt.Errorf("case %s: expected location %q is not in locations", c.ID, id)
		}
		l := e.Locations[i]
		if !slices.Contains(c.Files, l.File) || l.StartLine < 1 || l.EndLine < l.StartLine {
			return fmt.Errorf("case %s: location %q (%s:%d-%d) is not inside the case", c.ID, id, l.File, l.StartLine, l.EndLine)
		}
		c.Expected = append(c.Expected, l)
	}
	return nil
}

// checkCounts compares what the manifest says with what the records hold.
func (x *treeExport) checkCounts() error {
	status, splits := map[string]int{}, map[string]int{}
	for _, c := range x.Cases {
		status[c.Status]++
		splits[c.Split]++
	}
	if !equalCounts(status, x.Manifest.Counts.ByStatus) {
		return fmt.Errorf("manifest.json: counts.by_status %v, the export has %v", x.Manifest.Counts.ByStatus, status)
	}
	if !equalCounts(splits, x.Manifest.Splits) {
		return fmt.Errorf("manifest.json: splits %v, the export has %v", x.Manifest.Splits, splits)
	}
	return nil
}

func equalCounts(a, b map[string]int) bool {
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	for k, v := range b {
		if a[k] != v {
			return false
		}
	}
	return true
}

// corpusPin fixes what a corpora.json entry of kind lafke-corpus evaluates. The export is
// accepted only if it matches: the same configuration and seed, and the same bytes.
type corpusPin struct {
	// Suite is the suite the corpus tool is asked to generate. It is only used to generate: an
	// export given on the command line is identified by ConfigHash.
	Suite         string `json:"suite"`
	Seed          *int64 `json:"seed,omitempty"`
	ConfigHash    string `json:"config_hash,omitempty"`
	FilesDigest   string `json:"files_digest"`
	Cases         int    `json:"cases"`
	CorpusVersion string `json:"corpus_version"`

	// Language and Generator are given to the corpus tool when it generates: --language and
	// --generator. They are empty for the classic Python default suite, which needs neither. A
	// pin that sets them is also checked against the configuration the manifest records.
	Language  string `json:"language,omitempty"`
	Generator string `json:"generator,omitempty"`
	// The versions that wrote the export. A pin that sets one refuses an export of another; the
	// pins of the first entries leave them out and keep accepting what they accepted.
	GeneratorVersion string `json:"generator_version,omitempty"`
	SchemaVersion    int    `json:"schema_version,omitempty"`
	TemplateVersion  int    `json:"template_version,omitempty"`
	// MetadataDigest is the sha256 of eval-metadata.jsonl. It fixes how the cases are sliced, as
	// FilesDigest fixes what they are. It is checked whenever the metadata is loaded.
	MetadataDigest string `json:"metadata_digest,omitempty"`
}

// corpusLanguages are the values of `corpus generate --language`, less "all".
var corpusLanguages = []string{"python", "typescript", "javascript", "go", "php", "csharp", "java", "kotlin", "ruby", "tsx"}

// corpusGenerators are the values of `corpus generate --generator`.
var corpusGenerators = []string{"classic", "scenario"}

func (p *corpusPin) validate() error { return p.validateFor(kindLafkeCorpus) }

// validateFor checks a pin for an entry of the given kind. The pin of an infrastructure corpus
// has no seed and no configuration: its content is fixed by the corpus revision, and by the digest.
func (p *corpusPin) validateFor(kind string) error {
	if kind == kindLafkeCorpusIaC && p != nil {
		switch {
		case p.Suite != "iac" || p.Seed != nil || p.ConfigHash != "" || p.Language != "" || p.Generator != "":
			return fmt.Errorf("an infrastructure pin has the suite iac and no seed, configuration, language or generator")
		case !sha256Re.MatchString(p.FilesDigest):
			return fmt.Errorf("pin.files_digest must be a sha256")
		case p.Cases < 1:
			return fmt.Errorf("pin.cases must be positive")
		case p.CorpusVersion == "":
			return fmt.Errorf("pin.corpus_version is missing")
		}
		return nil
	}
	switch {
	case p == nil:
		return fmt.Errorf("pin is missing")
	case p.Suite == "":
		return fmt.Errorf("pin.suite is missing")
	case p.Seed == nil:
		return fmt.Errorf("pin.seed is missing")
	case !sha256Re.MatchString(p.ConfigHash):
		return fmt.Errorf("pin.config_hash must be a sha256")
	case !sha256Re.MatchString(p.FilesDigest):
		return fmt.Errorf("pin.files_digest must be a sha256")
	case p.Cases < 1:
		return fmt.Errorf("pin.cases must be positive")
	case p.CorpusVersion == "":
		return fmt.Errorf("pin.corpus_version is missing")
	case p.Language != "" && !slices.Contains(corpusLanguages, p.Language):
		return fmt.Errorf("pin.language %q is not one of %s", p.Language, strings.Join(corpusLanguages, ", "))
	case p.Generator != "" && !slices.Contains(corpusGenerators, p.Generator):
		return fmt.Errorf("pin.generator %q is not one of %s", p.Generator, strings.Join(corpusGenerators, ", "))
	case p.SchemaVersion < 0 || p.TemplateVersion < 0:
		return fmt.Errorf("pin.schema_version and pin.template_version must not be negative")
	}
	return nil
}

// checkPin refuses an export that is not the one pinned.
func (x *treeExport) checkPin(p *corpusPin) error {
	m := &x.Manifest
	var diffs []string
	if x.IaC != (p.Suite == "iac") {
		return fmt.Errorf("the export is not the pinned one: it is an infrastructure export: %v, the pin's suite is %q", x.IaC, p.Suite)
	}
	if !x.IaC {
		if *m.Seed != *p.Seed {
			diffs = append(diffs, fmt.Sprintf("seed is %d, pinned %d", *m.Seed, *p.Seed))
		}
		if m.ConfigHash != p.ConfigHash {
			diffs = append(diffs, fmt.Sprintf("config_hash is %s, pinned %s", m.ConfigHash, p.ConfigHash))
		}
	}
	if x.FilesDigest != p.FilesDigest {
		diffs = append(diffs, fmt.Sprintf("files_digest is %s, pinned %s", x.FilesDigest, p.FilesDigest))
	}
	if len(x.Cases) != p.Cases {
		diffs = append(diffs, fmt.Sprintf("cases is %d, pinned %d", len(x.Cases), p.Cases))
	}
	if m.CorpusVersion != p.CorpusVersion {
		diffs = append(diffs, fmt.Sprintf("corpus_version is %s, pinned %s", m.CorpusVersion, p.CorpusVersion))
	}
	if p.GeneratorVersion != "" && m.GeneratorVersion != p.GeneratorVersion {
		diffs = append(diffs, fmt.Sprintf("generator_version is %s, pinned %s", m.GeneratorVersion, p.GeneratorVersion))
	}
	if p.SchemaVersion != 0 && m.SchemaVersion != p.SchemaVersion {
		diffs = append(diffs, fmt.Sprintf("schema_version is %d, pinned %d", m.SchemaVersion, p.SchemaVersion))
	}
	if p.TemplateVersion != 0 && m.TemplateVersion != p.TemplateVersion {
		diffs = append(diffs, fmt.Sprintf("template_version is %d, pinned %d", m.TemplateVersion, p.TemplateVersion))
	}
	if p.Language != "" && m.configString("language", "python") != p.Language {
		diffs = append(diffs, fmt.Sprintf("language is %s, pinned %s", m.configString("language", "python"), p.Language))
	}
	if p.Generator != "" && m.configString("generator", "classic") != p.Generator {
		diffs = append(diffs, fmt.Sprintf("generator is %s, pinned %s", m.configString("generator", "classic"), p.Generator))
	}
	if len(diffs) > 0 {
		return fmt.Errorf("the export is not the pinned one: %s", strings.Join(diffs, "; "))
	}
	return nil
}

// configString is a string of the generation configuration the manifest records, or other when
// the configuration does not have it (the classic generator and Python are the defaults).
func (m *exportManifest) configString(key, other string) string {
	if v, ok := m.Config[key].(string); ok && v != "" {
		return v
	}
	return other
}

// checkGenerated refuses an export that was generated here but not by the pinned revision of the
// corpus tool, or by a tree with uncommitted changes. A local export is not held to this: its
// content is checked by the pin, and its revision is only reported.
func (x *treeExport) checkGenerated(rev string) error {
	if x.IaC {
		return nil // an infrastructure export does not record the revision; its digest is pinned
	}
	g, dirty := x.Manifest.SourceRevision.Git, x.Manifest.SourceRevision.Dirty
	switch {
	case g == nil || *g != rev:
		return fmt.Errorf("the export was written by revision %s, not the pinned %s", valueOr(g, "unknown"), rev)
	case dirty == nil || *dirty:
		return fmt.Errorf("the export was written from a tree with uncommitted changes")
	}
	return nil
}

const (
	kindLafkeCorpusIaC = "lafke-corpus-iac"
	iacVersion         = 1
)

// iacContentHash is the content_hash of an infrastructure case: the sha256 of the canonical JSON
// of its rule and the sha256 of each of its files, in the order of index.jsonl.
func iacContentHash(rule string, fileSums []string) string {
	var b strings.Builder
	b.WriteByte('[')
	pyJSONString(&b, rule)
	b.WriteString(",[")
	for i, s := range fileSums {
		if i > 0 {
			b.WriteByte(',')
		}
		pyJSONString(&b, s)
	}
	b.WriteString("]]")
	return sum([]byte(b.String()))
}

// loadIaC reads an infrastructure export: `corpus iac export`. It has the shape of a source
// export, so the files, the cases and their locations are read and checked by the same code; only
// its manifest and its ids differ.
func (x *treeExport) loadIaC() (*treeExport, error) {
	x.IaC = true
	m := &x.Manifest
	switch {
	case m.Format != "tree":
		return nil, fmt.Errorf("manifest.json: format %q: a tree export is needed (corpus iac export)", m.Format)
	case m.SchemaVersion != schemaVersion:
		return nil, fmt.Errorf("manifest.json: schema_version %d is not supported (want %d)", m.SchemaVersion, schemaVersion)
	case m.IaCVersion != iacVersion:
		return nil, fmt.Errorf("manifest.json: iac_version %d is not supported (want %d)", m.IaCVersion, iacVersion)
	case m.Counts.Cases == nil:
		return nil, fmt.Errorf("manifest.json: counts.cases is missing")
	}
	if err := x.verifyFiles(); err != nil {
		return nil, err
	}
	x.FilesDigest = filesDigest(m.Files)
	if m.FilesDigest != x.FilesDigest {
		return nil, fmt.Errorf("manifest.json: files_digest is %s, the files hash to %s", m.FilesDigest, x.FilesDigest)
	}
	if err := x.readCases(); err != nil {
		return nil, err
	}
	return x, x.checkIaCContent()
}

// checkIaCContent recomputes the content hash of every case from its files.
func (x *treeExport) checkIaCContent() error {
	expData, err := os.ReadFile(filepath.Join(x.Dir, "expectations.jsonl"))
	if err != nil {
		return err
	}
	records, err := decodeLines[expectationRecord](expData, "expectations.jsonl")
	if err != nil {
		return err
	}
	sums := map[string]string{}
	for _, f := range x.Manifest.Files {
		sums[f.Path] = f.SHA256
	}
	idxData, err := os.ReadFile(filepath.Join(x.Dir, "index.jsonl"))
	if err != nil {
		return err
	}
	index, err := decodeLines[indexRecord](idxData, "index.jsonl")
	if err != nil {
		return err
	}
	for i, r := range records {
		var fileSums []string
		for _, name := range index[i].Files { // the order the corpus tool hashed them in
			fileSums = append(fileSums, sums["cases/"+r.ID+"/"+name])
		}
		if got := iacContentHash(r.Rule, fileSums); got != r.ContentHash {
			return fmt.Errorf("case %s: content_hash is %s, the files hash to %s", r.ID, r.ContentHash, got)
		}
	}
	return nil
}
