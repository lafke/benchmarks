package main

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf8"
)

// The evaluation metadata of a Lafke corpus is a second export of the same corpus, written by
// `corpus export --format metadata`:
//
//	eval-metadata.jsonl   one record per case: the axes that group and explain results
//	manifest.json         the same config_hash as the tree export, and the sha256 of the file
//
// It is apart from the tree export on purpose. The tree export holds what a tool may read, and the
// loader refuses any other file in it. The metadata says what a case is about (its data flow, its
// control flow, its layout, the technique of a hard negative), so only the scorer reads it: it
// never reaches the directory that lafke is given, nor its command line. It joins to the tree
// export by id, and by a content hash recomputed from the files.

const (
	metadataFile = "eval-metadata.jsonl"
	metaSchema   = 1
)

// caseMeta is one record of eval-metadata.jsonl, reduced to what scoring groups by. A null axis,
// which does not apply to the case, is the empty string.
type caseMeta struct {
	ID               string
	Language         string
	Framework        string
	CWE              string
	Category         string
	InputChannel     string
	DataFlow         string
	ControlFlow      string
	ProjectStructure string
	HardNegative     string
	ScenarioFamily   string
	Transformations  []string
	UnknownReason    string
	Label            string
	Generation       string
	PairID           string
	ParentID         string
	Split            string
	ContentHash      string
}

type metaRecord struct {
	ID               string   `json:"id"`
	Language         string   `json:"language"`
	Framework        string   `json:"framework"`
	CWE              string   `json:"cwe"`
	Category         string   `json:"category"`
	InputChannel     *string  `json:"input_channel"`
	DataFlow         *string  `json:"data_flow"`
	ControlFlow      *string  `json:"control_flow"`
	ProjectStructure *string  `json:"project_structure"`
	HardNegative     *string  `json:"hard_negative_category"`
	ScenarioFamily   *string  `json:"scenario_family"`
	Transformation   []string `json:"transformation"`
	UnknownReason    *string  `json:"unknown_reason"`
	Label            string   `json:"label"`
	Generation       string   `json:"generation"`
	PairID           *string  `json:"pair_id"`
	ParentID         *string  `json:"parent_id"`
	Split            string   `json:"split"`
	ContentHash      string   `json:"content_hash"`
}

func deref(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

// metadataManifest is the part of its manifest.json that is read.
type metadataManifest struct {
	ManifestVersion int    `json:"manifest_version"`
	Kind            string `json:"kind"`
	Format          string `json:"format"`
	SchemaVersion   int    `json:"schema_version"`
	ConfigHash      string `json:"config_hash"`
	Holdout         struct {
		Included bool `json:"included"`
	} `json:"holdout"`
	Counts struct {
		Cases *int `json:"cases"`
	} `json:"counts"`
	Files []exportFile `json:"files"`
}

// metadataInfo says which metadata was joined, for the result.
type metadataInfo struct {
	Cases          int    `json:"cases"`
	FileSHA256     string `json:"file_sha256"`
	ManifestSHA256 string `json:"manifest_sha256"`
	ConfigHash     string `json:"config_hash"`
	SchemaVersion  int    `json:"schema_version"`
}

type metadataExport struct {
	Dir  string
	Info metadataInfo
	byID map[string]*caseMeta
}

// contentHash is corpus.hashing.content_hash: the sha256 of the canonical JSON of the
// (path, content) pairs sorted by path. The canonical JSON has no whitespace and does not escape
// non-ASCII text, like Python's json.dumps with ensure_ascii=False.
func contentHash(files [][2]string) string {
	sorted := slices.Clone(files)
	slices.SortFunc(sorted, func(a, b [2]string) int {
		if c := strings.Compare(a[0], b[0]); c != 0 {
			return c
		}
		return strings.Compare(a[1], b[1])
	})
	var b strings.Builder
	b.WriteByte('[')
	for i, f := range sorted {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteByte('[')
		pyJSONString(&b, f[0])
		b.WriteByte(',')
		pyJSONString(&b, f[1])
		b.WriteByte(']')
	}
	b.WriteByte(']')
	return sum([]byte(b.String()))
}

func pyJSONString(b *strings.Builder, s string) {
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		default:
			if r < 0x20 {
				fmt.Fprintf(b, `\u%04x`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
}

// loadMetadata reads the evaluation metadata in dir and checks that it describes the tree export
// x: the same configuration, the same cases, the same labels, and the same content.
func loadMetadata(dir string, x *treeExport) (*metadataExport, error) {
	raw, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		return nil, fmt.Errorf("metadata %s: %w", dir, err)
	}
	var m metadataManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("metadata manifest.json: %w", err)
	}
	switch {
	case m.ManifestVersion != manifestVersion:
		return nil, fmt.Errorf("metadata manifest.json: manifest_version %d is not supported (want %d)", m.ManifestVersion, manifestVersion)
	case m.SchemaVersion != metaSchema:
		return nil, fmt.Errorf("metadata manifest.json: schema_version %d is not supported (want %d)", m.SchemaVersion, metaSchema)
	case m.Kind != "export" || m.Format != "metadata":
		return nil, fmt.Errorf("metadata manifest.json: kind %q and format %q: a metadata export is needed (corpus export --format metadata)", m.Kind, m.Format)
	case m.Holdout.Included:
		return nil, fmt.Errorf("metadata manifest.json: the export includes holdout cases, which are never scored here")
	case m.ConfigHash != x.Manifest.ConfigHash:
		return nil, fmt.Errorf("metadata manifest.json: config_hash %s is not the tree export's (%s): it describes another corpus", m.ConfigHash, x.Manifest.ConfigHash)
	case m.Counts.Cases == nil || *m.Counts.Cases != len(x.Cases):
		return nil, fmt.Errorf("metadata manifest.json: counts.cases is %v, the tree export has %d", m.Counts.Cases, len(x.Cases))
	case len(m.Files) != 1 || m.Files[0].Path != metadataFile:
		return nil, fmt.Errorf("metadata manifest.json: invalid path list: it must list %s and nothing else", metadataFile)
	}
	f := m.Files[0]
	if !sha256Re.MatchString(f.SHA256) {
		return nil, fmt.Errorf("metadata %s: sha256 in the manifest is not a sha256", f.Path)
	}
	p := filepath.Join(dir, metadataFile)
	got, n, err := hashFile(p)
	if err != nil {
		return nil, fmt.Errorf("metadata %s: %w", metadataFile, err)
	}
	if got != f.SHA256 || n != f.Bytes {
		return nil, fmt.Errorf("metadata %s: sha256 %s (%d bytes) does not match the manifest (%s, %d bytes)", metadataFile, got, n, f.SHA256, f.Bytes)
	}
	var extra string
	err = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		if !d.IsDir() && rel != "manifest.json" && rel != metadataFile && extra == "" {
			extra = filepath.ToSlash(rel)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if extra != "" {
		return nil, fmt.Errorf("metadata %s: not in the manifest", extra)
	}
	data, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	records, err := decodeLines[metaRecord](data, metadataFile)
	if err != nil {
		return nil, err
	}
	if f.Cases == nil || *f.Cases != len(records) {
		return nil, fmt.Errorf("metadata %s: %d records, the manifest says %v", metadataFile, len(records), f.Cases)
	}
	out := &metadataExport{Dir: dir, byID: map[string]*caseMeta{}}
	for _, r := range records {
		c := x.byID[r.ID]
		switch {
		case c == nil:
			return nil, fmt.Errorf("metadata: case %s is not in the tree export", r.ID)
		case out.byID[r.ID] != nil:
			return nil, fmt.Errorf("metadata: duplicate case %s", r.ID)
		}
		if err := r.check(x, c); err != nil {
			return nil, err
		}
		out.byID[r.ID] = &caseMeta{
			ID: r.ID, Language: r.Language, Framework: r.Framework, CWE: r.CWE, Category: r.Category,
			InputChannel: deref(r.InputChannel), DataFlow: deref(r.DataFlow), ControlFlow: deref(r.ControlFlow),
			ProjectStructure: deref(r.ProjectStructure), HardNegative: deref(r.HardNegative),
			ScenarioFamily: deref(r.ScenarioFamily), Transformations: r.Transformation,
			UnknownReason: deref(r.UnknownReason), Label: r.Label, Generation: r.Generation,
			PairID: deref(r.PairID), ParentID: deref(r.ParentID), Split: r.Split, ContentHash: r.ContentHash,
		}
	}
	if len(out.byID) != len(x.Cases) {
		return nil, fmt.Errorf("metadata: %d records for %d cases of the tree export", len(out.byID), len(x.Cases))
	}
	out.Info = metadataInfo{Cases: len(records), FileSHA256: got, ManifestSHA256: sum(raw), ConfigHash: m.ConfigHash, SchemaVersion: m.SchemaVersion}
	return out, nil
}

// check compares a record with the case of the tree export it describes.
func (r *metaRecord) check(x *treeExport, c *exportedCase) error {
	for _, d := range []struct{ field, got, want string }{
		{"label", r.Label, c.Status},
		{"cwe", r.CWE, c.CWE},
		{"language", r.Language, c.Language},
		{"framework", r.Framework, c.Framework},
		{"split", r.Split, c.Split},
		{"pair_id", deref(r.PairID), c.PairID},
		{"parent_id", deref(r.ParentID), c.ParentID},
	} {
		if d.got != d.want {
			return fmt.Errorf("metadata: case %s: %s is %q, the tree export has %q", r.ID, d.field, d.got, d.want)
		}
	}
	var pairs [][2]string
	for _, name := range c.Files {
		b, err := os.ReadFile(filepath.Join(x.Dir, "cases", c.ID, filepath.FromSlash(name)))
		if err != nil {
			return err
		}
		if !utf8.Valid(b) {
			return fmt.Errorf("metadata: case %s: %s is not valid UTF-8", c.ID, name)
		}
		pairs = append(pairs, [2]string{name, string(b)})
	}
	if got := contentHash(pairs); got != r.ContentHash {
		return fmt.Errorf("metadata: case %s: content_hash is %s, the files of the tree export hash to %s", c.ID, r.ContentHash, got)
	}
	return nil
}

// digest is the sha256 of eval-metadata.jsonl, or empty when there is no metadata.
func (m *metadataExport) digest() string {
	if m == nil {
		return ""
	}
	return m.Info.FileSHA256
}

// attachMetadata verifies the metadata in dir against the export and the pin, and joins it to the
// cases. A pin that names a metadata digest refuses other metadata.
func (x *treeExport) attachMetadata(dir string, p *corpusPin) error {
	m, err := loadMetadata(dir, x)
	if err != nil {
		return err
	}
	if p != nil && p.MetadataDigest != "" && p.MetadataDigest != m.Info.FileSHA256 {
		return fmt.Errorf("metadata is not the pinned one: eval-metadata.jsonl is %s, pinned %s", m.Info.FileSHA256, p.MetadataDigest)
	}
	for _, c := range x.Cases {
		c.Meta = m.byID[c.ID]
	}
	x.Metadata = m
	return nil
}
