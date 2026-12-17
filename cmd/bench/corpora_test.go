package main

import (
	"slices"
	"strings"
	"testing"
)

func corporaOf(names ...string) *corporaFile {
	f := &corporaFile{}
	for _, n := range names {
		tier := ""
		if name, t, ok := strings.Cut(n, "@"); ok {
			n, tier = name, t
		}
		f.Corpora = append(f.Corpora, corpus{Name: n, Tier: tier})
	}
	return f
}

func names(cs []*corpus) []string {
	var out []string
	for _, c := range cs {
		out = append(out, c.Name)
	}
	return out
}

func TestSelectCorpora(t *testing.T) {
	cfg := corporaOf("a", "b@default", "c@extended", "d@full")
	for _, tt := range []struct {
		name string
		only []string
		tier string
		want []string
		err  string
	}{
		{"the default tier is what runs without a choice", nil, "", []string{"a", "b"}, ""},
		{"a tier", nil, "extended", []string{"c"}, ""},
		{"every tier", nil, "all", []string{"a", "b", "c", "d"}, ""},
		{"a named corpus runs whatever its tier", []string{"d"}, "", []string{"d"}, ""},
		{"names keep the order of the file", []string{"c", "a"}, "", []string{"a", "c"}, ""},
		{"a name outside the chosen tier", []string{"d"}, "extended", nil, "tier"},
		{"an unknown name", []string{"x"}, "", nil, "unknown corpus"},
		{"an unknown tier", nil, "huge", nil, "unknown tier"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := selectCorpora(cfg, tt.only, tt.tier)
			if tt.err != "" {
				if err == nil || !strings.Contains(err.Error(), tt.err) {
					t.Fatalf("got %v, want an error about %q", err, tt.err)
				}
				return
			}
			if err != nil || !slices.Equal(names(got), tt.want) {
				t.Fatalf("got %v, %v; want %v", names(got), err, tt.want)
			}
		})
	}
}

func TestLoadCorporaRefusesAnUnknownTier(t *testing.T) {
	bad := writeCorpora(t, `{"cwe_groups":[],"corpora":[{"name":"x","kind":"juliet","rev":"`+strings.Repeat("a", 40)+`","tier":"huge","command":["sast"]}]}`)
	if _, err := loadCorpora(bad); err == nil || !strings.Contains(err.Error(), "tier") {
		t.Fatalf("got %v", err)
	}
}

// The file in the repository is the one the workflows read: what they ran before is still what
// runs, and every entry that names a pin has a complete one.
func TestTheCorporaFileKeepsTheDefaultSet(t *testing.T) {
	cfg, err := loadCorpora("../../corpora.json")
	if err != nil {
		t.Fatal(err)
	}
	def, err := selectCorpora(cfg, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"owasp-benchmark-java", "owasp-benchmark-python", "juliet-java", "benchproctor-go", "benchproctor-java",
		"benchproctor-javascript", "benchproctor-php", "benchproctor-python", "benchproctor-ruby", "benchproctor-typescript",
		"snyk-vulnbench", "kics-iac", "lafke-corpus-default"}
	if !slices.Equal(names(def), want) {
		t.Fatalf("the default tier is %v", names(def))
	}
	for _, c := range cfg.Corpora {
		if c.Kind != kindLafkeCorpus {
			continue
		}
		if c.Name == "lafke-corpus-default" {
			p := c.Pin
			if p.Cases != 1008 || p.FilesDigest != "659e03fa42985734c7240a33ba03100d9cb65e5c30b4f5387bc966079030182b" || p.Suite != "default" {
				t.Fatalf("the default suite pin changed: %+v", p)
			}
		}
	}
}
