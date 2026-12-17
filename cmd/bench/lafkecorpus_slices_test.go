package main

import (
	"slices"
	"testing"
)

func metaCase(id, status string, files int, m caseMeta) *exportedCase {
	names := make([]string, files)
	for i := range names {
		names[i] = string(rune('a'+i)) + ".py"
	}
	m.ID = id
	return &exportedCase{ID: id, Status: status, CWE: "CWE-89", Category: "sql-injection", Language: "python", Framework: "flask",
		Split: "evaluation", Files: names, Expected: sink("a.py", 3, 3), Meta: &m}
}

func TestComplexityIsCountedFromTheAxesOfTheCase(t *testing.T) {
	for _, tt := range []struct {
		name  string
		files int
		meta  caseMeta
		want  string
	}{
		{"direct, straight, one file", 1, caseMeta{DataFlow: "direct", ControlFlow: "straight"}, "simple"},
		{"one axis", 1, caseMeta{DataFlow: "closure", ControlFlow: "straight"}, "moderate"},
		{"a second file", 2, caseMeta{DataFlow: "direct", ControlFlow: "straight"}, "moderate"},
		{"two axes", 1, caseMeta{DataFlow: "closure", ControlFlow: "loop"}, "complex"},
		{"a hard negative technique counts", 1, caseMeta{DataFlow: "direct", ControlFlow: "straight", HardNegative: "decoy-sink"}, "moderate"},
		{"all four", 5, caseMeta{DataFlow: "callback", ControlFlow: "switch", HardNegative: "overwrite"}, "complex"},
		{"an axis that does not apply is not a hop", 1, caseMeta{}, "simple"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := complexityOf(metaCase("c-1", "safe", tt.files, tt.meta)); got != tt.want {
				t.Fatalf("complexity %q, want %q", got, tt.want)
			}
		})
	}
	// Without metadata, the number of files is all there is, so no complexity is claimed.
	c := metaCase("c-1", "safe", 3, caseMeta{})
	c.Meta = nil
	if got := complexityOf(c); got != "" {
		t.Fatalf("complexity %q without metadata", got)
	}
}

func TestFileBuckets(t *testing.T) {
	for n, want := range map[int]string{1: "1", 2: "2", 3: "3-4", 4: "3-4", 5: "5+", 9: "5+"} {
		if got := fileBucket(n); got != want {
			t.Errorf("fileBucket(%d) = %q, want %q", n, got, want)
		}
	}
}

func TestSlicesGroupByTheMetadataAxes(t *testing.T) {
	flow := func(df, cf, layout, hn string) caseMeta {
		return caseMeta{DataFlow: df, ControlFlow: cf, ProjectStructure: layout, HardNegative: hn, InputChannel: "query"}
	}
	cases := []*exportedCase{
		metaCase("c-1", "vulnerable", 1, flow("direct", "straight", "single", "")),
		metaCase("c-2", "safe", 1, flow("direct", "straight", "single", "")),
		metaCase("c-3", "vulnerable", 5, flow("closure", "loop", "layered", "")),
		metaCase("c-4", "safe", 5, flow("closure", "loop", "layered", "decoy-sink")),
		metaCase("c-5", "unknown", 1, flow("direct", "straight", "single", "")),
	}
	res := map[string]*unitResult{
		"c-1": {findings: []finding{f(89, 3, "a.py")}}, // TP
		"c-2": {},                                      // TN
		"c-3": {},                                      // FN
		"c-4": {timedOut: true},                        // unscored
		"c-5": {},                                      // unknown
	}
	var units []unit
	for _, c := range cases {
		units = append(units, unit{Name: c.ID, Meta: &corpusUnit{&treeExport{}, c}})
	}
	_, rep, err := (lafkeCorpusSuite{}).evaluate(&env{groups: testGroups()}, nil, units, res)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][]string{
		"language":          {"python"},
		"framework":         {"flask"},
		"cwe":               {"CWE-89"},
		"category":          {"sql-injection"},
		"data_flow":         {"closure", "direct"},
		"control_flow":      {"loop", "straight"},
		"input_channel":     {"query"},
		"project_structure": {"layered", "single"},
		"hard_negative":     {"decoy-sink", "none"},
		"complexity":        {"complex", "simple"},
		"files":             {"1", "5+"},
	}
	for dim, keys := range want {
		got := sortedKeys(rep.Slices[dim])
		if !slices.Equal(got, keys) {
			t.Errorf("%s: slices %v, want %v", dim, got, keys)
		}
	}
	d := rep.Slices["data_flow"]
	if d["direct"].TP != 1 || d["direct"].TN != 1 || d["direct"].Unknown != 1 || d["direct"].Cases != 2 {
		t.Errorf("direct %+v", d["direct"])
	}
	if d["closure"].FN != 1 || d["closure"].SafeUnscored != 1 || d["closure"].NotComplete != 1 || d["closure"].Recall != 0 {
		t.Errorf("closure %+v", d["closure"])
	}
	if got := rep.Slices["files"]["5+"].Coverage; got != 0.5 {
		t.Errorf("coverage of the five-file cases %v", got)
	}
}

func TestSlicesWithoutMetadataKeepWhatTheExportSays(t *testing.T) {
	c := metaCase("c-1", "vulnerable", 2, caseMeta{})
	c.Meta = nil
	units := []unit{{Name: "c-1", Meta: &corpusUnit{&treeExport{}, c}}}
	_, rep, err := (lafkeCorpusSuite{}).evaluate(&env{groups: testGroups()}, nil, units, map[string]*unitResult{"c-1": {}})
	if err != nil {
		t.Fatal(err)
	}
	for _, dim := range []string{"language", "framework", "cwe", "category", "files"} {
		if len(rep.Slices[dim]) == 0 {
			t.Errorf("%s: no slice", dim)
		}
	}
	for _, dim := range []string{"data_flow", "control_flow", "input_channel", "project_structure", "hard_negative", "complexity"} {
		if _, has := rep.Slices[dim]; has {
			t.Errorf("%s has slices without metadata: %v", dim, rep.Slices[dim])
		}
	}
	if rep.MetadataMissing != true {
		t.Error("the report does not say that the metadata is missing")
	}
}

func TestMergeSlicesAddsTheCountsOfSeveralRuns(t *testing.T) {
	a := &sliceStats{counts: counts{TP: 3, FN: 1}, Cases: 4, cases: 4}
	b := &sliceStats{counts: counts{TP: 1, FN: 1, FP: 2, TN: 2}, Cases: 6, cases: 6, NotComplete: 1}
	got := mergeSlices([]map[string]*sliceStats{{"java": a}, {"java": b, "go": a}})
	j := got["java"]
	if j.TP != 4 || j.FN != 2 || j.FP != 2 || j.TN != 2 || j.Cases != 10 || j.NotComplete != 1 {
		t.Fatalf("java %+v", j)
	}
	if !near(j.Recall, 4.0/6) || !near(j.Coverage, 0.9) {
		t.Fatalf("rates %+v", j)
	}
	if a.TP != 3 || a.FP != 0 {
		t.Fatal("the inputs were changed")
	}
}
