package main

import (
	"fmt"
	"testing"
)

type spec struct {
	tcase
	res *unitResult
}

var (
	flagged = func() *unitResult { return &unitResult{findings: []finding{f(89, 3, "app.py")}} }
	clean   = func() *unitResult { return &unitResult{} }
	timeout = func() *unitResult { return &unitResult{timedOut: true} }
)

func id(n int) string { return fmt.Sprintf("c-%020d", n) }

// runSpecs exports the specs, hands lafke's results to the scorer and returns what it reports.
func runSpecs(t *testing.T, specs []spec) (*accuracy, *corpusReport) {
	t.Helper()
	var cases []tcase
	for _, s := range specs {
		cases = append(cases, s.tcase)
	}
	x, err := loadExport(writeExport(t, cases, nil))
	if err != nil {
		t.Fatal(err)
	}
	res := map[string]*unitResult{}
	var units []unit
	for i, c := range x.Cases {
		units = append(units, unit{Name: c.ID, Meta: &corpusUnit{x, c}})
		res[c.ID] = specs[i].res
	}
	acc, rep, err := (lafkeCorpusSuite{}).evaluate(&env{groups: testGroups()}, nil, units, res)
	if err != nil {
		t.Fatal(err)
	}
	return acc, rep
}

func TestBreakdowns(t *testing.T) {
	_, rep := runSpecs(t, []spec{
		{tcase{id: id(1), status: "vulnerable", framework: "django", split: "development", pair: "p"}, flagged()},
		{tcase{id: id(2), status: "safe", framework: "django", split: "development", pair: "p"}, clean()},
		{tcase{id: id(3), status: "vulnerable", framework: "django", split: "development", pair: "p", parent: id(1)}, clean()},
		{tcase{id: id(4), status: "safe", framework: "flask", split: "evaluation", pair: "q"}, flagged()},
		{tcase{id: id(5), status: "vulnerable", framework: "flask", split: "evaluation", pair: "q"}, timeout()},
		{tcase{id: id(6), status: "unknown", framework: "flask", split: "evaluation"}, flagged()},
		{tcase{id: id(7), status: "safe", framework: "flask", split: "evaluation", cwe: "CWE-78", pair: "r"}, timeout()},
	})
	for _, tt := range []struct {
		name     string
		got      *sliceStats
		cases    int
		tp, fp   int
		fn, tn   int
		unscored int
		unknown  int
	}{
		{"django", rep.ByFramework["django"], 3, 1, 0, 1, 1, 0, 0},
		{"flask", rep.ByFramework["flask"], 3, 0, 1, 1, 0, 1, 1},
		{"development", rep.BySplit["development"], 3, 1, 0, 1, 1, 0, 0},
		{"evaluation", rep.BySplit["evaluation"], 3, 0, 1, 1, 0, 1, 1},
		{"template", rep.ByGeneration["template"], 5, 1, 1, 1, 1, 1, 1},
		{"transformation", rep.ByGeneration["transformation"], 1, 0, 0, 1, 0, 0, 0},
		{"CWE-89", rep.ByCWE["CWE-89"], 5, 1, 1, 2, 1, 0, 1},
		{"CWE-78", rep.ByCWE["CWE-78"], 1, 0, 0, 0, 0, 1, 0},
	} {
		g := tt.got
		if g == nil {
			t.Errorf("%s: no breakdown", tt.name)
			continue
		}
		if g.Cases != tt.cases || g.TP != tt.tp || g.FP != tt.fp || g.FN != tt.fn || g.TN != tt.tn || g.SafeUnscored != tt.unscored || g.Unknown != tt.unknown {
			t.Errorf("%s: %+v", tt.name, *g)
		}
	}
	if g := rep.ByFramework["django"]; g.Recall != 0.5 || g.FPR != 0 {
		t.Errorf("rates are not finished: %+v", g.counts)
	}
	if rep.ByCWE["CWE-89"].FNNotAnalyzed != 1 {
		t.Errorf("a vulnerable case that timed out is not counted as not analyzed: %+v", rep.ByCWE["CWE-89"])
	}
	if a := rep.Analysis; a.Complete != 5 || a.TimedOut != 2 || a.Incomplete != 0 || a.Failed != 0 {
		t.Errorf("analysis %+v", a)
	}
}

func TestPairs(t *testing.T) {
	_, rep := runSpecs(t, []spec{
		// p1: both right. p2: flags both. p3: flags neither. p4: inverted. p5: safe not analyzed.
		{tcase{id: id(1), status: "vulnerable", pair: "p1"}, flagged()},
		{tcase{id: id(2), status: "safe", pair: "p1"}, clean()},
		{tcase{id: id(3), status: "vulnerable", pair: "p2"}, flagged()},
		{tcase{id: id(4), status: "safe", pair: "p2"}, flagged()},
		{tcase{id: id(5), status: "vulnerable", pair: "p3"}, clean()},
		{tcase{id: id(6), status: "safe", pair: "p3"}, clean()},
		{tcase{id: id(7), status: "vulnerable", pair: "p4"}, clean()},
		{tcase{id: id(8), status: "safe", pair: "p4"}, flagged()},
		{tcase{id: id(9), status: "vulnerable", pair: "p5"}, flagged()},
		{tcase{id: id(10), status: "safe", pair: "p5"}, timeout()},
		// p1 again, in a derived case: the base pair is right, one derived case is not.
		{tcase{id: id(11), status: "vulnerable", pair: "p1", parent: id(1)}, clean()},
		{tcase{id: id(12), status: "safe", pair: "p1", parent: id(2)}, clean()},
	})
	p := rep.Pairs
	if p.Pairs != 5 || p.Correct != 1 || p.FlagsBoth != 1 || p.FlagsNeither != 1 || p.Inverted != 1 || p.Unscored != 1 {
		t.Fatalf("pairs %+v", p)
	}
	if p.Rate != 0.2 {
		t.Fatalf("rate %v, want 0.2", p.Rate)
	}
	// p1 has a derived case that is wrong, so only the other pairs count against it too: no group is right.
	if p.Groups != 5 || p.GroupsCorrect != 0 || p.GroupRate != 0 {
		t.Fatalf("groups %+v", p)
	}
}

func TestPairNeedsBothMembers(t *testing.T) {
	_, rep := runSpecs(t, []spec{
		{tcase{id: id(1), status: "vulnerable", pair: "p1"}, flagged()},
		{tcase{id: id(2), status: "unknown"}, clean()},
	})
	if p := rep.Pairs; p.Pairs != 0 || p.Incomplete != 1 {
		t.Fatalf("a pair with one member was counted: %+v", p)
	}
}

func TestConsistency(t *testing.T) {
	_, rep := runSpecs(t, []spec{
		{tcase{id: id(1), status: "vulnerable", pair: "p"}, flagged()},
		{tcase{id: id(2), status: "vulnerable", pair: "p", parent: id(1)}, flagged()}, // same verdict
		{tcase{id: id(3), status: "vulnerable", pair: "p", parent: id(1)}, clean()},   // parent flagged, derived not
		{tcase{id: id(4), status: "safe", pair: "p"}, clean()},
		{tcase{id: id(5), status: "safe", pair: "p", parent: id(4)}, flagged()}, // derived only
		{tcase{id: id(6), status: "safe", pair: "p", parent: id(4)}, clean()},   // same verdict
		{tcase{id: id(7), status: "safe", pair: "q"}, clean()},
		{tcase{id: id(8), status: "safe", pair: "q", parent: id(7)}, timeout()}, // no verdict to compare
		{tcase{id: id(9), status: "safe", pair: "r"}, clean()},                  // no derived cases
	})
	c := rep.Consistency
	if c.Compared != 4 || c.Consistent != 2 || c.ParentOnly != 1 || c.DerivedOnly != 1 || c.NotComparable != 1 {
		t.Fatalf("consistency %+v", c)
	}
	if c.Rate != 0.5 {
		t.Fatalf("rate %v", c.Rate)
	}
	if v := c.ByLabel["vulnerable"]; v == nil || v.Compared != 2 || v.Consistent != 1 {
		t.Fatalf("vulnerable %+v", v)
	}
	if s := c.ByLabel["safe"]; s == nil || s.Compared != 2 || s.Consistent != 1 || s.NotComparable != 1 {
		t.Fatalf("safe %+v", s)
	}
	// Families: 1 (parent with 2 derived, one differs), 4 (one differs), 7 (not comparable).
	if c.Families != 2 || c.FamiliesConsistent != 0 || c.FamiliesUndecided != 1 {
		t.Fatalf("families %+v", c)
	}
}

func TestAFlaggedCaseIsDecidedEvenWhenNotFullyAnalyzed(t *testing.T) {
	_, rep := runSpecs(t, []spec{
		{tcase{id: id(1), status: "vulnerable", pair: "p"}, flagged()},
		{tcase{id: id(2), status: "vulnerable", pair: "p", parent: id(1)}, &unitResult{incomplete: 1, findings: flagged().findings}},
		{tcase{id: id(3), status: "safe", pair: "p"}, clean()},
		{tcase{id: id(4), status: "safe", pair: "p", parent: id(3)}, &unitResult{incomplete: 1}},
	})
	c := rep.Consistency
	if c.Compared != 1 || c.Consistent != 1 || c.NotComparable != 1 {
		t.Fatalf("consistency %+v", c)
	}
	if a := rep.Analysis; a.Complete != 2 || a.Incomplete != 2 {
		t.Fatalf("analysis %+v", a)
	}
}

func TestFindingsElsewhereAreCountedApart(t *testing.T) {
	elsewhere := func() *unitResult { return &unitResult{findings: []finding{f(89, 9, "app.py")}} }
	_, rep := runSpecs(t, []spec{
		{tcase{id: id(1), status: "vulnerable", pair: "p"}, elsewhere()},                                          // FN, the weakness is reported elsewhere
		{tcase{id: id(2), status: "vulnerable", pair: "q"}, clean()},                                              // FN, nothing reported
		{tcase{id: id(3), status: "vulnerable", pair: "r"}, &unitResult{findings: []finding{f(78, 3, "app.py")}}}, // FN, another weakness
		{tcase{id: id(4), status: "safe", pair: "p"}, elsewhere()},                                                // TN, not a false positive
		{tcase{id: id(5), status: "safe", pair: "q"}, clean()},
	})
	if got := rep.Elsewhere; got.FN != 1 || got.TN != 1 {
		t.Fatalf("elsewhere %+v, want 1 and 1", got)
	}
}
