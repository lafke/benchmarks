package main

import "testing"

func TestExternalSwappedMiss(t *testing.T) {
	makeCases := func(hit bool) []caseRecord {
		tally := newTally(false)
		tally.record("a", "x", true, hit, true, &unitResult{})
		tally.record("b", "x", true, !hit, false, &unitResult{})
		a := tally.result()
		if err := checkRecords(a, a.records); err != nil {
			t.Fatal(err)
		}
		if checkRecords(a, a.records[:1]) == nil {
			t.Fatal("lost case accepted")
		}
		return a.records
	}
	a, b := makeCases(true), makeCases(false)
	if b[0].Miss != "off-location" || a[1].Miss != "no-detection" {
		t.Fatal(a, b)
	}
	r := regressCases("external", a, b)
	r.judge(defaultThresholds())
	if len(r.NewFN) != 1 || len(r.FixedFN) != 1 || len(r.Violations) == 0 {
		t.Fatal(r)
	}
}
