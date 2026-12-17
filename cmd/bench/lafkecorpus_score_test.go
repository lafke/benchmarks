package main

import "testing"

func testGroups() cweGroups {
	return newCWEGroups([][]int{{89, 564, 943}, {79, 80, 87}, {78, 77, 88}})
}

func sink(file string, start, end int) []caseLocation {
	return []caseLocation{{ID: "sink", Role: "sink", File: file, StartLine: start, EndLine: end}}
}

func f(cwe, line int, file string) finding {
	return finding{ID: "sast:py/x", CWEs: []int{cwe}, File: file, Line: line}
}

func TestJudgeCase(t *testing.T) {
	ok := &unitResult{}
	for _, tt := range []struct {
		name     string
		status   string
		cwe      string
		loc      []caseLocation
		res      *unitResult
		outcome  string
		analysis string
		match    string // the match of the first finding, if any
		distance int    // the line distance of the first finding when it is off the location; -1 if not set
	}{
		{"vulnerable and found", "vulnerable", "CWE-89", sink("app.py", 3, 3), &unitResult{findings: []finding{f(89, 3, "app.py")}}, outcomeTP, analysisOK, matchAt, -1},
		{"vulnerable and missed", "vulnerable", "CWE-89", sink("app.py", 3, 3), ok, outcomeFN, analysisOK, "", -1},
		{"vulnerable, same weakness elsewhere in the file", "vulnerable", "CWE-89", sink("app.py", 3, 3), &unitResult{findings: []finding{f(89, 9, "app.py")}}, outcomeFN, analysisOK, matchOff, 6},
		{"vulnerable, same weakness in another file", "vulnerable", "CWE-89", sink("app.py", 3, 3), &unitResult{findings: []finding{f(89, 3, "other.py")}}, outcomeFN, analysisOK, matchOff, -1},
		{"vulnerable, other weakness at the location", "vulnerable", "CWE-89", sink("app.py", 3, 3), &unitResult{findings: []finding{f(78, 3, "app.py")}}, outcomeFN, analysisOK, matchOtherCWE, -1},
		{"a CWE of the same group counts", "vulnerable", "CWE-79", sink("app.py", 3, 3), &unitResult{findings: []finding{f(80, 3, "app.py")}}, outcomeTP, analysisOK, matchAt, -1},
		{"a CWE of another group does not", "vulnerable", "CWE-79", sink("app.py", 3, 3), &unitResult{findings: []finding{f(89, 3, "app.py")}}, outcomeFN, analysisOK, matchOtherCWE, -1},
		{"a finding anywhere in a multi-line location", "vulnerable", "CWE-89", sink("app.py", 3, 6), &unitResult{findings: []finding{f(89, 5, "app.py")}}, outcomeTP, analysisOK, matchAt, -1},
		{"safe and flagged", "safe", "CWE-89", sink("app.py", 3, 3), &unitResult{findings: []finding{f(89, 3, "app.py")}}, outcomeFP, analysisOK, matchAt, -1},
		{"safe and clear", "safe", "CWE-89", sink("app.py", 3, 3), ok, outcomeTN, analysisOK, "", -1},
		{"safe, a finding elsewhere is not a false positive", "safe", "CWE-89", sink("app.py", 3, 3), &unitResult{findings: []finding{f(89, 9, "app.py")}}, outcomeTN, analysisOK, matchOff, 6},
		{"safe, another weakness at the location is not a false positive", "safe", "CWE-89", sink("app.py", 3, 3), &unitResult{findings: []finding{f(78, 3, "app.py")}}, outcomeTN, analysisOK, matchOtherCWE, -1},
		{"safe and timed out is not a true negative", "safe", "CWE-89", sink("app.py", 3, 3), &unitResult{timedOut: true}, outcomeUnscored, analysisTimeout, "", -1},
		{"safe and failed is not a true negative", "safe", "CWE-89", sink("app.py", 3, 3), &unitResult{failed: "lafke: exit status 2"}, outcomeUnscored, analysisError, "", -1},
		{"safe and not fully analyzed is not a true negative", "safe", "CWE-89", sink("app.py", 3, 3), &unitResult{incomplete: 1}, outcomeUnscored, analysisIncomplete, "", -1},
		{"safe, not fully analyzed, but flagged", "safe", "CWE-89", sink("app.py", 3, 3), &unitResult{incomplete: 1, findings: []finding{f(89, 3, "app.py")}}, outcomeFP, analysisIncomplete, matchAt, -1},
		{"vulnerable and timed out is a miss", "vulnerable", "CWE-89", sink("app.py", 3, 3), &unitResult{timedOut: true}, outcomeFN, analysisTimeout, "", -1},
		{"vulnerable and failed is a miss", "vulnerable", "CWE-89", sink("app.py", 3, 3), &unitResult{failed: "boom"}, outcomeFN, analysisError, "", -1},
		{"vulnerable, not fully analyzed, but found", "vulnerable", "CWE-89", sink("app.py", 3, 3), &unitResult{incomplete: 2, findings: []finding{f(89, 3, "app.py")}}, outcomeTP, analysisIncomplete, matchAt, -1},
		{"unknown and clear is not a true negative", "unknown", "CWE-89", sink("app.py", 3, 3), ok, outcomeUnknown, analysisOK, "", -1},
		{"unknown and flagged is not a false positive", "unknown", "CWE-89", sink("app.py", 3, 3), &unitResult{findings: []finding{f(89, 3, "app.py")}}, outcomeUnknown, analysisOK, matchAt, -1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cs := &exportedCase{ID: "c-1", CWE: tt.cwe, Status: tt.status, Expected: tt.loc}
			v := judge(testGroups(), cs, tt.res)
			if v.Outcome != tt.outcome || v.Analysis != tt.analysis {
				t.Fatalf("outcome %s, analysis %s; want %s, %s", v.Outcome, v.Analysis, tt.outcome, tt.analysis)
			}
			if tt.match == "" {
				return
			}
			if len(v.Findings) == 0 || v.Findings[0].Match != tt.match {
				t.Fatalf("findings %+v, want match %s", v.Findings, tt.match)
			}
			got := -1
			if d := v.Findings[0].LineDistance; d != nil {
				got = *d
			}
			if got != tt.distance {
				t.Fatalf("line distance %d, want %d", got, tt.distance)
			}
			if v.Flagged != (tt.match == matchAt) {
				t.Fatalf("flagged is %v for a %s finding", v.Flagged, tt.match)
			}
		})
	}
}

func TestEvaluateCountsAndLeavesUnknownOut(t *testing.T) {
	x, err := loadExport(writeExport(t, basic(), nil))
	if err != nil {
		t.Fatal(err)
	}
	var units []unit
	for _, c := range x.Cases {
		units = append(units, unit{Name: c.ID, Meta: &corpusUnit{x, c}})
	}
	res := map[string]*unitResult{
		"c-00000000000000000001": {findings: []finding{f(89, 3, "app.py")}}, // vulnerable, found: TP
		"c-00000000000000000002": {},                                        // safe, clear: TN
		"c-00000000000000000003": {},                                        // vulnerable, missed: FN
		"c-00000000000000000004": {timedOut: true},                          // safe, timed out: not scored
		"c-00000000000000000005": {},                                        // unknown, clear: left out
	}
	acc, rep, err := (lafkeCorpusSuite{}).evaluate(&env{groups: testGroups()}, nil, units, res)
	if err != nil {
		t.Fatal(err)
	}
	if acc.TP != 1 || acc.FN != 1 || acc.TN != 1 || acc.FP != 0 {
		t.Fatalf("matrix %+v", acc.counts)
	}
	if acc.Labeled != 4 || acc.Excluded != 1 || !acc.FPDefined {
		t.Fatalf("labeled %d, excluded %d, fp defined %v", acc.Labeled, acc.Excluded, acc.FPDefined)
	}
	if acc.Recall != 0.5 || acc.Precision != 1 || acc.FPR != 0 || acc.Youden != 0.5 {
		t.Fatalf("rates %+v", acc.counts)
	}
	if c := acc.Categories["CWE-89"]; c == nil || c.TP != 1 || c.TN != 1 {
		t.Fatalf("categories %+v", acc.Categories)
	}
	if rep.Unknown.Cases != 1 || rep.Unknown.Flagged != 0 || rep.SafeUnscored != 1 {
		t.Fatalf("report %+v", rep)
	}
}

func TestLocationToleranceIsOffByDefaultAndRecorded(t *testing.T) {
	loc := []caseLocation{{File: "app.py", StartLine: 10, EndLine: 12}}
	near := finding{File: "app.py", Line: 14}
	if at, _ := locate(loc, near); at {
		t.Fatal("a finding two lines past the location is at it without a tolerance")
	}
	t.Cleanup(func() { locationTolerance = 0 })
	locationTolerance = 2
	if at, d := locate(loc, near); !at || d != nil {
		t.Fatalf("at %v, distance %v: two lines is inside a tolerance of two", at, d)
	}
	if at, d := locate(loc, finding{File: "app.py", Line: 15}); at || d == nil || *d != 3 {
		t.Fatalf("at %v, distance %v: three lines is outside a tolerance of two", at, d)
	}
	if at, _ := locate(loc, finding{File: "other.py", Line: 11}); at {
		t.Fatal("a finding in another file is at the location")
	}
	// A tolerance is a scoring condition: results scored with another one do not compare.
	c := &corpus{Name: "x", Kind: kindLafkeCorpus}
	a := conditionsOf(c, nil, runInfo{Scoring: scoringInfo{Scheme: metricsScheme}})
	b := conditionsOf(c, nil, runInfo{Scoring: scoringInfo{Scheme: metricsScheme, LocationToleranceLines: 2}})
	if d := diffConditions(a, b); len(d) != 1 || d[0] != "scoring" {
		t.Fatalf("%v", d)
	}
}
