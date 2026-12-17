package main

import (
	"strconv"
)

// A run is also reported by slice: the same confusion matrix for the cases that share a language, a
// weakness, a way a value travels or a project layout. The first five axes come from the tree
// export, which every case has; the rest come from the evaluation metadata and are absent
// without it.

// sliceDim is one axis to slice by. key returns the slice a case is in, and false when the axis
// does not exist for the run (the metadata is missing).
type sliceDim struct {
	name string
	key  func(c *exportedCase) (string, bool)
}

func metaAxis(get func(m *caseMeta) string, none string) func(c *exportedCase) (string, bool) {
	return func(c *exportedCase) (string, bool) {
		if c.Meta == nil {
			return "", false
		}
		if v := get(c.Meta); v != "" {
			return v, true
		}
		return none, true
	}
}

// sliceDims are the axes of Report.Slices, in the order the reports show them.
var sliceDims = []sliceDim{
	{"language", func(c *exportedCase) (string, bool) { return c.Language, true }},
	{"framework", func(c *exportedCase) (string, bool) { return c.Framework, true }},
	{"cwe", func(c *exportedCase) (string, bool) { return c.CWE, true }},
	{"category", func(c *exportedCase) (string, bool) { return c.Category, true }},
	{"files", func(c *exportedCase) (string, bool) { return fileBucket(len(c.Files)), true }},
	{"data_flow", metaAxis(func(m *caseMeta) string { return m.DataFlow }, "n/a")},
	{"control_flow", metaAxis(func(m *caseMeta) string { return m.ControlFlow }, "n/a")},
	{"input_channel", metaAxis(func(m *caseMeta) string { return m.InputChannel }, "n/a")},
	{"project_structure", metaAxis(func(m *caseMeta) string { return m.ProjectStructure }, "n/a")},
	// A pair whose safe member is an ordinary mitigation has no hard-negative technique.
	{"hard_negative", metaAxis(func(m *caseMeta) string { return m.HardNegative }, "none")},
	{"complexity", func(c *exportedCase) (string, bool) { k := complexityOf(c); return k, k != "" }},
}

// fileBucket groups the number of files of a case.
func fileBucket(n int) string {
	switch {
	case n <= 2:
		return strconv.Itoa(max(n, 1))
	case n <= 4:
		return "3-4"
	default:
		return "5+"
	}
}

// complexityOf is this benchmark's own measure of how much a tool has to follow. It counts four
// things the case has: a data flow other than a direct one, a control flow other than a straight
// line, more than one file, and a hard-negative technique. None of them is 0 and the case is
// simple; one is moderate; more is complex. It is a grouping for reading results, not a
// property of the corpus: it needs the metadata, and is empty without it.
func complexityOf(c *exportedCase) string {
	m := c.Meta
	if m == nil {
		return ""
	}
	hops := 0
	if m.DataFlow != "" && m.DataFlow != "direct" {
		hops++
	}
	if m.ControlFlow != "" && m.ControlFlow != "straight" {
		hops++
	}
	if len(c.Files) > 1 {
		hops++
	}
	if m.HardNegative != "" {
		hops++
	}
	switch {
	case hops == 0:
		return "simple"
	case hops == 1:
		return "moderate"
	default:
		return "complex"
	}
}

// slicesBy fills Report.Slices from the verdicts.
func (r *corpusReport) slicesBy() {
	r.Slices = map[string]map[string]*sliceStats{}
	for _, v := range r.verdicts {
		for _, d := range sliceDims {
			k, ok := d.key(v.Case)
			if !ok {
				if d.name == "data_flow" {
					r.MetadataMissing = true
				}
				continue
			}
			m := r.Slices[d.name]
			if m == nil {
				m = map[string]*sliceStats{}
				r.Slices[d.name] = m
			}
			if m[k] == nil {
				m[k] = &sliceStats{}
			}
			m[k].add(v)
		}
	}
	for _, m := range r.Slices {
		for _, s := range m {
			s.finishSlice()
		}
	}
}

// finishSlice computes the rates and the coverage of a slice.
func (s *sliceStats) finishSlice() {
	s.finish()
	s.Coverage = 0
	if s.cases > 0 {
		s.Coverage = 1 - ratio(s.NotComplete, s.cases)
	}
}

// mergeSlices adds the slices of several runs, for the same axis, and computes the rates again
// from the sums. The inputs are not changed.
func mergeSlices(runs []map[string]*sliceStats) map[string]*sliceStats {
	out := map[string]*sliceStats{}
	for _, run := range runs {
		for k, s := range run {
			t := out[k]
			if t == nil {
				t = &sliceStats{}
				out[k] = t
			}
			t.TP, t.FP, t.FN, t.TN = t.TP+s.TP, t.FP+s.FP, t.FN+s.FN, t.TN+s.TN
			t.Cases += s.Cases
			t.cases += s.cases
			t.FNNotAnalyzed += s.FNNotAnalyzed
			t.SafeUnscored += s.SafeUnscored
			t.Unknown += s.Unknown
			t.UnknownFlagged += s.UnknownFlagged
			t.NotComplete += s.NotComplete
		}
	}
	for _, s := range out {
		s.finishSlice()
	}
	return out
}
