package main

import "slices"

// sliceStats is the confusion matrix of the cases in one slice (a weakness, a framework, a split,
// a way of generating), and what it leaves out.
type sliceStats struct {
	counts
	// Cases is the number of vulnerable and safe cases in the slice, scored or not.
	Cases int `json:"cases"`
	// FNNotAnalyzed is the part of FN that comes from an analysis that did not finish.
	FNNotAnalyzed int `json:"fn_not_analyzed"`
	// SafeUnscored are safe cases with no finding and no finished analysis: not TN, not FP.
	SafeUnscored int `json:"safe_unscored"`
	// Unknown are the cases whose label is not decided; they are in no other count.
	Unknown        int `json:"unknown"`
	UnknownFlagged int `json:"unknown_flagged"`
	// NotComplete is the number of cases of the slice, scored or not, whose analysis did not
	// complete: not fully analyzed, timed out, failed or unsupported.
	NotComplete int `json:"not_complete"`
	// Coverage is the share of the slice's cases (unknown ones too) whose analysis completed.
	Coverage float64 `json:"coverage"`
	cases    int     // every case of the slice, whatever its label
}

func (s *sliceStats) add(v *caseVerdict) {
	s.cases++
	if v.Analysis != analysisOK {
		s.NotComplete++
	}
	switch v.Outcome {
	case outcomeUnknown:
		s.Unknown++
		if v.Flagged {
			s.UnknownFlagged++
		}
		return
	case outcomeUnscored:
		s.SafeUnscored++
	case outcomeTP:
		s.TP++
	case outcomeFP:
		s.FP++
	case outcomeFN:
		s.FN++
		if v.Analysis != analysisOK {
			s.FNNotAnalyzed++
		}
	case outcomeTN:
		s.TN++
	}
	s.Cases++
}

// analysisStats counts the cases by how far the analysis got.
type analysisStats struct {
	Complete   int `json:"complete"`
	Incomplete int `json:"incomplete"` // lafke could not analyze every file (sast:analysis-incomplete)
	TimedOut   int `json:"timed_out"`
	Failed     int `json:"failed"` // lafke failed or its report was not readable
	// Unsupported cases were not run: the tool does not read their language or format.
	Unsupported int `json:"unsupported,omitempty"`
}

// pairStats is how well the two cases of a contrast pair are told apart. A pair is a vulnerable
// and a safe base case that differ only in what decides the weakness.
type pairStats struct {
	// Pairs are the pair ids with a vulnerable and a safe base case.
	Pairs int `json:"pairs"`
	// Correct are the pairs where the vulnerable case is a TP and the safe case a TN.
	Correct int     `json:"correct"`
	Rate    float64 `json:"rate"`
	// The other outcomes. Unscored: the safe case has no finished analysis, so the pair is not
	// shown to be right; it stays in the denominator.
	FlagsBoth    int `json:"flags_both"`    // TP and FP
	FlagsNeither int `json:"flags_neither"` // FN and TN
	Inverted     int `json:"inverted"`      // FN and FP
	Unscored     int `json:"unscored"`
	// Incomplete are pair ids without both base cases. They are not counted.
	Incomplete int `json:"incomplete_pairs"`
	// Groups are the same pair ids counted with every case derived from the pair: a group is
	// correct when every vulnerable case is a TP and every safe case a TN.
	Groups        int     `json:"groups"`
	GroupsCorrect int     `json:"groups_correct"`
	GroupRate     float64 `json:"group_rate"`
}

// consistencyCounts compares the verdict on a derived case with the one on its parent. The
// verdict is whether lafke reports the case's weakness at the expected location. A transformation
// keeps the label, so a different verdict is an inconsistency whichever of the two is right.
type consistencyCounts struct {
	Compared   int     `json:"compared"`
	Consistent int     `json:"consistent"`
	Rate       float64 `json:"rate"`
	// ParentOnly: the parent is flagged and the derived case is not. DerivedOnly: the reverse.
	ParentOnly  int `json:"parent_only"`
	DerivedOnly int `json:"derived_only"`
	// NotComparable: one of the two is not flagged and its analysis did not finish, so it has
	// no verdict.
	NotComparable int `json:"not_comparable"`
}

type consistencyStats struct {
	consistencyCounts
	ByLabel map[string]*consistencyCounts `json:"by_label"`
	// A family is a base case with its derived cases. It is consistent when every case has the
	// same verdict, and undecided when one of them has none.
	Families           int `json:"families"`
	FamiliesConsistent int `json:"families_consistent"`
	FamiliesUndecided  int `json:"families_undecided"`
}

func decided(v *caseVerdict) bool { return v.Flagged || v.Analysis == analysisOK }

func (c *consistencyCounts) add(parent, child *caseVerdict) {
	switch {
	case !decided(parent) || !decided(child):
		c.NotComparable++
	case parent.Flagged == child.Flagged:
		c.Compared++
		c.Consistent++
	default:
		c.Compared++
		if parent.Flagged {
			c.ParentOnly++
		} else {
			c.DerivedOnly++
		}
	}
}

func ratio(a, b int) float64 {
	if b == 0 {
		return 0
	}
	return float64(a) / float64(b)
}

// aggregate fills the breakdowns of the report from its verdicts.
func (r *corpusReport) aggregate() {
	r.ByCWE, r.ByFramework = map[string]*sliceStats{}, map[string]*sliceStats{}
	r.BySplit, r.ByGeneration = map[string]*sliceStats{}, map[string]*sliceStats{}
	slice := func(m map[string]*sliceStats, key string) *sliceStats {
		if m[key] == nil {
			m[key] = &sliceStats{}
		}
		return m[key]
	}
	byID := map[string]*caseVerdict{}
	for _, v := range r.verdicts {
		c := v.Case
		byID[c.ID] = v
		slice(r.ByCWE, c.CWE).add(v)
		slice(r.ByFramework, c.Framework).add(v)
		slice(r.BySplit, c.Split).add(v)
		slice(r.ByGeneration, c.Generation()).add(v)
		if slices.ContainsFunc(v.Findings, func(m matchedFinding) bool { return m.Match == matchOff }) {
			switch v.Outcome {
			case outcomeFN:
				r.Elsewhere.FN++
			case outcomeTN:
				r.Elsewhere.TN++
			}
		}
		switch v.Analysis {
		case analysisOK:
			r.Analysis.Complete++
		case analysisIncomplete:
			r.Analysis.Incomplete++
		case analysisTimeout:
			r.Analysis.TimedOut++
		case analysisUnsupported:
			r.Analysis.Unsupported++
		default:
			r.Analysis.Failed++
		}
	}
	for _, m := range []map[string]*sliceStats{r.ByCWE, r.ByFramework, r.BySplit, r.ByGeneration} {
		for _, s := range m {
			s.finish()
			s.Coverage = 1 - ratio(s.NotComplete, s.cases)
			if s.cases == 0 {
				s.Coverage = 0
			}
		}
	}
	r.pairs()
	r.consistency(byID)
	r.slicesBy()
	r.computeMetrics()
}

// pairs counts how contrast pairs are told apart.
func (r *corpusReport) pairs() {
	type members struct {
		vuln, safe *caseVerdict // the base cases
		all        []*caseVerdict
	}
	groups := map[string]*members{}
	var ids []string
	for _, v := range r.verdicts {
		c := v.Case
		if c.PairID == "" || (c.Status != "vulnerable" && c.Status != "safe") {
			continue
		}
		g := groups[c.PairID]
		if g == nil {
			g = &members{}
			groups[c.PairID] = g
			ids = append(ids, c.PairID)
		}
		g.all = append(g.all, v)
		if c.ParentID == "" {
			if c.Status == "vulnerable" {
				g.vuln = v
			} else {
				g.safe = v
			}
		}
	}
	slices.Sort(ids)
	p := &r.Pairs
	for _, id := range ids {
		g := groups[id]
		if g.vuln == nil || g.safe == nil {
			p.Incomplete++
			continue
		}
		p.Pairs++
		found, flagged := g.vuln.Outcome == outcomeTP, g.safe.Outcome == outcomeFP
		switch {
		case g.safe.Outcome == outcomeUnscored:
			p.Unscored++
		case found && !flagged:
			p.Correct++
		case found && flagged:
			p.FlagsBoth++
		case !found && !flagged:
			p.FlagsNeither++
		default:
			p.Inverted++
		}
		p.Groups++
		right := true
		for _, v := range g.all {
			right = right && (v.Outcome == outcomeTP || v.Outcome == outcomeTN)
		}
		if right {
			p.GroupsCorrect++
		}
	}
	p.Rate = ratio(p.Correct, p.Pairs)
	p.GroupRate = ratio(p.GroupsCorrect, p.Groups)
}

// consistency compares every derived case with its parent.
func (r *corpusReport) consistency(byID map[string]*caseVerdict) {
	c := &r.Consistency
	c.ByLabel = map[string]*consistencyCounts{}
	family := map[string][]*caseVerdict{}
	var parents []string
	for _, v := range r.verdicts {
		if v.Case.ParentID == "" {
			continue
		}
		parent := byID[v.Case.ParentID]
		if parent == nil {
			continue
		}
		c.add(parent, v)
		l := c.ByLabel[v.Case.Status]
		if l == nil {
			l = &consistencyCounts{}
			c.ByLabel[v.Case.Status] = l
		}
		l.add(parent, v)
		if family[parent.Case.ID] == nil {
			parents = append(parents, parent.Case.ID)
			family[parent.Case.ID] = []*caseVerdict{parent}
		}
		family[parent.Case.ID] = append(family[parent.Case.ID], v)
	}
	c.Rate = ratio(c.Consistent, c.Compared)
	for _, l := range c.ByLabel {
		l.Rate = ratio(l.Consistent, l.Compared)
	}
	slices.Sort(parents)
	for _, id := range parents {
		vs := family[id]
		if slices.ContainsFunc(vs, func(v *caseVerdict) bool { return !decided(v) }) {
			c.FamiliesUndecided++
			continue
		}
		c.Families++
		if !slices.ContainsFunc(vs, func(v *caseVerdict) bool { return v.Flagged != vs[0].Flagged }) {
			c.FamiliesConsistent++
		}
	}
}
