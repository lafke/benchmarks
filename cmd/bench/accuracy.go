package main

import (
	"encoding/json"
	"sort"
)

type counts struct {
	TP        int     `json:"tp"`
	FP        int     `json:"fp"`
	FN        int     `json:"fn"`
	TN        int     `json:"tn"`
	Recall    float64 `json:"recall"`
	Precision float64 `json:"precision"`
	FPR       float64 `json:"fpr"`
	// FNR is the false-negative rate FN / (FN + TP): one minus the recall.
	FNR    float64 `json:"fnr"`
	F1     float64 `json:"f1"`
	Youden float64 `json:"youden_j"`
}

type accuracy struct {
	records            []caseRecord
	Labeled            int `json:"labeled"`
	Excluded           int `json:"excluded"`
	AnalysisIncomplete int `json:"analysis_incomplete"`
	// TimedOut is the number of units where lafke did not finish in time. They have no findings,
	// so their vulnerable cases are false negatives.
	TimedOut int `json:"timed_out_units"`
	// FPDefined is false when the labels only name vulnerabilities, so a finding that matches
	// none is not known to be false. FP, TN, precision, F1 and J are then not meaningful.
	FPDefined bool `json:"fp_defined"`
	counts
	Categories map[string]*counts `json:"categories"`
}

// tally collects the outcome of every labeled case.
type tally struct {
	acc  accuracy
	cats map[string]*counts
}

func newTally(fpDefined bool) *tally {
	t := &tally{cats: map[string]*counts{}}
	t.acc.FPDefined = fpDefined
	return t
}

func (c *counts) add(real, hit bool) {
	switch {
	case real && hit:
		c.TP++
	case real:
		c.FN++
	case hit:
		c.FP++
	default:
		c.TN++
	}
}

func (t *tally) category(name string) *counts {
	if t.cats[name] == nil {
		t.cats[name] = &counts{}
	}
	return t.cats[name]
}

// add records one labeled case.
func (t *tally) add(category string, real, hit bool) {
	t.category(category).add(real, hit)
	t.acc.counts.add(real, hit)
	t.acc.Labeled++
}

func (c *counts) finish() {
	div := func(a, b int) float64 {
		if b == 0 {
			return 0
		}
		return float64(a) / float64(b)
	}
	c.Recall = div(c.TP, c.TP+c.FN)
	c.Precision = div(c.TP, c.TP+c.FP)
	c.FPR = div(c.FP, c.FP+c.TN)
	c.FNR = div(c.FN, c.FN+c.TP)
	c.Youden = c.Recall - c.FPR
	if den := c.Precision + c.Recall; den > 0 {
		c.F1 = 2 * c.Precision * c.Recall / den
	}
}

func (t *tally) result() *accuracy {
	a := t.acc
	a.Categories = t.cats
	finish := func(c *counts) {
		if a.FPDefined {
			c.finish()
			return
		}
		if n := c.TP + c.FN; n > 0 {
			c.Recall = float64(c.TP) / float64(n)
			c.FNR = float64(c.FN) / float64(n)
		}
	}
	finish(&a.counts)
	for _, c := range t.cats {
		finish(c)
	}
	return &a
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// MarshalJSON also handles older results with numeric placeholders for undefined rates.
func (a accuracy) MarshalJSON() ([]byte, error) {
	type wire accuracy
	if a.FPDefined {
		return json.Marshal(wire(a))
	}
	type positives struct {
		TP        int      `json:"tp"`
		FN        int      `json:"fn"`
		Recall    float64  `json:"recall"`
		FNR       float64  `json:"fnr"`
		FP        *int     `json:"fp"`
		TN        *int     `json:"tn"`
		Precision *float64 `json:"precision"`
		FPR       *float64 `json:"fpr"`
		F1        *float64 `json:"f1"`
		J         *float64 `json:"youden_j"`
	}
	only := func(c counts) positives { return positives{TP: c.TP, FN: c.FN, Recall: c.Recall, FNR: c.FNR} }
	cats := map[string]positives{}
	for k, c := range a.Categories {
		cats[k] = only(*c)
	}
	return json.Marshal(struct {
		Labeled    int  `json:"labeled"`
		Excluded   int  `json:"excluded"`
		Incomplete int  `json:"analysis_incomplete"`
		Timeout    int  `json:"timed_out_units"`
		Defined    bool `json:"fp_defined"`
		positives
		Categories map[string]positives `json:"categories"`
	}{a.Labeled, a.Excluded, a.AnalysisIncomplete, a.TimedOut, false, only(a.counts), cats})
}
