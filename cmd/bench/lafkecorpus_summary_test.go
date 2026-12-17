package main

import (
	"strings"
	"testing"
)

func sampleCorpusResult(digest string, pairs, consistent int) corpusResult {
	slice := func(tp, fp, fn, tn int) *sliceStats {
		s := &sliceStats{counts: counts{TP: tp, FP: fp, FN: fn, TN: tn}, Cases: tp + fp + fn + tn}
		s.finish()
		return s
	}
	rep := &corpusReport{
		Source:            sourceGenerated,
		Export:            &exportInfo{CorpusVersion: "0.1.0", ConfigHash: strings.Repeat("a", 64), Seed: new(int64), FilesDigest: digest, Cases: 10},
		Analysis:          analysisStats{Complete: 8, Incomplete: 1, TimedOut: 1},
		Unknown:           unknownStats{Cases: 2, Flagged: 1},
		SafeUnscored:      2,
		Elsewhere:         elsewhereStats{FN: 3, TN: 1},
		ByCWE:             map[string]*sliceStats{"CWE-89": slice(4, 1, 1, 4)},
		ByFramework:       map[string]*sliceStats{"flask": slice(4, 1, 1, 4)},
		BySplit:           map[string]*sliceStats{"development": slice(3, 0, 1, 3), "evaluation": slice(1, 1, 0, 1)},
		ByGeneration:      map[string]*sliceStats{"template": slice(2, 1, 0, 2), "transformation": slice(2, 0, 1, 2)},
		Pairs:             pairStats{Pairs: 10, Correct: pairs, Rate: float64(pairs) / 10},
		Consistency:       consistencyStats{consistencyCounts: consistencyCounts{Compared: 20, Consistent: consistent, Rate: float64(consistent) / 20}},
		DiscrepanciesFile: "x.discrepancies.jsonl",
	}
	acc := &accuracy{Labeled: 10, Excluded: 2, FPDefined: true, counts: counts{TP: 4, FP: 1, FN: 1, TN: 4}, Categories: map[string]*counts{"CWE-89": {TP: 4, FP: 1, FN: 1, TN: 4}}}
	acc.counts.finish()
	return corpusResult{Name: "lafke-corpus-default", Kind: kindLafkeCorpus, Rev: strings.Repeat("a", 40), Accuracy: acc, Report: rep}
}

func TestSummaryExplainsALafkeCorpusRun(t *testing.T) {
	r := result{Env: environment{Lafke: "v0.1.0", Engine: "engine: /x (v0.2.2)"}, Corpora: []corpusResult{sampleCorpusResult(strings.Repeat("b", 64), 8, 18)}}
	md := summaryMarkdown([]result{r})
	for _, want := range []string{
		"Lafke corpus",
		"`lafke-corpus-default`",
		"| Split | Cases | TP | FP | FN | TN | Recall | Precision | FPR | F1 | J |",
		"| `evaluation` | 3 | 1 | 1 | 0 | 1 | 100.00% | 50.00% | 50.00% | 66.67% | 50.00% |",
		"| `development` |", "| `evaluation` |", // by split
		"| `flask` |",                            // by framework
		"| `template` |", "| `transformation` |", // by generation
		"| `CWE-89` |",
		"8 of 10 pairs", // both cases of a pair right
		"18 of 20",      // derived cases that agree with their parent
		"1 timed out",   // failures are shown apart
		"1 not fully analyzed",
		"Unknown: 2 cases",
		"such safe cases: 2",
		"not a held-out evaluation",
		"not an official score",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("%q is missing from:\n%s", want, md)
		}
	}
	for _, bad := range []string{"holdout key", "key_id"} {
		if strings.Contains(md, bad) {
			t.Errorf("%q must not be in the summary", bad)
		}
	}
}

func TestSummaryWithoutALafkeCorpusIsUnchanged(t *testing.T) {
	r := result{Corpora: []corpusResult{{Name: "other", Kind: "juliet", Accuracy: &accuracy{FPDefined: true}}}}
	if md := summaryMarkdown([]result{r}); strings.Contains(md, "Lafke corpus") {
		t.Fatalf("a corpus section appeared:\n%s", md)
	}
}

func TestCompareShowsPairsAndConsistencyAndRefusesOtherContent(t *testing.T) {
	a := stored{Label: "#1", result: result{Corpora: []corpusResult{sampleCorpusResult(strings.Repeat("b", 64), 8, 18)}}}
	b := stored{Label: "#2", result: result{Corpora: []corpusResult{sampleCorpusResult(strings.Repeat("c", 64), 9, 20)}}}
	// Another export is another set of cases: its numbers are named, not compared.
	md := compareMarkdown(a, b)
	for _, want := range []string{"Not compared", "files_digest"} {
		if !strings.Contains(md, want) {
			t.Errorf("%q is missing from:\n%s", want, md)
		}
	}
	for _, bad := range []string{"80.00% → 90.00%", "90.00% → 100.00%"} {
		if strings.Contains(md, bad) {
			t.Errorf("results of other content were compared (%q):\n%s", bad, md)
		}
	}
	same := compareMarkdown(a, stored{Label: "#2", result: result{Corpora: []corpusResult{sampleCorpusResult(strings.Repeat("b", 64), 9, 20)}}})
	for _, want := range []string{"Lafke corpus", "80.00% → 90.00%", "90.00% → 100.00%"} {
		if !strings.Contains(same, want) {
			t.Errorf("%q is missing from:\n%s", want, same)
		}
	}
	if strings.Contains(same, "Not compared") {
		t.Errorf("the same content was refused:\n%s", same)
	}
}
