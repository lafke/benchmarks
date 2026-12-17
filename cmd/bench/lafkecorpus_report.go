package main

import (
	"encoding/csv"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
)

// The report of a Lafke corpus run beyond the accuracy table: the two schemes of metrics with
// the coverage they stand on, the slices, where the false positives and false negatives are,
// and time and memory. The same data is in the JSON result; the CSV file holds the slices.

// sliceTablesShown are the axes the Markdown shows, with their titles, in order. The JSON and
// the CSV have all of them.
var sliceTablesShown = []struct{ dim, title string }{
	{"language", "By language"},
	{"cwe", "By weakness"},
	{"category", "By category"},
	{"data_flow", "By data flow"},
	{"control_flow", "By control flow"},
	{"input_channel", "By input channel"},
	{"project_structure", "By project structure"},
	{"hard_negative", "By hard-negative technique"},
	{"complexity", "By complexity"},
	{"files", "By number of files"},
}

func metricsMarkdown(c corpusResult) string {
	r := c.Report
	m := r.Metrics
	if m == nil || c.Accuracy == nil {
		return ""
	}
	var b strings.Builder
	cv, d, ao, wc := m.Coverage, m.Difference, m.AnalyzedOnly, m.WorstCase
	fmt.Fprintf(&b, "Metrics (scheme `%s`):\n\n", m.Scheme)
	fmt.Fprintf(&b, "| Scheme | Cases | TP | FP | FN | TN | Recall | Precision | FPR | FNR | F1 | J |\n| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |\n")
	a := c.Accuracy
	fmt.Fprintf(&b, "| Accuracy of the result (every vulnerable case counts) | %d | %d | %d | %d | %d | %s | %s | %s | %s | %s | %s |\n", a.Labeled, a.TP, a.FP, a.FN, a.TN,
		pct(a.Recall), pct(a.Precision), pct(a.FPR), pct(a.FNR), pct(a.F1), pct(a.Youden))
	fmt.Fprintf(&b, "| Analyzed-only (finished analyses) | %d | %d | %d | %d | %d | %s | %s | %s | %s | %s | %s |\n", ao.Cases, ao.TP, ao.FP, ao.FN, ao.TN,
		pct(ao.Recall), pct(ao.Precision), pct(ao.FPR), pct(ao.FNR), pct(ao.F1), pct(ao.Youden))
	fmt.Fprintf(&b, "| Worst case (every labeled case; an unfinished safe case is a false positive) | %d | %d | %d | %d | %d | %s | %s | %s | %s | %s | %s |\n", wc.Cases, wc.TP, wc.FP, wc.FN, wc.TN,
		pct(wc.Recall), pct(wc.Precision), pct(wc.FPR), pct(wc.FNR), pct(wc.F1), pct(wc.Youden))
	fmt.Fprintf(&b, "\nThe analyzed-only row leaves out every case whose analysis did not finish, so a tool that gives up on hard cases looks better in it; the worst case cannot be improved that way. Read the first row as the result for a user, and the others as its bounds, with the coverage:\n\n")
	fmt.Fprintf(&b, "| Cases | Unsupported | Attempted | Complete | Not fully analyzed | Timed out | Failed | Unknown label |\n| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |\n| %d | %d | %d | %d | %d | %d | %d | %d |\n",
		cv.Cases, cv.Unsupported, cv.Attempted, cv.Complete, cv.Incomplete, cv.TimedOut, cv.Failed, cv.OutOfScope)
	fmt.Fprintf(&b, "\nSupport coverage %s. Analysis coverage %s. Incomplete analysis rate %s. Timeout rate %s. Error rate %s.\n", pct(cv.SupportCoverage), pct(cv.AnalysisCoverage), pct(cv.IncompleteRate), pct(cv.TimeoutRate), pct(cv.ErrorRate))
	if d.VulnerableNotAnalyzed+d.SafeNotAnalyzed > 0 {
		fmt.Fprintf(&b, "\nWhere the two rows differ: vulnerable cases without a finished analysis %d (false negatives in the first row: %d); safe cases without one %d (no finding, so in neither count of the first row: %d).\n",
			d.VulnerableNotAnalyzed, d.FNNotAnalyzed, d.SafeNotAnalyzed, d.SafeUnscored)
	}
	ac := m.Accounting
	if ac.Balanced {
		fmt.Fprintf(&b, "\nWhere every case went: %d cases, %d unknown (in no matrix), %d labeled; of those %d are in the accuracy matrix and %d are not scored (safe, no finished analysis, no finding); %d are in the analyzed-only matrix and %d are not analyzed.\n",
			ac.Cases, ac.Unknown, ac.Labeled, ac.Scored, ac.SafeUnscored, ac.AnalyzedOnly, ac.NotAnalyzed)
	} else {
		fmt.Fprintf(&b, "\n**The counts of this run do not add up** (%d cases, %d unknown, %d labeled, %d scored, %d not scored, %d analyzed-only, %d not analyzed). This is a defect of the benchmark program: do not use these numbers.\n",
			ac.Cases, ac.Unknown, ac.Labeled, ac.Scored, ac.SafeUnscored, ac.AnalyzedOnly, ac.NotAnalyzed)
	}
	return b.String()
}

// slicesMarkdown shows the tables of the slices that have more than one row, or the axis is the
// language or the weakness.
func slicesMarkdown(r *corpusReport) string {
	var b strings.Builder
	for _, t := range sliceTablesShown {
		m := r.Slices[t.dim]
		if len(m) == 0 {
			continue
		}
		fmt.Fprintf(&b, "\n%s:\n\n%s", t.title, sliceTable(strings.ToUpper(t.title[3:4])+t.title[4:], m))
	}
	if r.MetadataMissing {
		fmt.Fprintf(&b, "\nThe slices by data flow, control flow, input channel, project structure, hard-negative technique and complexity need the evaluation metadata, which this run did not have.\n")
	}
	return b.String()
}

// breakdownMarkdown names the weaknesses and languages with the most false positives and false negatives.
func breakdownMarkdown(r *corpusReport) string {
	top := func(dim string, pick func(*sliceStats) int) string {
		type kv struct {
			k string
			n int
		}
		var all []kv
		for k, s := range r.Slices[dim] {
			if n := pick(s); n > 0 {
				all = append(all, kv{k, n})
			}
		}
		slices.SortFunc(all, func(a, b kv) int {
			if a.n != b.n {
				return b.n - a.n
			}
			return strings.Compare(a.k, b.k)
		})
		var parts []string
		for i, x := range all {
			if i == 5 {
				break
			}
			parts = append(parts, fmt.Sprintf("`%s` %d", x.k, x.n))
		}
		if len(parts) == 0 {
			return "none"
		}
		return strings.Join(parts, ", ")
	}
	fn := func(s *sliceStats) int { return s.FN }
	fp := func(s *sliceStats) int { return s.FP }
	var b strings.Builder
	fmt.Fprintf(&b, "\nFalse positives and false negatives (the five largest):\n\n")
	fmt.Fprintf(&b, "- False negatives by weakness: %s. By language: %s.\n", top("cwe", fn), top("language", fn))
	fmt.Fprintf(&b, "- False positives by weakness: %s. By language: %s.\n", top("cwe", fp), top("language", fp))
	return b.String()
}

func perfMarkdown(p *perfReport) string {
	if p == nil || (p.Measured == 0 && len(p.Samples) == 0) {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "\nTime and memory (not a score; a faster tool that finds less is not better):\n\n")
	if p.Measured > 0 {
		fmt.Fprintf(&b, "%d analyses with %d at a time: wall time per case median %.2f s, 95th percentile %.2f s, longest %.2f s; CPU time %.1f s in total; peak memory per case median %.0f MiB, largest %.0f MiB.", p.Measured, p.Jobs, p.Wall.Median, p.Wall.P95, p.Wall.Max, p.CPU.Sum, p.RSS.Median, p.RSS.Max)
		if p.Throughput != nil {
			fmt.Fprintf(&b, " Throughput %.2f cases, %.1f files and %.0f lines per second.", p.Throughput.CasesPerSecond, p.Throughput.FilesPerSecond, p.Throughput.LinesPerSecond)
		}
		fmt.Fprintln(&b)
	}
	if p.Note != "" {
		fmt.Fprintf(&b, "\n%s\n", p.Note)
	}
	if len(p.Scaling) > 0 {
		fmt.Fprintf(&b, "\n| Size | Bucket | Cases | Median wall (s) | Median CPU (s) | Peak memory (MiB) |\n| --- | --- | ---: | ---: | ---: | ---: |\n")
		for _, s := range p.Scaling {
			fmt.Fprintf(&b, "| %s | %s | %d | %.2f | %.2f | %.0f |\n", s.By, s.Bucket, s.Cases, s.MedianWall, s.MedianCPU, s.MaxRSS)
		}
	}
	if len(p.Samples) > 0 {
		fmt.Fprintf(&b, "\nRun one after the other, with nothing else running:\n\n| Case | Size | First run (s) | Warm median (s) | CV | Warm CPU (s) | Peak memory (MiB) | Stable |\n| --- | --- | ---: | ---: | ---: | ---: | ---: | --- |\n")
		for _, s := range p.Samples {
			fmt.Fprintf(&b, "| `%s` (%s) | %d files, %d lines | %.2f | %.2f | %.2f | %.2f | %.0f | %v |\n", s.Case, s.Which, s.Files, s.Lines, s.First.Wall, s.Warm.Wall.Median, s.Warm.CV, s.Warm.CPU.Median, s.Warm.RSS.Median, s.Warm.Stable)
		}
		fmt.Fprintf(&b, "\nThe first run is the first measured run of the case in this process; the file cache of the system may already hold its files. A measurement is stable with at least three warm runs and a CV (spread over mean) of at most 0.15; only stable ones are fit for a comparison.\n")
	}
	return b.String()
}

// slicesCSV rows: one per slice.
var slicesCSVHeader = []string{"corpus", "dimension", "key", "cases", "tp", "fp", "fn", "tn", "recall", "precision", "fpr", "fnr", "f1", "youden_j", "coverage", "not_complete"}

func writeSlicesCSV(path, corpus string, r *corpusReport) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	w := csv.NewWriter(f)
	w.Write(slicesCSVHeader)
	num := func(v float64) string { return strconv.FormatFloat(v, 'f', 6, 64) }
	for _, dim := range sortedKeys(r.Slices) {
		for _, k := range sortedKeys(r.Slices[dim]) {
			s := r.Slices[dim][k]
			w.Write([]string{corpus, dim, k, strconv.Itoa(s.Cases), strconv.Itoa(s.TP), strconv.Itoa(s.FP), strconv.Itoa(s.FN), strconv.Itoa(s.TN),
				num(s.Recall), num(s.Precision), num(s.FPR), num(s.FNR), num(s.F1), num(s.Youden), num(s.Coverage), strconv.Itoa(s.NotComplete)})
		}
	}
	w.Flush()
	if err := w.Error(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// limitsMarkdown says what a run does not show.
func limitsMarkdown(rs []result, corpora []corpusResult) string {
	var notes []string
	first := rs[0]
	if first.Run != nil {
		t := first.Run.Tool
		if t.Name != "" && t.Name != "lafke" {
			notes = append(notes, fmt.Sprintf("This is a run of %s alone. No claim is made about the other tools: results of several tools are put side by side with `-cross-dir`, which ranks nothing.", t.Name))
		}
		if strings.HasPrefix(t.Rules, "unpinned") {
			notes = append(notes, "The rules of the tool are not pinned to a commit, so this run cannot be repeated exactly.")
		}
	}
	for _, c := range corpora {
		if c.Report != nil && c.Report.Perf != nil && c.Report.Perf.Contended {
			notes = append(notes, "Times were measured with several analyses at a time: they say how long a case took in this run, not how long the tool needs for it.")
			break
		}
	}
	for _, c := range corpora {
		if c.Report != nil && c.Report.Metrics != nil && c.Report.Metrics.Coverage.Unsupported > 0 {
			notes = append(notes, fmt.Sprintf("`%s`: %d cases are in a language or format the tool does not read; they are not counted as analyzed, missed or clean.", c.Name, c.Report.Metrics.Coverage.Unsupported))
		}
	}
	if len(notes) == 0 {
		return ""
	}
	return "\n### Limits\n\n- " + strings.Join(notes, "\n- ") + "\n"
}
