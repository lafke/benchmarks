package main

import (
	"bytes"
	"context"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// Speed and memory are measured apart from accuracy, and are never a score: a faster tool that
// finds less is not better, and the two are reported side by side so neither stands for the
// other.
//
// Two kinds of measurement are made.
//
//   - Every case that is analyzed has the wall time, CPU time and peak memory of its run
//     recorded. When the run uses one job these are timings. When it uses more, the analyses ran
//     at the same time, so each time includes waiting for the others: they are still reported,
//     marked as contended, and a contended measurement is not compared with another.
//   - Three cases (the smallest, the median and the largest by lines) are run again one after
//     the other: once for the first run, then -runs times for the warm runs, with the spread of
//     the warm runs. These are the numbers a comparison between versions uses.
//
// The "first run" is the first measured run of the case in this process. The operating system's
// file cache may already hold its files from the analysis, and no cache is dropped: it is a
// first run of the tool, not a cold machine.

// quantiles of a list of numbers.
type spread struct {
	Median float64 `json:"median"`
	P95    float64 `json:"p95"`
	Max    float64 `json:"max"`
	Sum    float64 `json:"sum"`
}

func spreadOf(v []float64) spread {
	if len(v) == 0 {
		return spread{}
	}
	s := slices.Sorted(slices.Values(v))
	var sum float64
	for _, x := range s {
		sum += x
	}
	rank := func(q float64) float64 { return s[min(len(s)-1, int(math.Ceil(q*float64(len(s))))-1)] }
	return spread{Median: summarize(s).Median, P95: rank(0.95), Max: s[len(s)-1], Sum: sum}
}

type throughput struct {
	CasesPerSecond float64 `json:"cases_per_second"`
	FilesPerSecond float64 `json:"files_per_second"`
	LinesPerSecond float64 `json:"lines_per_second"`
}

// scaleRow is the time of the cases that are about as large as each other.
type scaleRow struct {
	By         string  `json:"by"` // files or lines
	Bucket     string  `json:"bucket"`
	Cases      int     `json:"cases"`
	MedianWall float64 `json:"median_wall_seconds"`
	MedianCPU  float64 `json:"median_cpu_seconds"`
	MaxRSS     float64 `json:"max_rss_mib"`
}

type warmStats struct {
	Runs int   `json:"runs"`
	Wall stats `json:"wall_seconds"`
	CPU  stats `json:"cpu_seconds"`
	RSS  stats `json:"peak_rss_mib"`
	// CV is the spread of the wall times over their mean. A measurement is stable when it has
	// at least three runs and a CV of at most 0.15; the others are not compared.
	CV     float64 `json:"cv"`
	Stable bool    `json:"stable"`
}

type perfSample struct {
	Case  string    `json:"case"`
	Which string    `json:"which"` // smallest, median or largest
	Files int       `json:"files"`
	Lines int       `json:"lines"`
	First runStats  `json:"first_run"`
	Warm  warmStats `json:"warm"`
}

// perfReport is what a run reports about time and memory.
type perfReport struct {
	Jobs int `json:"jobs"`
	// Contended is true when more than one analysis ran at a time.
	Contended   bool         `json:"contended"`
	Note        string       `json:"note,omitempty"`
	Measured    int          `json:"measured"`
	TimedOut    int          `json:"timed_out"`
	Unsupported int          `json:"unsupported"`
	Files       int          `json:"files"`
	Lines       int          `json:"lines"`
	Wall        spread       `json:"wall_seconds"`
	CPU         spread       `json:"cpu_seconds"`
	RSS         spread       `json:"peak_rss_mib"`
	Throughput  *throughput  `json:"throughput,omitempty"`
	Scaling     []scaleRow   `json:"scaling,omitempty"`
	Samples     []perfSample `json:"samples,omitempty"`
}

// countLines counts the regular files below dir and their lines. A directory that cannot be read
// has none.
func countLines(dir string) (files, lines int) {
	filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return nil
		}
		files++
		lines += bytes.Count(b, []byte{'\n'})
		if len(b) > 0 && b[len(b)-1] != '\n' {
			lines++
		}
		return nil
	})
	return files, lines
}

type perfPoint struct {
	files, lines   int
	wall, cpu, rss float64
}

func fileBucketOf(n int) string {
	switch {
	case n <= 1:
		return "1"
	case n == 2:
		return "2"
	case n <= 4:
		return "3-4"
	default:
		return "5+"
	}
}

func lineBucketOf(n int) string {
	switch {
	case n < 100:
		return "<100"
	case n < 1000:
		return "100-999"
	case n < 10000:
		return "1000-9999"
	default:
		return "10000+"
	}
}

// scalingRows groups the measured cases by their size, in files and in lines.
func scalingRows(ps []perfPoint) []scaleRow {
	type key struct{ by, bucket string }
	groups := map[key][]perfPoint{}
	for _, p := range ps {
		groups[key{"files", fileBucketOf(p.files)}] = append(groups[key{"files", fileBucketOf(p.files)}], p)
		groups[key{"lines", lineBucketOf(p.lines)}] = append(groups[key{"lines", lineBucketOf(p.lines)}], p)
	}
	var keys []key
	for k := range groups {
		keys = append(keys, k)
	}
	order := map[string]int{"1": 0, "2": 1, "3-4": 2, "5+": 3, "<100": 0, "100-999": 1, "1000-9999": 2, "10000+": 3}
	slices.SortFunc(keys, func(a, b key) int {
		if a.by != b.by {
			return strings.Compare(b.by, a.by) // files before lines
		}
		return order[a.bucket] - order[b.bucket]
	})
	var out []scaleRow
	for _, k := range keys {
		g := groups[k]
		var w, c []float64
		var rss float64
		for _, p := range g {
			w, c, rss = append(w, p.wall), append(c, p.cpu), max(rss, p.rss)
		}
		out = append(out, scaleRow{By: k.by, Bucket: k.bucket, Cases: len(g), MedianWall: summarize(w).Median, MedianCPU: summarize(c).Median, MaxRSS: rss})
	}
	return out
}

// perfOf summarizes the time and memory of the analyses of a corpus. jobs is how many ran at once.
func perfOf(units []unit, res map[string]*unitResult, jobs int) *perfReport {
	jobs = max(jobs, 1)
	p := &perfReport{Jobs: jobs, Contended: jobs > 1}
	var w, c, r []float64
	var pts []perfPoint
	var lines int
	for _, u := range units {
		x := res[u.Name]
		if x == nil {
			continue
		}
		switch {
		case x.unsupported != "":
			p.Unsupported++
			continue
		case x.timedOut:
			p.TimedOut++
			continue
		case x.wall <= 0:
			continue
		}
		files, l := countLines(u.Dir)
		p.Files += files
		lines += l
		p.Measured++
		w, c, r = append(w, x.wall), append(c, x.cpu), append(r, x.rss)
		pts = append(pts, perfPoint{files, l, x.wall, x.cpu, x.rss})
	}
	p.Lines = lines
	p.Wall, p.CPU, p.RSS = spreadOf(w), spreadOf(c), spreadOf(r)
	p.Scaling = scalingRows(pts)
	switch {
	case p.Contended:
		p.Note = fmt.Sprintf("measured with %d analyses at a time: each time includes waiting for the others, so it is not a timing of the tool alone; run with -jobs 1 for one", jobs)
	case p.Wall.Sum > 0:
		p.Throughput = &throughput{
			CasesPerSecond: float64(p.Measured) / p.Wall.Sum,
			FilesPerSecond: float64(p.Files) / p.Wall.Sum,
			LinesPerSecond: float64(lines) / p.Wall.Sum,
		}
	}
	return p
}

// samplePerf runs the smallest, the median and the largest of the units one after the other, and
// returns their first run and warm runs.
func samplePerf(a toolAdapter, units []unit, runs int, timeout time.Duration) ([]perfSample, error) {
	if len(units) == 0 || runs < 1 {
		return nil, nil
	}
	type sized struct {
		u            unit
		files, lines int
	}
	var all []sized
	for _, u := range units {
		f, l := countLines(u.Dir)
		all = append(all, sized{u, f, l})
	}
	slices.SortStableFunc(all, func(a, b sized) int {
		if a.lines != b.lines {
			return a.lines - b.lines
		}
		return strings.Compare(a.u.Name, b.u.Name)
	})
	picks := []struct {
		which string
		at    int
	}{{"smallest", 0}, {"median", len(all) / 2}, {"largest", len(all) - 1}}
	var out []perfSample
	seen := map[int]bool{}
	for _, pk := range picks {
		if seen[pk.at] {
			continue
		}
		seen[pk.at] = true
		s := all[pk.at]
		lang := ""
		if m, ok := s.u.Meta.(*corpusUnit); ok {
			lang = m.c.Language
		}
		if a.Supports(lang) != "" {
			continue
		}
		in := toolInput{Dir: s.u.Dir, Prefix: s.u.Prefix, Language: lang}
		run := func() (runStats, error) {
			ctx, cancel := context.WithTimeout(context.Background(), timeout)
			defer cancel()
			o, err := a.Analyze(ctx, in)
			return o.Stats, err
		}
		ps := perfSample{Case: s.u.Name, Which: pk.which, Files: s.files, Lines: s.lines}
		var err error
		if ps.First, err = run(); err != nil {
			return nil, fmt.Errorf("measure %s: %w", s.u.Name, err)
		}
		var w, c, r []float64
		for i := 0; i < runs; i++ {
			st, err := run()
			if err != nil {
				return nil, fmt.Errorf("measure %s: %w", s.u.Name, err)
			}
			w, c, r = append(w, st.Wall), append(c, st.CPU), append(r, st.RSS)
		}
		ps.Warm = warmStats{Runs: runs, Wall: summarize(w), CPU: summarize(c), RSS: summarize(r)}
		if ps.Warm.Wall.Mean > 0 {
			ps.Warm.CV = ps.Warm.Wall.Stdev / ps.Warm.Wall.Mean
		}
		ps.Warm.Stable = runs >= 3 && ps.Warm.CV <= 0.15
		out = append(out, ps)
	}
	return out, nil
}

// memoryLimitSupported says whether a memory limit can be set on the tools: it needs a shell.
const memoryLimitSupported = runtimeUnix

// limitMemory wraps a command so that the address space of the tool and its children is limited
// to limit MiB. It is the limit of virtual memory (ulimit -v), which is what a shell can set; a
// tool that reserves more address space than it uses can fail under it while its resident
// memory is small. Zero means no limit, and so does a system without a shell.
func limitMemory(exe string, args []string, limitMiB int) (string, []string) {
	if limitMiB <= 0 || !memoryLimitSupported {
		return exe, args
	}
	wrapped := []string{"-c", fmt.Sprintf(`ulimit -v %d && exec "$0" "$@"`, limitMiB*1024), exe}
	return "sh", append(wrapped, args...)
}
