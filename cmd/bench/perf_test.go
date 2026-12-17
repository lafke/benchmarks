package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCountLines(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "a.py"), []byte("x\ny\nz\n"), 0o644)
	os.MkdirAll(filepath.Join(dir, "lib"), 0o755)
	os.WriteFile(filepath.Join(dir, "lib", "b.py"), []byte("one\ntwo"), 0o644) // no final newline
	os.WriteFile(filepath.Join(dir, "empty"), nil, 0o644)
	files, lines := countLines(dir)
	if files != 3 || lines != 5 {
		t.Fatalf("%d files, %d lines", files, lines)
	}
	if f, l := countLines(filepath.Join(dir, "missing")); f != 0 || l != 0 {
		t.Fatalf("%d, %d", f, l)
	}
}

func TestPerfOfOneJobIsATimingAndOfSeveralIsNot(t *testing.T) {
	var us []unit
	res := map[string]*unitResult{}
	for i, w := range []float64{1, 2, 3, 4, 10} {
		name := string(rune('a' + i))
		dir := t.TempDir()
		os.WriteFile(filepath.Join(dir, "f.py"), []byte(strings.Repeat("x\n", 10*(i+1))), 0o644)
		us = append(us, unit{Name: name, Dir: dir})
		res[name] = &unitResult{wall: w, cpu: w / 2, rss: 100 + float64(i)}
	}
	res["c"].timedOut = true
	res["c"].wall = 3
	res["d"].unsupported = "no"
	res["d"].wall, res["d"].cpu, res["d"].rss = 0, 0, 0

	p := perfOf(us, res, 1)
	if p.Contended || p.Jobs != 1 || p.Measured != 3 || p.TimedOut != 1 || p.Unsupported != 1 {
		t.Fatalf("%+v", p)
	}
	if p.Wall.Sum != 13 || p.Wall.Median != 2 || p.Wall.Max != 10 || p.CPU.Sum != 6.5 || p.RSS.Max != 104 {
		t.Fatalf("wall %+v cpu %+v rss %+v", p.Wall, p.CPU, p.RSS)
	}
	if p.Throughput == nil || p.Throughput.CasesPerSecond != 3.0/13 || p.Throughput.LinesPerSecond != float64(10+20+50)/13 {
		t.Fatalf("throughput %+v", p.Throughput)
	}
	if len(p.Scaling) == 0 {
		t.Fatal("no scaling rows")
	}
	q := perfOf(us, res, 4)
	if !q.Contended || q.Throughput != nil {
		t.Fatalf("times measured with four analyses at once are a throughput: %+v", q)
	}
	if q.Note == "" {
		t.Fatal("a contended measurement says nothing about it")
	}
}

func TestScalingBucketsGroupByFilesAndLines(t *testing.T) {
	rows := scalingRows([]perfPoint{
		{files: 1, lines: 10, wall: 1, cpu: 1, rss: 10}, {files: 1, lines: 90, wall: 3, cpu: 2, rss: 30},
		{files: 3, lines: 500, wall: 5, cpu: 4, rss: 50}, {files: 12, lines: 20000, wall: 9, cpu: 8, rss: 90},
	})
	by := map[string]scaleRow{}
	for _, r := range rows {
		by[r.By+" "+r.Bucket] = r
	}
	if r := by["files 1"]; r.Cases != 2 || r.MedianWall != 2 || r.MaxRSS != 30 {
		t.Fatalf("%+v", r)
	}
	if r := by["files 5+"]; r.Cases != 1 {
		t.Fatalf("%+v in %v", r, rows)
	}
	if r := by["lines <100"]; r.Cases != 2 {
		t.Fatalf("%+v in %v", r, rows)
	}
	if r := by["lines 10000+"]; r.Cases != 1 {
		t.Fatalf("%+v in %v", r, rows)
	}
}

type fakeAdapter struct {
	calls int
	walls []float64
}

func (*fakeAdapter) Name() string             { return "fake" }
func (*fakeAdapter) Supports(string) string   { return "" }
func (*fakeAdapter) Version() (string, error) { return "1", nil }
func (f *fakeAdapter) Analyze(_ context.Context, in toolInput) (toolOutput, error) {
	w := f.walls[f.calls%len(f.walls)]
	f.calls++
	return toolOutput{Stats: runStats{Wall: w, CPU: w / 2, RSS: 50}}, nil
}

func TestSamplesTakeTheSmallestMedianAndLargestCase(t *testing.T) {
	var us []unit
	for i, n := range []int{50, 10, 90, 30, 70} {
		dir := t.TempDir()
		os.WriteFile(filepath.Join(dir, "f.py"), []byte(strings.Repeat("x\n", n)), 0o644)
		us = append(us, unit{Name: string(rune('a' + i)), Dir: dir})
	}
	a := &fakeAdapter{walls: []float64{5, 1, 1, 1}}
	got, err := samplePerf(a, us, 3, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || got[0].Case != "b" || got[1].Case != "a" || got[2].Case != "c" {
		t.Fatalf("%+v", got)
	}
	s := got[0]
	// The first call of a sample is its first run, and the three after it are the warm ones.
	if s.First.Wall != 5 || s.Warm.Runs != 3 || s.Warm.Wall.Median != 1 || s.Lines != 10 || s.Files != 1 {
		t.Fatalf("%+v", s)
	}
	if !s.Warm.Stable {
		t.Fatalf("identical runs are not stable: %+v", s.Warm)
	}
	if a.calls != 3*(1+3) {
		t.Fatalf("%d calls", a.calls)
	}
}

func TestSamplesOfFewRunsAreNotStable(t *testing.T) {
	us := []unit{{Name: "a", Dir: t.TempDir()}}
	a := &fakeAdapter{walls: []float64{1, 1, 3, 1, 5, 1}}
	got, err := samplePerf(a, us, 5, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if got[0].Warm.Stable || got[0].Warm.CV < 0.15 {
		t.Fatalf("a spread of 1 to 5 seconds is stable: %+v", got[0].Warm)
	}
	few, _ := samplePerf(&fakeAdapter{walls: []float64{1}}, us, 2, time.Minute)
	if few[0].Warm.Stable {
		t.Fatal("two runs are called stable")
	}
}

func TestPerformanceComparisonRefusesWhatWasMeasuredUnderLoad(t *testing.T) {
	th := defaultThresholds()
	mk := func(contended bool, wall float64) corpusResult {
		return corpusResult{Name: "lc", Report: &corpusReport{Perf: &perfReport{Contended: contended, Jobs: 1, Samples: []perfSample{
			{Case: "a", Warm: warmStats{Runs: 5, Wall: stats{Median: wall, Stdev: 0.1}, RSS: stats{Median: 100}}},
		}}}}
	}
	r := &corpusRegress{Name: "lc"}
	r.comparePerformance(mk(false, 1), mk(false, 2), true, th)
	r.judge(th)
	if len(r.Violations) != 1 || !strings.Contains(r.Violations[0], "time") {
		t.Fatalf("%v", r.Violations)
	}
	r = &corpusRegress{Name: "lc"}
	r.comparePerformance(mk(false, 1), mk(true, 2), true, th)
	r.judge(th)
	if len(r.Violations) != 0 || len(r.Note) == 0 {
		t.Fatalf("a measurement made under load was compared: %v %v", r.Violations, r.Note)
	}
}

func TestAMemoryLimitWrapsTheCommand(t *testing.T) {
	exe, args := limitMemory("/bin/tool", []string{"a", "b"}, 0)
	if exe != "/bin/tool" || len(args) != 2 {
		t.Fatalf("%s %v", exe, args)
	}
	exe, args = limitMemory("/bin/tool", []string{"a", "b"}, 512)
	if memoryLimitSupported {
		if exe != "sh" || !strings.Contains(strings.Join(args, " "), "ulimit -v 524288") || args[len(args)-3] != "/bin/tool" {
			t.Fatalf("%s %v", exe, args)
		}
	}
}
