// Command bench measures lafke on pinned public corpora: wall time and peak memory, and
// detection accuracy against the labels each corpus comes with.
//
// Corpora are fetched at the exact revision in corpora.json, so every run analyzes the same
// source. The units of a corpus are fetched and analyzed in parallel; timing runs are sequential
// so that they do not disturb each other. Results are written as JSON together with the
// environment they were measured in.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"
)

type environment struct {
	OS     string `json:"os"`
	Arch   string `json:"arch"`
	CPUs   int    `json:"cpus"`
	Go     string `json:"go"`
	Lafke  string `json:"lafke"`
	Engine string `json:"engine"`
	// Where the platform says so: the CPU model, the memory and the kernel of the machine.
	CPUModel  string `json:"cpu_model,omitempty"`
	MemoryMiB int    `json:"memory_mib,omitempty"`
	Kernel    string `json:"kernel,omitempty"`
}

type corpusResult struct {
	CPU         *stats                `json:"cpu_seconds,omitempty"`
	CasesFile   string                `json:"cases_file,omitempty"`
	Diagnostics map[string]diagnostic `json:"diagnostics,omitempty"`
	Name        string                `json:"name"`
	Kind        string                `json:"kind"`
	Repo        string                `json:"repo"`
	Rev         string                `json:"rev"`
	Command     []string              `json:"command"`
	Units       int                   `json:"units"`
	Wall        *stats                `json:"wall_seconds,omitempty"`
	RSS         *stats                `json:"peak_rss_mib,omitempty"`
	Accuracy    *accuracy             `json:"accuracy,omitempty"`
	Samples     map[string][]float64  `json:"samples,omitempty"`
	Report      *corpusReport         `json:"lafke_corpus,omitempty"` // what a suite reports beyond the accuracy
	// Conditions are the parts that decide whether the accuracy of this corpus compares with
	// another result's; see conditions.go.
	Conditions map[string]string `json:"conditions,omitempty"`
}

type result struct {
	// Schema is the version of this file; see resultSchema. Results from before it was recorded
	// have none.
	Schema  int            `json:"result_schema,omitempty"`
	Date    string         `json:"date"`
	Env     environment    `json:"environment"`
	Runs    int            `json:"runs_per_corpus"`
	Jobs    int            `json:"jobs"`
	Run     *runInfo       `json:"run,omitempty"`
	Corpora []corpusResult `json:"corpora"`
}

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "bench:", err)
		os.Exit(1)
	}
}

func logf(format string, a ...any) { fmt.Fprintf(os.Stderr, format+"\n", a...) }

func run() error {
	lafke := flag.String("lafke", "lafke", "lafke executable")
	engineRev := flag.String("engine-revision", "", "full source commit supplied by the engine builder")
	cliSHA := flag.String("lafke-sha256", "", "expected CLI SHA-256")
	engineSHA := flag.String("engine-sha256", "", "expected engine SHA-256")
	toolName := flag.String("tool", "lafke", "the tool to evaluate: lafke, semgrep or codeql; the others only read the lafke-corpus entries")
	toolsFile := flag.String("tools", "", "a JSON file with the executable, version and rules of each tool (see the README)")
	runs := flag.Int("runs", 5, "measured runs per corpus; 0 skips timing and only scores accuracy")
	jobs := flag.Int("jobs", max(2, runtime.NumCPU()/2), "parallel git operations and lafke runs for accuracy")
	corporaFile := flag.String("corpora", "corpora.json", "corpora definition")
	cache := flag.String("cache", ".cache", "where corpora are fetched")
	unitTimeout := flag.Duration("unit-timeout", 10*time.Minute, "give up on one lafke run after this long; the unit then has no findings")
	tolerance := flag.Int("location-tolerance", 0, "lines outside an expected location where a finding still counts as being at it (Lafke corpus; 0 is an exact match); recorded as a condition of the scoring")
	memLimit := flag.Int("memory-limit-mib", 0, "limit the address space of every tool run to this many MiB (ulimit -v; Unix only); 0 is no limit")
	out := flag.String("out", "results", "directory for the JSON result")
	merge := flag.String("merge", "", "merge the JSON results in this directory into one job summary and exit")
	summary := flag.Bool("summary", true, "append the results to the GitHub Actions job summary (GITHUB_STEP_SUMMARY)")
	history := flag.Bool("history", false, "list the results in -out with the numbers -base and -head take, and exit")
	baseRef := flag.String("base", "", "compare results: the result number to start from, or \"latest\"")
	headRef := flag.String("head", "", "compare results: the result number to compare to, or \"latest\"; give -base or -head, the other one defaults to the latest result")
	baseDir := flag.String("base-dir", "", "compare runs: a directory with the results of the run to start from (with -head-dir)")
	headDir := flag.String("head-dir", "", "compare runs: a directory with the results of the run to compare to (with -base-dir)")
	list := flag.Bool("list", false, "print the corpus names as a JSON array and exit; only the default tier unless -tier says otherwise")
	tier := flag.String("tier", "", "which corpora run: default (no choice), extended, full or all; -only names run whatever their tier")
	var only, exportFlags, metadataFlags, crossDirs multiFlag
	flag.Var(&crossDirs, "cross-dir", "put the results of several tools side by side: a directory with the results of one tool's run (repeatable, at least two); the report ranks nothing")
	crossJSON := flag.String("cross-json", "", "with -cross-dir: also write the report as JSON to this file")
	flag.Var(&only, "only", "run only this corpus (repeatable)")
	flag.Var(&exportFlags, "corpus-export", "evaluate this local Lafke corpus tree export for a lafke-corpus entry, as name=directory (repeatable); it must match the pin of the entry")
	flag.Var(&metadataFlags, "corpus-metadata", "the evaluation metadata of a local export, as name=directory (repeatable); it is verified against the export and the pin, and only used to slice the results")
	doRegress := flag.Bool("regress", false, "with -base and -head, or -base-dir and -head-dir: check the second result for regressions against the first, case by case; exit 0 if none, 1 if a threshold was crossed, 2 if the results cannot be compared")
	thresholdsFile := flag.String("thresholds", "", "with -regress: a JSON file of thresholds over the strict defaults (see the README)")
	regressJSON := flag.String("regress-json", "", "with -regress: also write the comparison as JSON to this file")
	pinDir := flag.String("corpus-pin", "", "verify the Lafke corpus tree export in this directory, print the pin for corpora.json and exit")
	pinMeta := flag.String("corpus-pin-metadata", "", "with -corpus-pin: the evaluation metadata of the export, verified and added to the pin")
	pinSuite := flag.String("corpus-pin-suite", "default", "with -corpus-pin: the suite the export was generated with")
	flag.Parse()

	if *merge != "" {
		return mergeResults(*merge)
	}
	if *pinDir != "" {
		return printPin(*pinDir, *pinMeta, *pinSuite)
	}
	if *history {
		return printHistory(*out)
	}
	if len(crossDirs) > 0 {
		return crossRuns(crossDirs, *crossJSON, os.Stdout)
	}
	if *doRegress {
		var code int
		var err error
		switch {
		case *baseDir != "" || *headDir != "":
			if *baseDir == "" || *headDir == "" {
				err = fmt.Errorf("-base-dir and -head-dir go together")
				code = exitUnusable
			} else {
				code, err = regressRuns(*baseDir, *headDir, *thresholdsFile, *regressJSON, os.Stdout)
			}
		case *baseRef != "" || *headRef != "":
			code, err = regressResults(*out, *baseRef, *headRef, *thresholdsFile, *regressJSON, os.Stdout)
		default:
			err, code = fmt.Errorf("-regress needs -base and -head, or -base-dir and -head-dir"), exitUnusable
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "bench:", err)
		}
		os.Exit(code)
	}
	if *baseDir != "" || *headDir != "" {
		if *baseDir == "" || *headDir == "" {
			return fmt.Errorf("-base-dir and -head-dir go together")
		}
		return compareRuns(*baseDir, *headDir)
	}
	if *baseRef != "" || *headRef != "" {
		return compareResults(*out, *baseRef, *headRef)
	}
	cfg, err := loadCorpora(*corporaFile)
	if err != nil {
		return err
	}
	selected, err := selectCorpora(cfg, only, *tier)
	if err != nil {
		return err
	}
	if *list {
		names := []string{}
		for _, c := range selected {
			names = append(names, c.Name)
		}
		b, _ := json.Marshal(names)
		fmt.Println(string(b))
		return nil
	}
	exports, err := parseExportFlags(exportFlags)
	if err != nil {
		return fmt.Errorf("-corpus-export: %w", err)
	}
	metadata, err := parseExportFlags(metadataFlags)
	if err != nil {
		return fmt.Errorf("-corpus-metadata: %w", err)
	}
	for flagName, set := range map[string]map[string]string{"-corpus-export": exports, "-corpus-metadata": metadata} {
		for name := range set {
			if !slices.ContainsFunc(cfg.Corpora, func(c corpus) bool { return c.Name == name && strings.HasPrefix(c.Kind, kindLafkeCorpus) }) {
				return fmt.Errorf("%s: %q is not a %s corpus in %s", flagName, name, kindLafkeCorpus, *corporaFile)
			}
		}
	}
	for name := range metadata {
		if exports[name] == "" {
			return fmt.Errorf("-corpus-metadata: %q has no -corpus-export: metadata of a generated corpus is generated with it", name)
		}
	}
	if *memLimit < 0 || (*memLimit > 0 && !memoryLimitSupported) {
		return fmt.Errorf("-memory-limit-mib needs a shell to set the limit and must not be negative")
	}
	memoryLimitMiB = *memLimit
	if *tolerance < 0 {
		return fmt.Errorf("-location-tolerance must not be negative")
	}
	locationTolerance = *tolerance
	if *runs < 0 || *jobs < 1 {
		return fmt.Errorf("-runs must be 0 or more and -jobs at least 1")
	}
	absCache, err := filepath.Abs(*cache)
	if err != nil {
		return err
	}

	var tools toolsConfig
	if *toolsFile != "" {
		if tools, err = loadTools(*toolsFile); err != nil {
			return err
		}
	}
	if *toolName != "lafke" {
		for _, c := range selected {
			if !strings.HasPrefix(c.Kind, kindLafkeCorpus) {
				return fmt.Errorf("-tool %s: %s is a %s corpus, and other tools only read the %s corpora", *toolName, c.Name, c.Kind, kindLafkeCorpus)
			}
		}
	}
	e := &env{cache: absCache, groups: newCWEGroups(cfg.CWEGroups), sem: make(chan struct{}, *jobs), exports: exports, metadata: metadata}
	cleanup, err := e.startRun()
	if err != nil {
		return err
	}
	defer cleanup()
	env0 := describeEnvironment()
	var toolInfo0 toolInfo
	var corpusNames []string
	for _, c := range selected {
		corpusNames = append(corpusNames, c.Name)
	}
	run0 := runInfo{
		MemoryLimit: *memLimit, Tool: toolInfo0, Benchmark: benchRevision(),
		Runs: *runs, Jobs: *jobs, UnitTimeoutSeconds: unitTimeout.Seconds(), Tier: *tier, Corpora: corpusNames,
		Scoring: scoringInfo{Scheme: metricsScheme, LocationToleranceLines: *tolerance, CWEGroupsSHA256: cweGroupsDigest(cfg.CWEGroups)},
	}
	startupError := func(kind string, err error) error {
		d := diagnostic{Kind: kind}
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			var stderr stderrSummary
			stderr.Write(ee.Stderr)
			d.StderrBytes = stderr.StderrBytes
			d.Stderr = stderr.Stderr
			code := ee.ExitCode()
			d.Exit = &code
		}
		if save := failureRecord(*out, run0, "", "", d); save != nil {
			return save
		}
		return err
	}
	var scratch, originalCLI, originalStatus string
	var adapter toolAdapter // for the tools other than lafke
	if *toolName == "lafke" {
		*lafke, err = exec.LookPath(*lafke)
		if err != nil {
			return startupError("cli_missing", err)
		}
		originalCLI = *lafke
		cliDigest := fileDigest(originalCLI)
		if cliDigest == "" || *cliSHA != "" && *cliSHA != cliDigest {
			return startupError("binary_mismatch", fmt.Errorf("CLI digest missing or different from pin"))
		}
		*lafke, err = snapshotExecutable(filepath.Join(e.work, "cli"), originalCLI, cliDigest)
		if err != nil {
			return startupError("binary_mismatch", err)
		}
		version, err := output(*lafke, "version")
		if err != nil {
			return startupError("cli_failed", err)
		}
		// Discovery must respect a bundled engine next to the original CLI.
		enginePath := os.Getenv("LAFKE_ENGINE")
		if enginePath == "" {
			originalStatus, err = output(originalCLI, "engine", "status")
			if err != nil {
				return startupError("engine_status_failed", err)
			}
			enginePath = statusPath(originalStatus)
		} else {
			originalStatus = "engine: " + enginePath + " (local)"
		}
		engineHash := fileDigest(enginePath)
		if engineHash == "" {
			return startupError("engine_missing", fmt.Errorf("cannot identify engine binary"))
		}
		if *engineSHA != "" && *engineSHA != engineHash {
			return startupError("binary_mismatch", fmt.Errorf("engine digest differs from pin"))
		}
		stagedEngine, err := snapshotExecutable(filepath.Join(e.work, "engine"), enginePath, engineHash)
		if err != nil {
			return startupError("binary_mismatch", err)
		}
		restore, err := pinEngine(stagedEngine)
		if err != nil {
			return err
		}
		defer restore()
		engine, err := output(*lafke, "engine", "status")
		if err != nil {
			return startupError("engine_status_failed", err)
		}
		if statusPath(engine) != stagedEngine {
			return startupError("binary_mismatch", fmt.Errorf("CLI did not select the staged engine"))
		}
		env0.Engine = publicStatus(engine)
		if help, err := output(*lafke, "sast", "--help"); err == nil && strings.Contains(help, "--analysis-output") {
			scratch = e.work
			run0.AnalysisOutput = true
		}
		toolInfo0 = parseToolInfo("lafke", version, engine)
		env0.Lafke = toolInfo0.Version
		toolInfo0.EngineSHA256 = engineDigest(engine)
		if err := toolInfo0.identify(*lafke, *engineRev); err != nil {
			return err
		}
		if err := toolInfo0.inspectEngine(*lafke, stagedEngine); err != nil {
			return startupError("engine_info_failed", err)
		}
		run0.Tool = toolInfo0
		if toolInfo0.CLIHash != cliDigest || toolInfo0.EngineSHA256 != engineHash {
			return startupError("binary_mismatch", fmt.Errorf("staged binary changed"))
		}
	} else if adapter, toolInfo0, err = setupTool(*toolName, tools, e, nil); err != nil {
		return err
	}
	run0.Tool = toolInfo0
	res := result{Schema: resultSchema, Date: time.Now().UTC().Format(time.RFC3339), Env: env0, Runs: *runs, Jobs: *jobs, Run: &run0}

	// Fetch every corpus at the same time; the semaphore bounds the git operations.
	units := make([][]unit, len(selected))
	if err := parallel(len(selected), len(selected), func(i int) error {
		c := selected[i]
		start := time.Now()
		u, err := suites[c.Kind].prepare(e, c)
		if err == nil && len(u) == 0 {
			err = os.ErrNotExist
		}
		if err != nil {
			if save := failureRecord(*out, run0, c.Name, "", preparationError(err)); save != nil {
				return save
			}
		}
		if err != nil {
			return fmt.Errorf("%s: %w", c.Name, err)
		}
		units[i] = u
		logf("%s: fetched %d unit(s) in %.0fs", c.Name, len(u), time.Since(start).Seconds())
		return nil
	}); err != nil {
		return err
	}

	// Analyze all units of all corpora on one pool, for the findings the scores come from.
	type job struct{ corpus, unit int }
	var queue []job
	for i := range selected {
		for j := range units[i] {
			queue = append(queue, job{i, j})
		}
	}
	results := make([]map[string]*unitResult, len(selected))
	for i := range results {
		results[i] = map[string]*unitResult{}
	}
	var mu sync.Mutex
	var done int
	start := time.Now()
	if err := parallel(len(queue), *jobs, func(k int) error {
		jb := queue[k]
		c, u := selected[jb.corpus], units[jb.corpus][jb.unit]
		_, tolerant := suites[c.Kind].(failureTolerant)
		var r *unitResult
		var err error
		if adapter != nil {
			r, err = analyzeUnit(adapter, c, u, *unitTimeout, tolerant)
		} else {
			r, err = analyzeUnit(&lafkeAdapter{exe: *lafke, command: c.Command, scratch: scratch}, c, u, *unitTimeout, tolerant)
		}
		if err != nil {
			if save := failureRecord(*out, run0, c.Name, u.Name, r.diag); save != nil {
				return save
			}
			return err
		}
		mu.Lock()
		results[jb.corpus][u.Name] = r
		done++
		if done%25 == 0 || done == len(queue) {
			logf("analyzed %d/%d units (%.0fs)", done, len(queue), time.Since(start).Seconds())
		}
		mu.Unlock()
		return nil
	}); err != nil {
		return err
	}

	if err := os.MkdirAll(*out, 0o755); err != nil {
		return err
	}
	name := time.Now().UTC().Format("20060102T150405.000000000Z")
	if len(only) == 1 {
		name = only[0] + "-" + name
	}

	for i, c := range selected {
		cr := corpusResult{Name: c.Name, Kind: c.Kind, Repo: c.Repo, Rev: c.Rev, Command: append([]string{filepath.Base(*lafke)}, c.Command...), Units: len(units[i])}
		acc, rep, err := scoreCorpus(e, c, units[i], results[i])
		if err != nil {
			return fmt.Errorf("%s: %w", c.Name, err)
		}
		for key, r := range results[i] {
			if r.diag.Kind != "" || r.diag.StderrBytes > 0 || r.diag.Coverage != nil {
				if cr.Diagnostics == nil {
					cr.Diagnostics = map[string]diagnostic{}
				}
				cr.Diagnostics[key] = r.diag
			}
			if r.timedOut {
				acc.TimedOut++
			}
		}
		cr.Accuracy, cr.Report = acc, rep
		cr.Conditions = conditionsOf(c, rep, run0)
		if rep != nil {
			// Next to the result, not in it: the records name every case that went wrong.
			rep.DiscrepanciesFile = name + "." + c.Name + ".discrepancies.jsonl"
			if err := writeDiscrepanciesFile(filepath.Join(*out, rep.DiscrepanciesFile), rep); err != nil {
				return fmt.Errorf("%s: %w", c.Name, err)
			}
			rep.SlicesCSVFile = name + "." + c.Name + ".slices.csv"
			if err := writeSlicesCSV(filepath.Join(*out, rep.SlicesCSVFile), c.Name, rep); err != nil {
				return fmt.Errorf("%s: %w", c.Name, err)
			}
		}
		records := acc.records
		cr.CasesFile = name + "." + c.Name + ".cases.jsonl"
		if rep != nil {
			rep.CasesFile = cr.CasesFile
			records = rep.caseRecords()
		}
		if err := checkRecords(acc, records); err != nil {
			return fmt.Errorf("%s: %w", c.Name, err)
		}
		if err := writeCasesFile(filepath.Join(*out, cr.CasesFile), records); err != nil {
			return err
		}
		logf("%s: %s", c.Name, accRow(acc.counts, acc.FPDefined))

		if rep != nil && rep.Perf != nil && *runs > 0 && len(units[i]) > 1 {
			// One case after the other, with nothing else running: the numbers a comparison uses.
			sampler := adapter
			if sampler == nil {
				sampler = &lafkeAdapter{exe: *lafke, command: c.Command}
			}
			logf("%s: measuring the smallest, median and largest case, %d warm runs each", c.Name, *runs)
			if rep.Perf.Samples, err = samplePerf(sampler, units[i], *runs, 4**unitTimeout); err != nil {
				logf("%s: not measured: %v", c.Name, err)
				rep.Perf.Note = strings.TrimSpace(rep.Perf.Note + " The sample runs failed: " + failureText(err))
				err = nil
			}
		}
		timed := len(units[i]) == 1
		if c.Timing != nil {
			timed = *c.Timing
		}
		if timed && *runs > 0 && adapter != nil {
			logf("%s: timing is only measured for lafke so far; skipped for %s", c.Name, *toolName)
		} else if timed && *runs > 0 {
			args := lafkeArgs(c, units[i][0].Dir)
			logf("%s: warm-up", c.Name)
			var walls, cpus, rsss []float64
			for k := 0; k <= *runs; k++ {
				st, _, err := measureStats(*lafke, args, false, cr.Accuracy.AnalysisIncomplete > 0, 4**unitTimeout)
				if err != nil {
					st.diag.Kind = "timing_failed"
					if errors.Is(err, errTimeout) {
						st.diag.Kind = "timeout"
					}
					if save := failureRecord(*out, run0, c.Name, "timing", st.diag); save != nil {
						return save
					}
					return fmt.Errorf("%s: %w", c.Name, err)
				}
				if k == 0 {
					continue
				}
				walls, cpus, rsss = append(walls, st.Wall), append(cpus, st.CPU), append(rsss, st.RSS)
				logf("%s: run %d/%d %.2fs %.0f MiB", c.Name, k, *runs, st.Wall, st.RSS)
			}
			w, cpu, r := summarize(walls), summarize(cpus), summarize(rsss)
			cr.Wall, cr.CPU, cr.RSS = &w, &cpu, &r
			cr.Samples = map[string][]float64{"wall_seconds": walls, "cpu_seconds": cpus, "peak_rss_mib": rsss}
		}
		res.Corpora = append(res.Corpora, cr)
	}

	if *toolName == "lafke" {
		status, err := output(*lafke, "engine", "status")
		if err != nil {
			return startupError("engine_status_failed", err)
		}
		if err := toolInfo0.verify(originalCLI, originalStatus); err != nil {
			return startupError("binary_mismatch", err)
		}
		if err := toolInfo0.verify(*lafke, status); err != nil {
			return startupError("binary_mismatch", err)
		}
	}
	path := filepath.Join(*out, name+".json")
	enc, err := json.MarshalIndent(res, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(path, append(enc, '\n'), 0o644); err != nil {
		return err
	}
	fmt.Println(path)
	if !*summary {
		return nil
	}
	return writeSummary([]result{res})
}
