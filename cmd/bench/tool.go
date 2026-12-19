package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// A tool is anything that reads the files of a case and reports findings. Lafke, Semgrep and
// CodeQL are tools here, each behind an adapter that turns its command line and its report into
// the same things: a run of one case, and findings with a file, a line and CWEs.
//
// What an adapter gets is a toolInput: the directory of the case, the prefix its file names
// get in the findings, and the language of the files. Nothing else about the case is passed on:
// not its label, its weakness, its framework, its pair or the name of the corpus entry. A test
// holds the type to these three fields.
type toolInput struct {
	Dir      string
	Prefix   string
	Language string
}

// toolOutput is what an adapter reports for one case.
type toolOutput struct {
	Findings []finding
	// Incomplete counts the files or steps the tool says it could not analyze fully.
	Incomplete int
	Stats      runStats
}

// runStats are the time and memory one run of a tool took.
type runStats struct {
	diag diagnostic
	Wall float64 // seconds
	CPU  float64 // seconds, user plus system, children included
	RSS  float64 // MiB, peak, children included
}

type toolAdapter interface {
	Name() string
	// Supports returns "" when the tool reads the language, and why not otherwise. A language
	// the tool does not read is "unsupported", which is not a failure of the tool and not a
	// negative answer: the case is not analyzed.
	Supports(language string) string
	// Version is the version of the tool, as it reports it.
	Version() (string, error)
	// Analyze runs the tool on one case. errTimeout means the context ended first.
	Analyze(ctx context.Context, in toolInput) (toolOutput, error)
}

// errUnreadable is a report that is not what the tool writes.
var errUnreadable = errors.New("the report could not be read")

// runCommand runs a command, with its working directory and its environment added to the
// process's, and returns its output and what the run took. The exit code is returned, not
// judged: -1 when the command did not start. A run that outlives the context is killed with its
// children and is errTimeout.
func runCommand(ctx context.Context, exe string, args []string, dir string, env []string) ([]byte, runStats, int, error) {
	exe, args = limitMemory(exe, args, memoryLimitMiB)
	cmd := exec.CommandContext(ctx, exe, args...)
	killGroupOnCancel(cmd)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), env...)
	var out bytes.Buffer
	cmd.Stdout = &out
	start := time.Now()
	err := cmd.Run()
	st := runStats{Wall: time.Since(start).Seconds()}
	if ctx.Err() != nil {
		return nil, st, -1, errTimeout
	}
	code := 0
	if err != nil {
		var ee *exec.ExitError
		if !errors.As(err, &ee) {
			return nil, st, -1, err
		}
		code = ee.ExitCode()
	}
	if ps := cmd.ProcessState; ps != nil {
		st.CPU = (ps.UserTime() + ps.SystemTime()).Seconds()
		st.RSS = peakRSSMiB(ps)
	}
	return out.Bytes(), st, code, nil
}

func (s *runStats) add(o runStats) {
	s.Wall += o.Wall
	s.CPU += o.CPU
	s.RSS = max(s.RSS, o.RSS)
}

// exitError is a tool that exited with a status that is not success.
type exitError struct{ code int }

func (e exitError) Error() string { return fmt.Sprintf("exited with status %d", e.code) }

// toolVersion runs `exe args` and returns the first line of its output.
func toolVersion(exe string, args ...string) (string, error) {
	b, err := exec.Command(exe, args...).Output()
	if err != nil {
		return "", fmt.Errorf("%s %s: %w", filepath.Base(exe), strings.Join(args, " "), err)
	}
	line, _, _ := strings.Cut(strings.TrimSpace(string(b)), "\n")
	return strings.TrimSpace(line), nil
}

// ---- lafke ----

type lafkeAdapter struct {
	scratch string
	exe     string
	command []string // the corpus entry's command, such as "sast"
}

func (*lafkeAdapter) Name() string { return "lafke" }

// Supports: which languages lafke reads is for its engine to say, and it says so in the report.
func (*lafkeAdapter) Supports(string) string { return "" }

func (a *lafkeAdapter) Version() (string, error) { return output(a.exe, "version") }

func (a *lafkeAdapter) Analyze(ctx context.Context, in toolInput) (toolOutput, error) {
	deadline, ok := ctx.Deadline()
	timeout := 24 * time.Hour
	if ok {
		timeout = time.Until(deadline)
	}
	args := append(append([]string{}, a.command...), in.Dir, "--format", "json", "--fail-on", "critical")
	if _, err := os.Stat(in.Dir); os.IsNotExist(err) {
		d := diagnostic{Kind: "missing_target"}
		return toolOutput{Stats: runStats{diag: d}}, d.failure()
	}
	detail := ""
	if a.scratch != "" && len(a.command) > 0 && a.command[0] == "sast" {
		f, err := os.CreateTemp(a.scratch, "analysis-*")
		if err != nil {
			return toolOutput{Stats: runStats{diag: diagnostic{Coverage: &sourceCoverage{Status: "unavailable"}}}}, errors.New("cannot create analysis output")
		}
		detail = f.Name()
		f.Close()
		defer os.Remove(detail)
		args = append(args, "--analysis-output", detail)
	}
	st, report, err := measureStats(a.exe, args, true, true, timeout)
	out := toolOutput{Stats: st}
	d := &out.Stats.diag
	if detail != "" {
		d.Coverage = readCoverage(detail)
	}
	switch {
	case errors.Is(err, errTimeout):
		d.Kind = "timeout"
		return out, err
	case err != nil:
		d.Kind = "execution_failed"
	case d.Coverage.analysisState() == analysisError:
		d.Kind = "execution_failed"
	case len(bytes.TrimSpace(report)) == 0:
		d.Kind = "empty_stdout"
	case !json.Valid(report):
		d.Kind = "invalid_json"
	default:
		out.Findings, out.Incomplete, err = parseFindings(report, in.Prefix)
		// Keep the historical marker count independent of the CLI outcome.
		c := d.Coverage
		switch {
		case err != nil:
			d.Kind = "invalid_report"
		case out.Incomplete > 0 || c.analysisState() != analysisOK && c.Status != "unavailable":
			d.Kind = "incomplete"
			d.Incomplete = out.Incomplete
			return out, nil
		case *d.Exit == 2:
			d.Kind = "execution_failed"
		default:
			return out, nil
		}
	}
	return out, d.failure()
}

// ---- semgrep ----

type semgrepAdapter struct {
	exe     string
	configs []string // --config values: rule files, directories, or registry ids
}

func (*semgrepAdapter) Name() string { return "semgrep" }

// Semgrep reads the languages of the corpus; which of them its rules cover is for the rules.
func (*semgrepAdapter) Supports(language string) string {
	if language == "" {
		return "the language of the case is not known"
	}
	return ""
}

func (a *semgrepAdapter) Version() (string, error) { return toolVersion(a.exe, "--version") }

func (a *semgrepAdapter) Analyze(ctx context.Context, in toolInput) (toolOutput, error) {
	args := []string{"scan", "--json", "--quiet", "--metrics=off", "--disable-version-check", "--no-git-ignore", "--timeout", "60"}
	for _, c := range a.configs {
		args = append(args, "--config", c)
	}
	args = append(args, ".")
	out, st, code, err := runCommand(ctx, a.exe, args, in.Dir, []string{"SEMGREP_SEND_METRICS=off", "SEMGREP_ENABLE_VERSION_CHECK=0"})
	if err != nil {
		return toolOutput{}, err
	}
	// Without --error, Semgrep exits 0 whatever it finds. Any other status is a failed run.
	if code != 0 {
		return toolOutput{}, exitError{code}
	}
	fs, incomplete, err := parseSemgrep(out, in.Prefix)
	if err != nil {
		return toolOutput{}, err
	}
	return toolOutput{Findings: fs, Incomplete: incomplete, Stats: st}, nil
}

var cweNumRe = regexp.MustCompile(`(?i)cwe-0*(\d+)`)

func cweNumbers(texts ...string) []int {
	var out []int
	seen := map[int]bool{}
	for _, t := range texts {
		for _, m := range cweNumRe.FindAllStringSubmatch(t, -1) {
			n, _ := strconv.Atoi(m[1])
			if n > 0 && !seen[n] {
				seen[n] = true
				out = append(out, n)
			}
		}
	}
	return out
}

func normPath(p, root, prefix string) string {
	p = strings.TrimPrefix(p, "file://")
	if root != "" && filepath.IsAbs(p) {
		if rel, err := filepath.Rel(root, p); err == nil && !strings.HasPrefix(rel, "..") {
			p = rel
		}
	}
	p = filepath.ToSlash(filepath.Clean(p))
	if prefix != "" {
		p = strings.TrimSuffix(prefix, "/") + "/" + p
	}
	return p
}

// parseSemgrep reads `semgrep --json`. Every entry of "errors" counts as a part of the analysis
// that is not complete: a file that did not parse, or a rule that failed. A report without
// "results" is not a clean analysis.
func parseSemgrep(report []byte, prefix string) ([]finding, int, error) {
	var rep struct {
		Results *[]struct {
			CheckID string `json:"check_id"`
			Path    string `json:"path"`
			Start   struct {
				Line int `json:"line"`
			} `json:"start"`
			Extra struct {
				Message  string `json:"message"`
				Metadata struct {
					CWE json.RawMessage `json:"cwe"`
				} `json:"metadata"`
			} `json:"extra"`
		} `json:"results"`
		Errors []json.RawMessage `json:"errors"`
	}
	if err := json.Unmarshal(report, &rep); err != nil {
		return nil, 0, fmt.Errorf("%w: %v", errUnreadable, err)
	}
	if rep.Results == nil {
		return nil, 0, fmt.Errorf("%w: no results", errUnreadable)
	}
	var out []finding
	for _, r := range *rep.Results {
		var texts []string
		var one string
		var many []string
		if json.Unmarshal(r.Extra.Metadata.CWE, &many) == nil {
			texts = many
		} else if json.Unmarshal(r.Extra.Metadata.CWE, &one) == nil {
			texts = []string{one}
		}
		out = append(out, finding{ID: r.CheckID, Detail: r.Extra.Message, CWEs: cweNumbers(texts...), File: normPath(r.Path, "", prefix), Line: r.Start.Line})
	}
	return out, len(rep.Errors), nil
}

// ---- codeql ----

type codeqlAdapter struct {
	exe     string
	queries string // a query suite; by default the security-extended suite of the language's pack
}

func (*codeqlAdapter) Name() string { return "codeql" }

// codeqlLanguages maps a corpus language to the CodeQL language, and to the pack of its queries.
var codeqlLanguages = map[string][2]string{
	"python":     {"python", "python"},
	"javascript": {"javascript-typescript", "javascript"},
	"typescript": {"javascript-typescript", "javascript"},
	"tsx":        {"javascript-typescript", "javascript"},
	"go":         {"go", "go"},
	"java":       {"java-kotlin", "java"},
	"csharp":     {"csharp", "csharp"},
	"ruby":       {"ruby", "ruby"},
}

func (*codeqlAdapter) Supports(language string) string {
	if language == "kotlin" {
		// With build mode none CodeQL skips Kotlin code and warns; its Kotlin analysis needs a build.
		return "CodeQL analyzes Kotlin only from a build, and the databases here are created without one (build mode none)"
	}
	if _, ok := codeqlLanguages[language]; ok {
		return ""
	}
	if language == "" {
		return "the language of the case is not known"
	}
	return "CodeQL has no extractor for " + language
}

var codeqlVersionRe = regexp.MustCompile(`release (\d+(\.\d+)+)`)

func (a *codeqlAdapter) Version() (string, error) {
	line, err := toolVersion(a.exe, "version")
	if err != nil {
		return "", err
	}
	if m := codeqlVersionRe.FindStringSubmatch(line); m != nil {
		return m[1], nil
	}
	return line, nil
}

// Analyze creates a database of the case and runs the queries on it. The build mode "none" is
// used for the languages that need a build, so the case does not have to build.
func (a *codeqlAdapter) Analyze(ctx context.Context, in toolInput) (toolOutput, error) {
	lang, ok := codeqlLanguages[in.Language]
	if !ok {
		return toolOutput{}, fmt.Errorf("codeql does not read %q", in.Language)
	}
	work, err := os.MkdirTemp("", "bench-codeql-")
	if err != nil {
		return toolOutput{}, err
	}
	defer os.RemoveAll(work)
	db, sarif := filepath.Join(work, "db"), filepath.Join(work, "out.sarif")
	var total runStats
	create := []string{"database", "create", db, "--language=" + lang[0], "--source-root=" + in.Dir, "--threads=1", "--overwrite"}
	if lang[0] == "java-kotlin" || lang[0] == "csharp" {
		create = append(create, "--build-mode=none")
	}
	_, st, code, err := runCommand(ctx, a.exe, create, "", nil)
	total.add(st)
	if err != nil {
		return toolOutput{}, err
	}
	if code != 0 {
		return toolOutput{}, exitError{code}
	}
	queries := a.queries
	if queries == "" {
		queries = fmt.Sprintf("codeql/%s-queries:codeql-suites/%s-security-extended.qls", lang[1], lang[1])
	}
	_, st, code, err = runCommand(ctx, a.exe, []string{"database", "analyze", db, queries, "--format=sarif-latest", "--output=" + sarif, "--threads=1"}, "", nil)
	total.add(st)
	if err != nil {
		return toolOutput{}, err
	}
	if code != 0 {
		return toolOutput{}, exitError{code}
	}
	report, err := os.ReadFile(sarif)
	if err != nil {
		return toolOutput{}, fmt.Errorf("%w: %v", errUnreadable, err)
	}
	fs, incomplete, err := parseSARIF(report, in.Dir, in.Prefix)
	if err != nil {
		return toolOutput{}, err
	}
	return toolOutput{Findings: fs, Incomplete: incomplete, Stats: total}, nil
}

// parseSARIF reads a SARIF 2.1 file. The CWEs of a finding come from the tags of its rule
// (external/cwe/cwe-089). root is the directory that absolute file names are made relative to.
// A tool notification of level error counts as a part of the analysis that is not complete.
func parseSARIF(report []byte, root, prefix string) ([]finding, int, error) {
	type location struct {
		PhysicalLocation struct {
			ArtifactLocation struct {
				URI string `json:"uri"`
			} `json:"artifactLocation"`
			Region struct {
				StartLine int `json:"startLine"`
			} `json:"region"`
		} `json:"physicalLocation"`
	}
	var doc struct {
		Runs []struct {
			Tool struct {
				Driver struct {
					Rules []struct {
						ID         string `json:"id"`
						Properties struct {
							Tags []string `json:"tags"`
						} `json:"properties"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID    string                `json:"ruleId"`
				Message   struct{ Text string } `json:"message"`
				Locations []location            `json:"locations"`
				CodeFlows []struct {
					ThreadFlows []struct {
						Locations []struct {
							Location location `json:"location"`
						} `json:"locations"`
					} `json:"threadFlows"`
				} `json:"codeFlows"`
			} `json:"results"`
			Invocations []struct {
				Notifications []struct {
					Level string `json:"level"`
				} `json:"toolExecutionNotifications"`
			} `json:"invocations"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(report, &doc); err != nil {
		return nil, 0, fmt.Errorf("%w: %v", errUnreadable, err)
	}
	if len(doc.Runs) == 0 {
		return nil, 0, fmt.Errorf("%w: no run", errUnreadable)
	}
	var out []finding
	incomplete := 0
	for _, run := range doc.Runs {
		cwes := map[string][]int{}
		for _, r := range run.Tool.Driver.Rules {
			cwes[r.ID] = cweNumbers(r.Properties.Tags...)
		}
		for _, inv := range run.Invocations {
			for _, n := range inv.Notifications {
				if n.Level == "error" {
					incomplete++
				}
			}
		}
		for _, r := range run.Results {
			if len(r.Locations) == 0 {
				continue
			}
			l := r.Locations[0].PhysicalLocation
			f := finding{ID: r.RuleID, Detail: r.Message.Text, CWEs: cwes[r.RuleID], File: normPath(l.ArtifactLocation.URI, root, prefix), Line: l.Region.StartLine}
			if len(r.CodeFlows) > 0 && len(r.CodeFlows[0].ThreadFlows) > 0 {
				for _, step := range r.CodeFlows[0].ThreadFlows[0].Locations {
					p := step.Location.PhysicalLocation
					f.Trace = append(f.Trace, loc{normPath(p.ArtifactLocation.URI, root, prefix), p.Region.StartLine})
				}
			}
			out = append(out, f)
		}
	}
	return out, incomplete, nil
}

// ---- running one case ----

// analyzeWith runs a tool on one case and reads what happened as the case's result. A tool that
// does not read the language is not run. A timeout is always the case's result. Any other
// failure is an error, unless tolerant is set, when it is the case's result too.
func analyzeWith(a toolAdapter, u unit, language, prefix string, timeout time.Duration, tolerant bool) (*unitResult, error) {
	if why := a.Supports(language); why != "" {
		return &unitResult{unsupported: why}, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	out, err := a.Analyze(ctx, toolInput{Dir: u.Dir, Prefix: prefix, Language: language})
	r := &unitResult{diag: out.Stats.diag, wall: out.Stats.Wall, cpu: out.Stats.CPU, rss: out.Stats.RSS}
	switch {
	case errors.Is(err, errTimeout):
		r.timedOut = true
		r.diag.Kind = "timeout"
	case err == nil:
		r.findings, r.incomplete = out.Findings, out.Incomplete
	default:
		if r.diag.Kind == "" {
			r.diag.Kind = "execution_failed"
		}
		r.failed = failureText(err)
		if a.Name() == "lafke" {
			r.failed = "lafke: " + r.diag.Kind
		}
		if !tolerant {
			return r, fmt.Errorf("%s: %w", u.Name, err)
		}
	}
	return r, nil
}

// analyzeUnit is analyzeWith for a unit of a corpus: the language is read from the case, when the
// unit is one, and the prefix from the unit.
func analyzeUnit(a toolAdapter, c *corpus, u unit, timeout time.Duration, tolerant bool) (*unitResult, error) {
	language := ""
	if m, ok := u.Meta.(*corpusUnit); ok {
		language = m.c.Language
	}
	r, err := analyzeWith(a, u, language, u.Prefix, timeout, tolerant)
	if err != nil {
		return r, fmt.Errorf("%s: %w", c.Name, err)
	}
	return r, nil
}

// ---- configuration ----

// toolRules is a set of rules the tool reads, pinned to a commit of a repository. It is fetched
// when the run starts and is not kept in this repository.
type toolRules struct {
	Repo  string   `json:"repo"`
	Rev   string   `json:"rev"`
	Paths []string `json:"paths,omitempty"`
}

// toolConfig is what a run is told about one tool, in the file given with -tools.
type toolConfig struct {
	Exe string `json:"exe,omitempty"`
	// Version, when set, is the version the tool must report; another one stops the run.
	Version string `json:"version,omitempty"`
	// Config are Semgrep's --config values. With Rules they are paths inside the checkout.
	Config  []string   `json:"config,omitempty"`
	Rules   *toolRules `json:"rules,omitempty"`
	Queries string     `json:"queries,omitempty"` // CodeQL's query suite
}

type toolsConfig map[string]toolConfig

var toolNames = []string{"lafke", "semgrep", "codeql"}

var fullRevRe = regexp.MustCompile(`^[0-9a-f]{40}$`)

func (c toolConfig) validate(name string) error {
	if r := c.Rules; r != nil {
		if r.Repo == "" || !fullRevRe.MatchString(r.Rev) {
			return fmt.Errorf("%s: rules need a repo and a full 40-character commit, not a branch or a tag", name)
		}
		for _, p := range append(slicesClone(c.Config), r.Paths...) {
			if filepath.IsAbs(p) || strings.HasPrefix(filepath.ToSlash(filepath.Clean(p)), "..") {
				return fmt.Errorf("%s: %q must be a path inside the rules", name, p)
			}
		}
	}
	return nil
}

func slicesClone(s []string) []string { return append([]string(nil), s...) }

// loadTools reads the -tools file. An unknown tool or key is an error.
func loadTools(path string) (toolsConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var cfg toolsConfig
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	for name, c := range cfg {
		known := false
		for _, n := range toolNames {
			known = known || n == name
		}
		if !known {
			return nil, fmt.Errorf("%s: unknown tool %q (have %s)", path, name, strings.Join(toolNames, ", "))
		}
		if err := c.validate(name); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
	}
	return cfg, nil
}

// newAdapter builds the adapter of a tool. rulesDir is where the pinned rules were fetched, and
// command is the command of the corpus entry for lafke.
func newAdapter(name string, cfg *toolConfig, rulesDir string, command []string) (toolAdapter, error) {
	if cfg == nil {
		cfg = &toolConfig{}
	}
	exe := cfg.Exe
	switch name {
	case "lafke":
		if exe == "" {
			exe = "lafke"
		}
		return &lafkeAdapter{exe: exe, command: command}, nil
	case "semgrep":
		if exe == "" {
			exe = "semgrep"
		}
		var configs []string
		for _, c := range cfg.Config {
			if cfg.Rules != nil {
				c = filepath.Join(rulesDir, c)
			}
			configs = append(configs, c)
		}
		if cfg.Rules != nil && len(cfg.Config) == 0 {
			configs = []string{rulesDir}
		}
		if len(configs) == 0 {
			return nil, fmt.Errorf("semgrep needs rules: give config (rule files or registry ids) or pinned rules in the tools file; there is no implicit rule set")
		}
		return &semgrepAdapter{exe: exe, configs: configs}, nil
	case "codeql":
		if exe == "" {
			exe = "codeql"
		}
		return &codeqlAdapter{exe: exe, queries: cfg.Queries}, nil
	}
	return nil, fmt.Errorf("unknown tool %q (have %s)", name, strings.Join(toolNames, ", "))
}

// setupTool builds the adapter of a tool for a run and says what it is: its version, and the
// rules it runs with. A tool that cannot be run is an error that says it is not available, and
// the run reports nothing for it. e fetches pinned rules and may be nil when there are none.
func setupTool(name string, cfgs toolsConfig, e *env, command []string) (toolAdapter, toolInfo, error) {
	cfg := cfgs[name]
	rulesDir := ""
	info := toolInfo{Name: name}
	if r := cfg.Rules; r != nil {
		if e == nil {
			return nil, info, fmt.Errorf("%s: rules are fetched by a run", name)
		}
		rulesDir = filepath.Join(e.cache, "rules-"+cacheKey(r))
		if err := retry(func() error { return e.fetchRepo(rulesDir, r.Repo, r.Rev, r.Paths) }); err != nil {
			return nil, info, fmt.Errorf("%s: fetch the rules: %w", name, err)
		}
		info.Rules = r.Repo + "@" + r.Rev
	}
	a, err := newAdapter(name, &cfg, rulesDir, command)
	if err != nil {
		return nil, info, err
	}
	if info.Rules == "" {
		switch s := a.(type) {
		case *semgrepAdapter:
			info.Rules = "unpinned: " + strings.Join(s.configs, ", ")
		case *codeqlAdapter:
			info.Rules = "queries: " + cmp0(s.queries, "default security-extended suite of the bundle")
		}
	}
	if name != "lafke" {
		v, err := a.Version()
		if err != nil {
			return nil, info, fmt.Errorf("%s is not available (%v): nothing is reported for it", name, err)
		}
		if cfg.Version != "" && v != cfg.Version {
			return nil, info, fmt.Errorf("%s is %s, the tools file asks for %s", name, v, cfg.Version)
		}
		info.Version = v
	}
	return a, info, nil
}

func cmp0(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
