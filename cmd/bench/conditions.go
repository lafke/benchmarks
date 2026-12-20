package main

import (
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"reflect"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// A result says under which conditions it was measured, so that two results are compared only
// when they were scored the same way, and so that a run can be repeated.
//
// Two kinds of condition decide whether results compare. What was scored (the corpus revision,
// the content and the configuration of an export, the scoring rules, the time a unit was given)
// decides whether accuracies compare. Where it was timed decides whether times compare; see
// timingParts. The version of the tool under test is no condition: comparing two versions is the
// point of a comparison.

// resultSchema is the version of the result file. A reader refuses a newer one, which it cannot
// know how to read; a file without one was written before it was recorded, and is read as it was.
const resultSchema = 2

// Version the rules that produce verdicts separately from the formulas
// that aggregate them in the Lafke corpus metrics block.
const scoringScheme = "analysis-state-aware/2"

// scoringInfo records how a finding is matched to a case and which scheme computed the metrics.
type scoringInfo struct {
	Scheme                 string `json:"scheme"`
	LocationToleranceLines int    `json:"location_tolerance_lines"`
	CWEGroupsSHA256        string `json:"cwe_groups_sha256"`
}

// toolInfo says which tool was measured: its name, its version, and what it runs on.
type toolInfo struct {
	EngineInfo           string       `json:"engine_info,omitempty"`
	EngineBuild          *engineBuild `json:"engine_build,omitempty"`
	DeclaredRevision     string       `json:"engine_declared_revision,omitempty"`
	CLIRevisionSource    string       `json:"cli_revision_source,omitempty"`
	EngineRevisionSource string       `json:"engine_revision_source,omitempty"`
	CLIRevision          string       `json:"cli_revision,omitempty"`
	CLIHash              string       `json:"cli_sha256,omitempty"`
	EngineRevision       string       `json:"engine_revision,omitempty"`
	Name                 string       `json:"name"`
	Version              string       `json:"version"`
	Engine               string       `json:"engine,omitempty"`
	EngineVersion        string       `json:"engine_version,omitempty"`
	// EngineSHA256 is the digest of the engine binary. Builds that report the same version, such as
	// two local builds called "dev", differ in it.
	EngineSHA256 string `json:"engine_sha256,omitempty"`
	Protocol     int    `json:"protocol,omitempty"`
	// Rules says which rules a tool that reads them was run with: the repository and the commit
	// they were fetched at, or "unpinned: ..." for rules that are not one commit.
	Rules string `json:"rules,omitempty"`
}

// benchInfo says which revision of this program produced the result.
type benchInfo struct {
	Revision string `json:"revision,omitempty"`
	Dirty    bool   `json:"dirty,omitempty"`
}

// runInfo is the evaluation setting of a run, as far as it is not the environment or a corpus.
type runInfo struct {
	AnalysisOutput     bool        `json:"analysis_output,omitempty"`
	MemoryLimit        int         `json:"memory_limit_mib"`
	Tool               toolInfo    `json:"tool"`
	Benchmark          benchInfo   `json:"benchmark"`
	Runs               int         `json:"runs"`
	Jobs               int         `json:"jobs"`
	UnitTimeoutSeconds float64     `json:"unit_timeout_seconds"`
	Tier               string      `json:"tier,omitempty"`
	Corpora            []string    `json:"corpora"`
	Scoring            scoringInfo `json:"scoring"`
}

func (s scoringInfo) condition() string {
	return fmt.Sprintf("%s/tolerance=%d", s.Scheme, s.LocationToleranceLines)
}

// conditionsOf names the parts that decide whether the accuracy of a corpus compares with another.
func conditionsOf(c *corpus, rep *corpusReport, run runInfo) map[string]string {
	out := map[string]string{
		"kind":                 c.Kind,
		"tool":                 run.Tool.Name,
		"rev":                  c.Rev,
		"command":              strings.Join(c.Command, " "),
		"memory_limit_mib":     strconv.Itoa(run.MemoryLimit),
		"unit_timeout_seconds": strconv.FormatFloat(run.UnitTimeoutSeconds, 'f', -1, 64),
		"scoring":              run.Scoring.condition(),
		"cwe_groups":           run.Scoring.CWEGroupsSHA256,
	}
	entry := *c
	entry.Name = ""
	if b, err := json.Marshal(entry); err == nil {
		out["entry"] = sum(b)
	}
	if run.Tool.Rules != "" {
		out["tool_rules"] = run.Tool.Rules
	}
	addExport(out, rep)
	return out
}

// addExport adds what an export says about itself.
func addExport(out map[string]string, rep *corpusReport) {
	if rep == nil || rep.Export == nil {
		return
	}
	x := rep.Export
	out["config_hash"], out["files_digest"], out["corpus_version"] = x.ConfigHash, x.FilesDigest, x.CorpusVersion
	out["schema_version"], out["generator_version"] = strconv.Itoa(x.SchemaVersion), x.GeneratorVersion
	if x.Metadata != nil {
		out["metadata_digest"] = x.Metadata.FileSHA256
	}
	for k, v := range out {
		if v == "" || v == "0" && k == "schema_version" {
			delete(out, k)
		}
	}
}

// conditions are the recorded conditions of a result or, for one written before they were, what
// it still says: the revision, the command and the digests of its export.
func (c corpusResult) conditions() map[string]string {
	if len(c.Conditions) > 0 {
		return c.Conditions
	}
	out := map[string]string{"kind": c.Kind, "rev": c.Rev, "command": strings.Join(c.Command[min(1, len(c.Command)):], " ")}
	addExport(out, c.Report)
	return out
}

// diffConditions names the parts that two sets of conditions both have and that differ. A part
// that only one side recorded is unknown. A versioned completion policy
// requires positive evidence that both sides used the same policy.
func diffConditions(a, b map[string]string) []string {
	var out []string
	left, hasLeft := a["scoring"]
	right, hasRight := b["scoring"]
	if hasLeft != hasRight && (strings.HasPrefix(left, scoringScheme+"/") || strings.HasPrefix(right, scoringScheme+"/")) {
		out = append(out, "scoring")
	}
	for k, v := range a {
		if w, ok := b[k]; ok && v != w {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

var hexDigestRe = regexp.MustCompile(`^[0-9a-f]{32,}$`)

// conditionValue is a condition as it is shown: a digest is cut to the start that tells it apart.
func conditionValue(v string) string {
	if v == "" {
		return "unrecorded"
	}
	if hexDigestRe.MatchString(v) {
		return v[:12]
	}
	return v
}

// describeDiff names the parts that differ, with their values on both sides.
func describeDiff(a, b map[string]string) []string {
	var out []string
	for _, k := range diffConditions(a, b) {
		out = append(out, fmt.Sprintf("%s (%s → %s)", k, conditionValue(a[k]), conditionValue(b[k])))
	}
	return out
}

// timingParts say whether the times of two results compare: the same kind of machine.
func timingParts(e environment) map[string]string {
	return map[string]string{
		"os": e.OS, "arch": e.Arch, "cpus": strconv.Itoa(e.CPUs), "cpu_model": e.CPUModel,
		"memory_mib": strconv.Itoa(e.MemoryMiB),
		"kernel":     e.Kernel, "go": e.Go,
	}
}

// checkResultSchema refuses a result that a newer program wrote.
func checkResultSchema(name string, r result) error {
	if r.Schema > resultSchema {
		return fmt.Errorf("%s: result_schema %d is newer than this program reads (%d)", name, r.Schema, resultSchema)
	}
	for _, c := range r.Corpora {
		recorded := c.Conditions["scoring"]
		current := r.Run != nil && r.Run.Scoring.Scheme == scoringScheme
		if current || strings.HasPrefix(recorded, scoringScheme+"/") {
			if !current || recorded != r.Run.Scoring.condition() {
				return fmt.Errorf("%s: missing or inconsistent scoring scheme for %s", name, c.Name)
			}
		}
	}
	return nil
}

// Some runners wrote engine_info and still stamped /1 during the change
// to unit-level completion. Isolate those files from original /1 results.
// This is a comparison key only. Never upgrade historical results to /2.
func (r *result) prepareComparison(name string) error {
	if err := checkResultSchema(name, *r); err != nil {
		return err
	}
	if r.Run != nil && r.Run.Tool.EngineInfo != "" && r.Run.Scoring.Scheme == "analysis-state-aware/1" {
		for i := range r.Corpora {
			c := &r.Corpora[i]
			c.Conditions = c.conditions()
			c.Conditions["scoring"] = "transition/" + c.Conditions["scoring"]
		}
	}
	return nil
}

// describeEnvironment records the machine and the toolchain. The CPU model, the memory and the
// kernel are read where the platform offers them and are empty elsewhere.
func describeEnvironment() environment {
	e := environment{OS: runtime.GOOS, Arch: runtime.GOARCH, CPUs: runtime.NumCPU(), Go: runtime.Version()}
	if runtime.GOOS != "linux" {
		return e
	}
	if b, err := os.ReadFile("/proc/cpuinfo"); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if k, v, ok := strings.Cut(l, ":"); ok && strings.TrimSpace(k) == "model name" {
				e.CPUModel = strings.TrimSpace(v)
				break
			}
		}
	}
	if b, err := os.ReadFile("/proc/meminfo"); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if rest, ok := strings.CutPrefix(l, "MemTotal:"); ok {
				if kb, err := strconv.Atoi(strings.Fields(rest)[0]); err == nil {
					e.MemoryMiB = kb / 1024
				}
				break
			}
		}
	}
	if b, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		e.Kernel = strings.TrimSpace(string(b))
	}
	return e
}

var cliVersionPattern = regexp.MustCompile(`^(dev|v?[0-9][0-9a-zA-Z.+_-]*)( \(commit (none|[a-f0-9]{3,40}), built (unknown|[0-9TZ:.+-]+)\))?$`)
var installedVersionPattern = regexp.MustCompile(`^  (none|v?[0-9][0-9a-zA-Z.+_-]*)$`)

// parseToolInfo reads the output of `lafke version` and `lafke engine status`. The path of the
// engine on this machine is not kept.
func parseToolInfo(name, version, status string) toolInfo {
	version, _, _ = strings.Cut(version, "\n")
	if !cliVersionPattern.MatchString(version) {
		version = "unavailable"
	}
	info := toolInfo{Name: name, Version: version}
	if m := regexp.MustCompile(`commit ([0-9a-f]{7,40})[,)]`).FindStringSubmatch(version); m != nil {
		info.CLIRevision = m[1]
		info.CLIRevisionSource = "version_output"
	}
	for _, l := range strings.Split(status, "\n") {
		if v, ok := strings.CutPrefix(l, "protocol:"); ok {
			info.Protocol, _ = strconv.Atoi(strings.TrimSpace(v))
		}
		if v, ok := strings.CutPrefix(l, "engine:"); ok {
			path := statusPath(l)
			rest := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(v), path))
			if rest != "" && !safeVersion.MatchString(rest) {
				rest = "(unavailable)"
			}
			info.Engine = strings.TrimSpace(path[strings.LastIndexAny(path, `\/`)+1:] + " " + rest)
			if i, j := strings.LastIndex(rest, "("), strings.LastIndex(rest, ")"); i >= 0 && j > i {
				info.EngineVersion = rest[i+1 : j]
			}
		}
	}
	return info
}

// statusPath finds the path of the engine in the output of lafke engine status.
func statusPath(status string) string {
	for _, l := range strings.Split(status, "\n") {
		if v, ok := strings.CutPrefix(l, "engine:"); ok {
			path := strings.TrimSpace(v)
			if i := strings.LastIndex(path, " ("); i >= 0 {
				path = path[:i]
			}
			return path
		}
	}
	return ""
}

// engineDigest is the SHA-256 of the engine binary named in the status, or "" when the status
// names none or the file cannot be read.
func engineDigest(status string) string {
	return fileDigest(statusPath(status))
}
func fileDigest(path string) string {
	if path == "" || path == "none" {
		return ""
	}
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

var safeVersion = regexp.MustCompile(`^\([a-zA-Z0-9_.+~-]+\)$`)

// publicStatus keeps the output of lafke engine status without the paths of this machine: each
// absolute path is cut down to its last element, so that a result can be shared.
func publicStatus(status string) string {
	lines := strings.Split(status, "\n")
	for i, l := range lines {
		if strings.HasPrefix(l, "engine:") {
			lines[i] = "engine: " + parseToolInfo("", "", l).Engine
			continue
		}
		if strings.HasPrefix(l, "installed in ") {
			lines[i] = "installed in engine:"
			continue
		}
		if strings.HasPrefix(l, "protocol:") {
			lines[i] = fmt.Sprintf("protocol: %d", parseToolInfo("", "", l).Protocol)
			continue
		}
		if !installedVersionPattern.MatchString(l) {
			lines[i] = ""
		}
	}
	return strings.Join(lines, "\n")
}

// Decoded optional build fields have distinct addresses across result files.
func (t toolInfo) equal(other toolInfo) bool { return reflect.DeepEqual(t, other) }

// benchRevision is the revision of this program's repository, when it is run from one.
func benchRevision() benchInfo {
	rev, err := exec.Command("git", "rev-parse", "HEAD").Output()
	if err != nil {
		return benchInfo{}
	}
	dirty, _ := exec.Command("git", "status", "--porcelain").Output()
	return benchInfo{Revision: strings.TrimSpace(string(rev)), Dirty: len(strings.TrimSpace(string(dirty))) > 0}
}

// cweGroupsDigest identifies the CWE groups that matching used.
func cweGroupsDigest(groups [][]int) string {
	sorted := make([][]int, len(groups))
	for i, g := range groups {
		sorted[i] = slices.Sorted(slices.Values(g))
	}
	slices.SortFunc(sorted, func(a, b []int) int { return slices.Compare(a, b) })
	b, _ := json.Marshal(sorted)
	return sum(b)
}

func (t *toolInfo) identify(cli, engineRev string) error {
	if engineRev != "" && !engineCommit.MatchString(engineRev) {
		return fmt.Errorf("engine revision must be a full commit")
	}
	t.EngineRevision = engineRev
	t.DeclaredRevision = engineRev
	if engineRev != "" {
		t.EngineRevisionSource = "declared"
	}
	t.CLIHash = fileDigest(cli)
	if info, err := buildinfo.ReadFile(cli); err == nil {
		for _, s := range info.Settings {
			if s.Key == "vcs.revision" && fullRevRe.MatchString(s.Value) {
				t.CLIRevision = s.Value
				t.CLIRevisionSource = "go_build_info"
			}
		}
	}
	return nil
}

func (t toolInfo) verify(cli, status string) error {
	if t.CLIHash == "" || fileDigest(cli) != t.CLIHash {
		return fmt.Errorf("CLI digest missing or changed")
	}
	if t.EngineSHA256 == "" || engineDigest(status) != t.EngineSHA256 {
		return fmt.Errorf("engine digest missing or changed")
	}
	return nil
}

func timingDiff(a, b stored) []string {
	parts := func(r stored) map[string]string {
		m := timingParts(r.Env)
		m["runs"] = strconv.Itoa(r.Runs)
		m["jobs"] = strconv.Itoa(r.Jobs)
		if r.Run != nil {
			m["memory_limit_mib"] = strconv.Itoa(r.Run.MemoryLimit)
		}
		return m
	}
	diff := diffConditions(parts(a), parts(b))
	if a.mixedTiming || b.mixedTiming {
		diff = append(diff, "mixed measurement conditions")
	}
	for _, r := range []stored{a, b} {
		if r.Env.OS == "" || r.Env.Arch == "" || r.Env.CPUs == 0 || r.Env.CPUModel == "" || r.Env.MemoryMiB == 0 || r.Env.Kernel == "" {
			diff = append(diff, "incomplete machine information")
			break
		}
	}
	return diff
}
