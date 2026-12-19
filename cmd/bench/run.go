package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// memoryLimitMiB limits the address space of every tool that is run, when it is above zero; see
// limitMemory. It is set once from -memory-limit-mib.
var memoryLimitMiB int

// measure runs lafke once and returns its wall time in seconds, peak memory in MiB and output.
// See measureStats.
func measure(lafke string, args []string, capture, incomplete bool, timeout time.Duration) (wall, rss float64, out []byte, err error) {
	st, out, err := measureStats(lafke, args, capture, incomplete, timeout)
	return st.Wall, st.RSS, out, err
}

// measureStats runs lafke once and returns what the run took and its output.
// Exit code 1 means findings and counts as success. Exit code 2 is an operational error, but lafke
// also uses it for a complete report that says some files could not be analyzed; that is accepted
// when incomplete is set, and the report is checked when it is parsed.
func measureStats(lafke string, args []string, capture, incomplete bool, timeout time.Duration) (runStats, []byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	exe, argv := limitMemory(lafke, args, memoryLimitMiB)
	cmd := exec.CommandContext(ctx, exe, argv...)
	// lafke starts the engine, so on a timeout the whole process group is killed.
	killGroupOnCancel(cmd)
	var stderr stderrSummary
	cmd.Stderr = &stderr
	var buf bytes.Buffer
	if capture {
		cmd.Stdout = &buf
	}
	start := time.Now()
	err := cmd.Run()
	code := -1
	if cmd.ProcessState != nil {
		code = cmd.ProcessState.ExitCode()
	}
	stderr.Exit = &code
	st := runStats{Wall: time.Since(start).Seconds(), diag: stderr.diagnostic}
	if ctx.Err() != nil {
		return st, nil, errTimeout
	}
	if ee, ok := err.(*exec.ExitError); ok && (ee.ExitCode() == 1 || (incomplete && ee.ExitCode() == 2)) {
		err = nil
	}
	if err != nil {
		return st, nil, fmt.Errorf("lafke: %w", err)
	}
	if ps := cmd.ProcessState; ps != nil {
		st.CPU = (ps.UserTime() + ps.SystemTime()).Seconds()
		st.RSS = peakRSSMiB(ps)
	}
	return st, buf.Bytes(), nil
}

// errTimeout is returned by measure when lafke did not finish in time.
var errTimeout = errors.New("timed out")

func output(name string, args ...string) (string, error) {
	b, err := exec.Command(name, args...).Output()
	if err != nil {
		return "", fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), err)
	}
	return strings.TrimSpace(string(b)), nil
}

func lafkeArgs(c *corpus, dir string) []string {
	return append(append([]string{}, c.Command...), dir, "--format", "json", "--fail-on", "critical")
}

// analyze runs lafke on one unit and reads its findings; see analyzeWith.
func analyze(lafke string, c *corpus, u unit, timeout time.Duration, tolerant bool) (*unitResult, error) {
	return analyzeUnit(&lafkeAdapter{exe: lafke, command: c.Command}, c, u, timeout, tolerant)
}

// failureText is why lafke failed, without the paths of this machine.
func failureText(err error) string {
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return fmt.Sprintf("lafke exited with status %d", ee.ExitCode())
	}
	var xe exitError
	if errors.As(err, &xe) {
		return fmt.Sprintf("the tool exited with status %d", xe.code)
	}
	if errors.Is(err, errUnreadable) {
		return errUnreadable.Error()
	}
	return err.Error()
}
