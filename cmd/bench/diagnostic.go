package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
)

type diagnostic struct {
	Coverage    *sourceCoverage `json:"source_coverage,omitempty"`
	Kind        string          `json:"kind"`
	Exit        *int            `json:"exit_code,omitempty"`
	Stderr      string          `json:"stderr,omitempty"`
	StderrBytes int             `json:"stderr_bytes,omitempty"`
	Incomplete  int             `json:"incomplete,omitempty"`
}

// Preserve only known phrases. Arbitrary tool text may contain source or credentials.
type stderrSummary struct{ diagnostic }

func (s *stderrSummary) Write(p []byte) (int, error) {
	s.StderrBytes += len(p)
	if len(p) == 0 {
		return 0, nil
	}
	if s.Stderr == "" {
		s.Stderr = "[redacted]"
	}
	lower := strings.ToLower(string(p))
	for _, phrase := range []string{"engine failed", "start engine", "run engine", "permission denied", "no such file or directory", "out of memory", "invalid engine response", "engine not found", "analysis stopped before completion", "deadline exceeded"} {
		if strings.Contains(lower, phrase) {
			s.Stderr = phrase
			break
		}
	}
	return len(p), nil
}

func failureRecord(out string, run runInfo, corpus, unit string, d diagnostic) error {
	if err := os.MkdirAll(out, 0755); err != nil {
		return err
	}
	f, err := os.CreateTemp(out, "failure-*.jsonl")
	if err != nil {
		return err
	}
	defer f.Close()
	return json.NewEncoder(f).Encode(map[string]any{"run": run, "corpus": corpus, "unit": unit, "diagnostic": d})
}

func preparationError(err error) diagnostic {
	d := diagnostic{Kind: "preparation_failed"}
	if errors.Is(err, os.ErrNotExist) {
		d.Kind = "missing_target_or_cache"
	}
	return d
}

func (d diagnostic) failure() error { return fmt.Errorf("lafke: %s", d.Kind) }
