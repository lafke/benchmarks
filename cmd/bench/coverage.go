package main

import (
	"encoding/json"
	"os"
)

// Only counts and enumerated states leave the private run directory.
type sourceCoverage struct {
	CountsUnavailable bool           `json:"counts_unavailable,omitempty"`
	Outcome           string         `json:"outcome,omitempty"`
	StopReason        string         `json:"stop_reason,omitempty"`
	StopStage         string         `json:"stop_stage,omitempty"`
	WorkBudget        string         `json:"work_budget,omitempty"`
	Status            string         `json:"status"`
	Discovered        int            `json:"discovered_files"`
	Processed         int            `json:"source_files_processed"`
	Files             map[string]int `json:"files_by_status,omitempty"`
	Calls             int            `json:"unresolved_calls"`
	Imports           int            `json:"unresolved_imports"`
	Exports           int            `json:"unresolved_exports"`
	Gaps              int            `json:"solver_gaps"`
	Truncated         bool           `json:"solver_truncated"`
}

func readCoverage(path string) *sourceCoverage {
	unavailable := &sourceCoverage{Status: "unavailable"}
	data, err := os.ReadFile(path)
	if err != nil {
		return unavailable
	}
	var raw struct {
		Outcome    json.RawMessage
		Status     string
		Discovered *int `json:"discovered_files"`
		Progress   struct {
			Stop *struct {
				Stage  string
				Reason json.RawMessage
			}
			Processed *int `json:"source_files_processed"`
		}
		Coverage struct {
			Files   []struct{ Status string }
			Calls   []json.RawMessage              `json:"unresolved_calls"`
			Imports map[string][]string            `json:"unresolved_imports"`
			Exports map[string]map[string][]string `json:"unresolved_exports"`
			Solver  struct {
				Gaps      []json.RawMessage
				Truncated bool
			}
		}
	}
	if json.Unmarshal(data, &raw) != nil {
		return unavailable
	}
	out := &sourceCoverage{Status: raw.Status}
	if raw.Outcome != nil {
		_ = json.Unmarshal(raw.Outcome, &out.Outcome)
		switch out.Outcome {
		case "complete", "partial", "incomplete", "timeout", "cancelled", "failed", "unknown":
		default:
			out.Outcome = "unknown"
		}
	}
	if stop := raw.Progress.Stop; stop != nil {
		switch stop.Stage {
		case "discovery", "source", "libraries", "dataflow", "go", "infrastructure", "graph":
			out.StopStage = stop.Stage
		default:
			out.StopStage = "unknown"
		}
		var reason string
		var budget struct {
			Kind string `json:"work_budget_exceeded"`
		}
		_ = json.Unmarshal(stop.Reason, &reason)
		switch reason {
		case "deadline_exceeded", "cancelled", "function_budget_exceeded", "parser_budget_exceeded":
			out.StopReason = reason
		default:
			out.StopReason = "unknown"
			if json.Unmarshal(stop.Reason, &budget) == nil {
				switch budget.Kind {
				case "project", "function_evaluation", "loop_iteration", "graph":
					out.StopReason = "work_budget_exceeded"
					out.WorkBudget = budget.Kind
				}
			}
		}
	}
	switch raw.Status {
	case "legacy", "failed":
		return out
	case "finished", "partial", "stopped":
	default:
		out.Status = "unavailable"
		return out
	}
	// Preserve sanitized outcome and stop evidence even when counters are unusable.
	invalidCounts := *out
	invalidCounts.CountsUnavailable = true
	c := raw.Coverage
	if raw.Discovered == nil || c.Files == nil || *raw.Discovered != len(c.Files) || raw.Progress.Processed == nil || *raw.Progress.Processed < 0 || *raw.Progress.Processed > *raw.Discovered {
		return &invalidCounts
	}
	out.Discovered, out.Processed = *raw.Discovered, *raw.Progress.Processed
	out.Files = map[string]int{}
	out.Calls, out.Gaps, out.Truncated = len(c.Calls), len(c.Solver.Gaps), c.Solver.Truncated
	for _, f := range c.Files {
		switch f.Status {
		case "analyzed", "incomplete", "skipped", "pending", "visited":
			out.Files[f.Status]++
		default:
			return &invalidCounts
		}
	}
	for _, names := range c.Imports {
		out.Imports += len(names)
	}
	for _, modules := range c.Exports {
		for _, names := range modules {
			out.Exports += len(names)
		}
	}
	return out
}

// The CLI describes source analysis before the final report. Process errors
// and marker findings can still prevent a clean result.
func (c *sourceCoverage) analysisState() string {
	if c == nil {
		return analysisOK
	}
	switch {
	case c.Status == "failed" || c.Outcome == "failed":
		return analysisError
	case c.Outcome == "timeout":
		return analysisTimeout
	case c.Status == "legacy", c.Status == "partial", c.Status == "stopped", c.Status == "unavailable", c.CountsUnavailable, c.StopReason != "":
		return analysisIncomplete
	case c.Outcome != "" && c.Outcome != "complete":
		return analysisIncomplete
	}
	return analysisOK
}

func (r *unitResult) analysisState() string {
	switch {
	case r.unsupported != "":
		return analysisUnsupported
	case r.timedOut:
		return analysisTimeout
	case r.failed != "":
		return analysisError
	}
	if state := r.diag.Coverage.analysisState(); state != analysisOK {
		return state
	}
	if r.incomplete > 0 {
		return analysisIncomplete
	}
	return analysisOK
}
