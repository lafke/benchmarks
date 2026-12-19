package main

import (
	"encoding/json"
	"os"
)

// Only counts and enumerated states leave the private run directory.
type sourceCoverage struct {
	Status     string         `json:"status"`
	Discovered int            `json:"discovered_files"`
	Processed  int            `json:"source_files_processed"`
	Files      map[string]int `json:"files_by_status,omitempty"`
	Calls      int            `json:"unresolved_calls"`
	Imports    int            `json:"unresolved_imports"`
	Exports    int            `json:"unresolved_exports"`
	Gaps       int            `json:"solver_gaps"`
	Truncated  bool           `json:"solver_truncated"`
}

func readCoverage(path string) *sourceCoverage {
	unavailable := &sourceCoverage{Status: "unavailable"}
	data, err := os.ReadFile(path)
	if err != nil {
		return unavailable
	}
	var raw struct {
		Status     string
		Discovered *int `json:"discovered_files"`
		Progress   struct {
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
	switch raw.Status {
	case "legacy":
		return &sourceCoverage{Status: "legacy"}
	case "finished", "partial", "stopped":
	default:
		return unavailable
	}
	c := raw.Coverage
	if raw.Discovered == nil || c.Files == nil || *raw.Discovered != len(c.Files) || raw.Progress.Processed == nil || *raw.Progress.Processed < 0 || *raw.Progress.Processed > *raw.Discovered {
		return unavailable
	}
	out := &sourceCoverage{Status: raw.Status, Discovered: *raw.Discovered, Processed: *raw.Progress.Processed, Files: map[string]int{}, Calls: len(c.Calls), Gaps: len(c.Solver.Gaps), Truncated: c.Solver.Truncated}
	for _, f := range c.Files {
		switch f.Status {
		case "analyzed", "incomplete", "skipped", "pending", "visited":
			out.Files[f.Status]++
		default:
			return unavailable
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
