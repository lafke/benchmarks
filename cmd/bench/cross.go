package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
)

// A cross-tool report puts the results of several tools on the same corpus side by side. It does
// not rank them. The tools differ in what they read, in which rules they run and in what they
// report as a finding, and a table that sorts them by a number would say more than that
// supports. So:
//
//   - only results of the same corpus content, scoring rules and unit timeout are put together;
//   - the headline numbers are those on the comparable subset: the labeled cases that every tool
//     analyzed to the end. A case one tool does not read, or did not finish, is left out for all
//     of them. The subset is therefore as narrow as the narrowest tool;
//   - what each tool did not cover is shown next to it, not folded into its numbers;
//   - tools are listed in alphabetical order, and a tool that was not run is named as unverified.

type confusion struct {
	TP        int     `json:"tp"`
	FP        int     `json:"fp"`
	FN        int     `json:"fn"`
	TN        int     `json:"tn"`
	Precision float64 `json:"precision"`
	Recall    float64 `json:"recall"`
	F1        float64 `json:"f1"`
	FPR       float64 `json:"fpr"`
}

func (c *confusion) finish() {
	c.Recall = share(c.TP, c.FN)
	c.Precision = share(c.TP, c.FP)
	c.FPR = share(c.FP, c.TN)
	if c.Precision+c.Recall > 0 {
		c.F1 = 2 * c.Precision * c.Recall / (c.Precision + c.Recall)
	}
}

type langCoverage struct {
	Cases       int `json:"cases"`
	Analyzed    int `json:"analyzed"`
	Unsupported int `json:"unsupported"`
}

type crossTool struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Rules   string `json:"rules,omitempty"`
	// Total is the number of cases; Analyzed those whose analysis finished.
	Total       int `json:"cases"`
	Analyzed    int `json:"analyzed"`
	Unsupported int `json:"unsupported"`
	NotFinished int `json:"not_finished"` // incomplete, timed out or failed
	// OnCommon is the confusion matrix on the comparable subset.
	OnCommon confusion `json:"on_comparable_subset"`
	// Own is the matrix of the tool's own scoring of every case it analyzed: what its result file
	// says. It is not comparable between tools, as each tool analyzed other cases.
	Own       *confusion              `json:"own_scoring,omitempty"`
	Languages map[string]langCoverage `json:"languages"`
}

type crossCommon struct {
	Cases int `json:"cases"`
	Of    int `json:"of"`
}

type crossCorpus struct {
	Name   string      `json:"name"`
	Common crossCommon `json:"comparable_subset"`
	Tools  []crossTool `json:"tools"`
}

type crossReport struct {
	Corpora     []crossCorpus `json:"corpora"`
	NotCompared []string      `json:"not_compared,omitempty"`
	NotRun      []string      `json:"not_run,omitempty"`
}

func (s stored) tool() toolInfo {
	if s.Run != nil && s.Run.Tool.Name != "" {
		return s.Run.Tool
	}
	return toolInfo{Name: "lafke", Version: s.Env.Lafke}
}

// ignoredAcrossTools are the conditions that differ between tools by nature.
var ignoredAcrossTools = []string{"tool", "tool_rules", "command", "entry"}

func comparableAcrossTools(a, b map[string]string) []string {
	return slices.DeleteFunc(diffConditions(a, b), func(k string) bool { return slices.Contains(ignoredAcrossTools, k) })
}

// crossTools builds the report from the runs of at least two tools, one run each.
func crossTools(runs []stored) (*crossReport, error) {
	if len(runs) < 2 {
		return nil, fmt.Errorf("a cross-tool report needs the runs of at least two tools")
	}
	seen := map[string]bool{}
	for _, r := range runs {
		n := r.tool().Name
		if seen[n] {
			return nil, fmt.Errorf("%s was given twice: a cross-tool report has one run of each tool", n)
		}
		seen[n] = true
	}
	rep := &crossReport{}
	for _, n := range toolNames {
		if !seen[n] {
			rep.NotRun = append(rep.NotRun, n)
		}
	}
	names := map[string]bool{}
	for _, r := range runs {
		for _, c := range r.Corpora {
			names[c.Name] = true
		}
	}
	for _, name := range sortedKeys(names) {
		type side struct {
			run   stored
			c     corpusResult
			cases []caseRecord
		}
		var sides []side
		for _, r := range runs {
			for _, c := range r.Corpora {
				if c.Name == name {
					sides = append(sides, side{run: r, c: c})
				}
			}
		}
		if len(sides) < 2 {
			rep.NotCompared = append(rep.NotCompared, fmt.Sprintf("`%s`: only one tool ran it", name))
			continue
		}
		var problem string
		for _, s := range sides[1:] {
			if d := comparableAcrossTools(sides[0].c.conditions(), s.c.conditions()); len(d) > 0 {
				problem = fmt.Sprintf("`%s`: %s and %s scored other content or used other rules of scoring (%s)", name, sides[0].run.tool().Name, s.run.tool().Name, strings.Join(d, ", "))
				break
			}
		}
		for i := range sides {
			path := sides[i].c.caseFile()
			if path == "" {
				problem = fmt.Sprintf("`%s`: the result of %s has no per-case records", name, sides[i].run.tool().Name)
				break
			}
			recs, err := sides[i].c.readCases(resultDir(sides[i].run))
			if err != nil {
				return nil, err
			}
			sides[i].cases = recs
		}
		if problem != "" {
			rep.NotCompared = append(rep.NotCompared, problem)
			continue
		}
		byCase := make([]map[string]caseRecord, len(sides))
		for i, s := range sides {
			byCase[i] = map[string]caseRecord{}
			for _, c := range s.cases {
				byCase[i][c.Case] = c
			}
		}
		if len(byCase[0]) != len(byCase[1]) {
			rep.NotCompared = append(rep.NotCompared, fmt.Sprintf("`%s`: the tools were run on different cases", name))
			continue
		}
		cc := crossCorpus{Name: name}
		common := map[string]bool{}
		for id, c := range byCase[0] {
			ok := c.Status == "vulnerable" || c.Status == "safe"
			for _, m := range byCase[1:] {
				o, has := m[id]
				ok = ok && has && o.Status == c.Status
			}
			for _, m := range byCase {
				ok = ok && m[id].Analysis == analysisOK
			}
			if ok {
				common[id] = true
			}
		}
		cc.Common = crossCommon{Cases: len(common), Of: len(byCase[0])}
		for _, s := range sides {
			info := s.run.tool()
			t := crossTool{Name: info.Name, Version: info.Version, Rules: info.Rules, Total: len(s.cases), Languages: map[string]langCoverage{}}
			for _, c := range s.cases {
				l := t.Languages[c.Slices["language"]]
				l.Cases++
				switch c.Analysis {
				case analysisOK:
					t.Analyzed++
					l.Analyzed++
				case analysisUnsupported:
					t.Unsupported++
					l.Unsupported++
				default:
					t.NotFinished++
				}
				t.Languages[c.Slices["language"]] = l
				if common[c.Case] {
					switch c.Outcome {
					case outcomeTP:
						t.OnCommon.TP++
					case outcomeFP:
						t.OnCommon.FP++
					case outcomeFN:
						t.OnCommon.FN++
					case outcomeTN:
						t.OnCommon.TN++
					}
				}
			}
			t.OnCommon.finish()
			if a := s.c.Accuracy; a != nil {
				own := confusion{TP: a.TP, FP: a.FP, FN: a.FN, TN: a.TN}
				own.finish()
				t.Own = &own
			}
			cc.Tools = append(cc.Tools, t)
		}
		slices.SortFunc(cc.Tools, func(a, b crossTool) int { return strings.Compare(a.Name, b.Name) })
		rep.Corpora = append(rep.Corpora, cc)
	}
	return rep, nil
}

func (r *crossReport) markdown() string {
	var s strings.Builder
	fmt.Fprintf(&s, "## Lafke benchmark: tools side by side\n\n")
	fmt.Fprintf(&s, "This is not a ranking. Each table shows what every tool did on the same cases, and what it did not cover. Read the limits below before comparing numbers.\n")
	for _, c := range r.Corpora {
		fmt.Fprintf(&s, "\n### `%s`\n\n", c.Name)
		fmt.Fprintf(&s, "The comparable subset is the %d of %d cases that carry a label and that every tool analyzed to the end.\n\n", c.Common.Cases, c.Common.Of)
		fmt.Fprintf(&s, "| Tool | Version | Rules | TP | FP | FN | TN | Recall | Precision | FPR | F1 |\n| --- | --- | --- | ---: | ---: | ---: | ---: | --- | --- | --- | --- |\n")
		for _, t := range c.Tools {
			m := t.OnCommon
			rules := t.Rules
			if rules == "" {
				rules = "–"
			}
			fmt.Fprintf(&s, "| `%s` | `%s` | %s | %d | %d | %d | %d | %s | %s | %s | %s |\n", t.Name, t.Version, rules, m.TP, m.FP, m.FN, m.TN, pct(m.Recall), pct(m.Precision), pct(m.FPR), pct(m.F1))
		}
		fmt.Fprintf(&s, "\n| Tool | Cases | Analyzed to the end | Not read (unsupported) | Not finished |\n| --- | ---: | ---: | ---: | ---: |\n")
		for _, t := range c.Tools {
			fmt.Fprintf(&s, "| `%s` | %d | %d | %d | %d |\n", t.Name, t.Total, t.Analyzed, t.Unsupported, t.NotFinished)
		}
		var langs []string
		for _, t := range c.Tools {
			for l := range t.Languages {
				if !slices.Contains(langs, l) {
					langs = append(langs, l)
				}
			}
		}
		slices.Sort(langs)
		if len(langs) > 1 {
			fmt.Fprintf(&s, "\nCases analyzed to the end, by language:\n\n| Language |")
			for _, t := range c.Tools {
				fmt.Fprintf(&s, " `%s` |", t.Name)
			}
			fmt.Fprintf(&s, "\n| --- |")
			for range c.Tools {
				fmt.Fprintf(&s, " ---: |")
			}
			fmt.Fprintln(&s)
			for _, l := range langs {
				fmt.Fprintf(&s, "| %s |", l)
				for _, t := range c.Tools {
					v := t.Languages[l]
					fmt.Fprintf(&s, " %d / %d |", v.Analyzed, v.Cases)
				}
				fmt.Fprintln(&s)
			}
		}
	}
	if len(r.NotCompared) > 0 {
		fmt.Fprintf(&s, "\n### Not compared\n\n")
		for _, n := range r.NotCompared {
			fmt.Fprintf(&s, "- %s\n", n)
		}
	}
	if len(r.NotRun) > 0 {
		fmt.Fprintf(&s, "\n### Not run\n\nThese tools have no result here, and nothing is claimed for them: %s. They are unverified.\n", strings.Join(r.NotRun, ", "))
	}
	fmt.Fprintf(&s, `
### Limits of this comparison

- The tools run different rules. A tool with few rules for a weakness cannot find it, and one with many can report what the corpus does not label. The numbers describe the rules that were run (see Rules), not the tool in general.
- A case that one tool does not read, or does not finish, is left out for all tools, so the subset is as narrow as the narrowest tool. What each tool left out is in the second table; it is not counted as a miss or as a clean result.
- A finding counts when it names the weakness of the case (or one in its CWE group, as defined in corpora.json) on a line the label gives. A tool that reports a different CWE for the same flaw, or no CWE, or the line of the source instead of the sink, is scored as missing it.
- No tool was tuned to this corpus, and no rule or configuration was changed after seeing a result.
- Time and memory are not compared here. They are measured per tool in its own result, on one machine, and are not a measure of accuracy.
`)
	return s.String()
}

// crossRuns reads the result directory of each tool, writes the report to w and, when set, to the
// job summary and to a JSON file.
func crossRuns(dirs []string, jsonPath string, w io.Writer) error {
	var runs []stored
	for _, d := range dirs {
		r, err := loadRun(d)
		if err != nil {
			return err
		}
		runs = append(runs, r)
	}
	rep, err := crossTools(runs)
	if err != nil {
		return err
	}
	md := rep.markdown()
	if _, err := io.WriteString(w, md); err != nil {
		return err
	}
	if err := appendToSummary(md); err != nil {
		return err
	}
	if jsonPath != "" {
		data, err := json.MarshalIndent(rep, "", "  ")
		if err != nil {
			return err
		}
		return os.WriteFile(jsonPath, append(data, '\n'), 0o644)
	}
	return nil
}

// appendToSummary adds text to the GitHub Actions job summary, when there is one.
func appendToSummary(md string) error {
	path := os.Getenv("GITHUB_STEP_SUMMARY")
	if path == "" {
		return nil
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o644)
	if err != nil {
		return err
	}
	_, err = f.WriteString(md)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}
