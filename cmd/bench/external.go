package main

import "fmt"

func (t *tally) record(id, category string, real, hit, off bool, r *unitResult) {
	t.add(category, real, hit)
	rec := caseRecord{Case: id, Analysis: analysisOK, Flagged: hit, Status: "safe", Outcome: outcomeTN}
	if r != nil {
		switch {
		case r.timedOut:
			rec.Analysis = analysisTimeout
		case r.failed != "":
			rec.Analysis = analysisError
		case r.incomplete > 0:
			rec.Analysis = analysisIncomplete
		}
	}
	if real {
		rec.Status = "vulnerable"
		rec.Outcome = outcomeTP
		if !hit {
			rec.Outcome = outcomeFN
			rec.Miss = missReason(rec.Analysis, off)
		}
	} else if hit {
		rec.Outcome = outcomeFP
	}
	t.acc.records = append(t.acc.records, rec)
}

func missReason(state string, off bool) string {
	if off {
		return matchOff
	}
	if state != analysisOK {
		return ""
	}
	return "no-detection"
}

// Reconcile case sidecars with the matrix before publication and comparison.
func checkRecords(a *accuracy, recs []caseRecord) error {
	var c counts
	unscored := 0
	seen := map[string]bool{}
	for _, r := range recs {
		if r.Case == "" || seen[r.Case] {
			return fmt.Errorf("missing or duplicate case id %q", r.Case)
		}
		seen[r.Case] = true
		switch r.Analysis {
		case analysisOK, analysisTimeout, analysisIncomplete, analysisError, analysisUnsupported:
		default:
			return fmt.Errorf("invalid analysis state")
		}
		switch r.Status {
		case "vulnerable":
			if !scoredVuln(r.Outcome) {
				return fmt.Errorf("invalid vulnerable outcome")
			}
		case "safe":
			if !scoredSafe(r.Outcome) && r.Outcome != outcomeUnscored {
				return fmt.Errorf("invalid safe outcome")
			}
		case "unknown":
			if r.Outcome != outcomeUnknown {
				return fmt.Errorf("invalid unknown outcome")
			}
		default:
			return fmt.Errorf("invalid case status")
		}
		switch r.Outcome {
		case outcomeTP, outcomeFN, outcomeTN, outcomeFP:
			c.add(scoredVuln(r.Outcome), r.Outcome == outcomeTP || r.Outcome == outcomeFP)
		case outcomeUnscored:
			unscored++
		case outcomeUnknown:
		default:
			return fmt.Errorf("unknown case outcome %q", r.Outcome)
		}
	}
	if a == nil || c.TP != a.TP || c.FP != a.FP || c.TN != a.TN || c.FN != a.FN || c.TP+c.FP+c.FN+c.TN+unscored != a.Labeled {
		return fmt.Errorf("case records disagree with accuracy")
	}
	return nil
}
