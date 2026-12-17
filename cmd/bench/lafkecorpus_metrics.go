package main

// The scores of a Lafke corpus run come in two schemes. They read the same verdicts and differ
// in what a case without a finished analysis means.
//
//   - The accuracy of the result (accuracy, and every breakdown by slice) is the scheme this
//     program has always used: every vulnerable case is in the denominator, so one that was not
//     analyzed is a false negative. A safe case that was not analyzed and has no finding is left
//     out, never a true negative. It answers "how much of the weakness did the tool find, for the
//     user who runs it".
//   - The analyzed-only scheme (metrics.analyzed_only) keeps only the cases whose analysis
//     completed. It answers "how good is the analysis where it ran to the end". A tool that
//     gives up on every hard case looks better here, so it is never read without the coverage
//     next to it.
//
// The coverage numbers say how much of the corpus each scheme stands on.

// metricsScheme names the scheme of the metrics block, so that results of another scheme are not
// compared with these.
const metricsScheme = "analysis-state-aware/1"

// coverageStats says how far the analysis got over all the cases of a run, labeled or not.
type coverageStats struct {
	// Cases is every case of the run. Unsupported ones were not run; Attempted is the rest.
	Cases       int `json:"cases"`
	Unsupported int `json:"unsupported"`
	Attempted   int `json:"attempted"`
	Complete    int `json:"complete"`
	Incomplete  int `json:"incomplete"`
	TimedOut    int `json:"timed_out"`
	Failed      int `json:"failed"`
	// OutOfScope are the cases with no decided label (unknown). They are analyzed like the others
	// and left out of every score.
	OutOfScope int `json:"out_of_scope"`

	// SupportCoverage is the share of cases the tool was run on. AnalysisCoverage is the share of
	// attempted cases whose analysis completed, and the three rates are the shares that did not:
	// the four add up to one.
	SupportCoverage  float64 `json:"support_coverage"`
	AnalysisCoverage float64 `json:"analysis_coverage"`
	IncompleteRate   float64 `json:"incomplete_analysis_rate"`
	TimeoutRate      float64 `json:"timeout_rate"`
	ErrorRate        float64 `json:"error_rate"`
}

// schemeDifference counts the cases on which the two schemes disagree.
type schemeDifference struct {
	// VulnerableNotAnalyzed are vulnerable cases without a completed analysis. The accuracy counts
	// the ones without a finding as false negatives; the analyzed-only scheme leaves them all out.
	VulnerableNotAnalyzed int `json:"vulnerable_not_analyzed"`
	// FNNotAnalyzed is the part of the accuracy's false negatives that comes from them.
	FNNotAnalyzed int `json:"fn_not_analyzed"`
	// SafeNotAnalyzed are safe cases without a completed analysis; SafeUnscored the ones of them
	// with no finding, which the accuracy leaves out too.
	SafeNotAnalyzed int `json:"safe_not_analyzed"`
	SafeUnscored    int `json:"safe_unscored"`
}

// metricsReport is the metrics block of a Lafke corpus run.
type metricsReport struct {
	Scheme string `json:"scheme"`
	// AnalyzedOnly scores the vulnerable and safe cases whose analysis completed.
	AnalyzedOnly sliceStats       `json:"analyzed_only"`
	Coverage     coverageStats    `json:"coverage"`
	Difference   schemeDifference `json:"difference"`
}

// computeMetrics fills the metrics block from the verdicts.
func (r *corpusReport) computeMetrics() {
	m := &metricsReport{Scheme: metricsScheme}
	c, d := &m.Coverage, &m.Difference
	for _, v := range r.verdicts {
		c.Cases++
		switch v.Analysis {
		case analysisUnsupported:
			c.Unsupported++
		case analysisIncomplete:
			c.Incomplete++
		case analysisTimeout:
			c.TimedOut++
		case analysisError:
			c.Failed++
		default:
			c.Complete++
		}
		switch v.Outcome {
		case outcomeUnknown:
			c.OutOfScope++
			continue
		}
		complete := v.Analysis == analysisOK
		switch v.Case.Status {
		case "vulnerable":
			if !complete {
				d.VulnerableNotAnalyzed++
				if v.Outcome == outcomeFN {
					d.FNNotAnalyzed++
				}
			}
		case "safe":
			if !complete {
				d.SafeNotAnalyzed++
				if v.Outcome == outcomeUnscored {
					d.SafeUnscored++
				}
			}
		}
		if complete {
			m.AnalyzedOnly.add(v)
		}
	}
	// Cases of the analyzed-only slice are the labeled cases whose analysis completed.
	m.AnalyzedOnly.finish()
	c.Attempted = c.Cases - c.Unsupported
	c.SupportCoverage = ratio(c.Attempted, c.Cases)
	c.AnalysisCoverage = ratio(c.Complete, c.Attempted)
	c.IncompleteRate = ratio(c.Incomplete, c.Attempted)
	c.TimeoutRate = ratio(c.TimedOut, c.Attempted)
	c.ErrorRate = ratio(c.Failed, c.Attempted)
	r.Metrics = m
}
