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
//   - The worst case (metrics.worst_case) has every labeled case in its matrix, like the accuracy,
//     and counts a safe case whose analysis did not finish as a false positive, where the accuracy
//     leaves it out. It is the other end of the analyzed-only scheme: a tool cannot improve it by
//     giving up on cases.
//
// The coverage numbers say how much of the corpus each scheme stands on, and metrics.accounting
// says that every case is in exactly one place of each.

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

// matrixStats is a confusion matrix and the number of cases it stands on.
type matrixStats struct {
	counts
	Cases int `json:"cases"`
}

func (m *matrixStats) add(outcome string) {
	switch outcome {
	case outcomeTP:
		m.TP++
	case outcomeFP:
		m.FP++
	case outcomeFN:
		m.FN++
	case outcomeTN:
		m.TN++
	default:
		return
	}
	m.Cases++
}

func (m *matrixStats) finish() { m.counts.finish() }

// accounting says where every case of the run went, so that the counts of a report can be checked
// against the number of cases. Balanced is false when they do not add up, which is a defect of this
// program and not of the run.
type accounting struct {
	Cases int `json:"cases"`
	// Unknown cases have no decided label and are in no matrix. Labeled is the rest.
	Unknown int `json:"unknown"`
	Labeled int `json:"labeled"`
	// Scored is the matrix of the accuracy, and SafeUnscored the labeled cases it leaves out.
	Scored       int `json:"scored"`
	SafeUnscored int `json:"safe_unscored"`
	// AnalyzedOnly is the matrix of the analyzed-only scheme, and NotAnalyzed the labeled cases it
	// leaves out: the ones whose analysis did not finish.
	AnalyzedOnly int  `json:"analyzed_only"`
	NotAnalyzed  int  `json:"not_analyzed"`
	Balanced     bool `json:"balanced"`
}

// metricsReport is the metrics block of a Lafke corpus run.
type metricsReport struct {
	Scheme string `json:"scheme"`
	// AnalyzedOnly scores the vulnerable and safe cases whose analysis completed.
	AnalyzedOnly matrixStats `json:"analyzed_only"`
	// WorstCase scores every labeled case; a safe case whose analysis did not finish is a false
	// positive in it.
	WorstCase  matrixStats      `json:"worst_case"`
	Coverage   coverageStats    `json:"coverage"`
	Difference schemeDifference `json:"difference"`
	Accounting accounting       `json:"accounting"`
}

// computeMetrics fills the metrics block from the verdicts.
func (r *corpusReport) computeMetrics() {
	m := &metricsReport{Scheme: metricsScheme}
	c, d, acc := &m.Coverage, &m.Difference, &m.Accounting
	scored := 0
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
		acc.Labeled++
		switch v.Outcome {
		case outcomeUnscored:
			acc.SafeUnscored++
		default:
			scored++
		}
		worst := v.Outcome
		if v.Outcome == outcomeUnscored {
			worst = outcomeFP
		}
		m.WorstCase.add(worst)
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
			m.AnalyzedOnly.add(v.Outcome)
		}
	}
	m.AnalyzedOnly.finish()
	m.WorstCase.finish()
	acc.Cases, acc.Unknown, acc.Scored = c.Cases, c.OutOfScope, scored
	acc.AnalyzedOnly, acc.NotAnalyzed = m.AnalyzedOnly.Cases, d.VulnerableNotAnalyzed+d.SafeNotAnalyzed
	acc.Balanced = acc.Unknown+acc.Labeled == acc.Cases && acc.Scored+acc.SafeUnscored == acc.Labeled &&
		acc.AnalyzedOnly+acc.NotAnalyzed == acc.Labeled && m.WorstCase.Cases == acc.Labeled
	c.Attempted = c.Cases - c.Unsupported
	c.SupportCoverage = ratio(c.Attempted, c.Cases)
	c.AnalysisCoverage = ratio(c.Complete, c.Attempted)
	c.IncompleteRate = ratio(c.Incomplete, c.Attempted)
	c.TimeoutRate = ratio(c.TimedOut, c.Attempted)
	c.ErrorRate = ratio(c.Failed, c.Attempted)
	r.Metrics = m
}
