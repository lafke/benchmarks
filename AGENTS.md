# AGENTS.md

Instructions for AI coding agents working in this repository. If a user's request
disagrees with this file, the user wins.

## Project

Reproducible benchmarks for the `lafke` CLI and its analysis engine: wall time, peak memory and
detection accuracy (TP, FP, FN, TN, recall, precision, F1, Youden's J) on public suites pinned to an
exact commit: OWASP Benchmark, NIST Juliet, BenchProctor and Snyk VulnBench. This repository
is public.

## Layout

- `corpora.json`: the corpora (a `kind`, a repository URL, a full commit hash, a `lafke` command and
  what the kind needs) and `cwe_groups`, the CWEs that count as the same weakness.
- `cmd/bench`: `main.go` runs the pipeline (fetch, analyze in parallel, score, time); one
  `suite_*.go` per kind of corpus fetches it, splits it into units and scores the findings;
  `summary.go` writes the job summary and merges results. The `lafke-corpus` kind is in
  `lafkecorpus_*.go`: reading and verifying an export, staging cases, generating from the pinned
  revision, scoring, aggregates, discrepancy records and its part of the summary and comparison.
  `conditions.go` records what decides whether two results compare. `tool.go` has the adapters of
  lafke, Semgrep and CodeQL and the tools file; `cross.go` puts tools side by side; `regress.go`
  checks a result against an earlier one case by case; `perf.go` holds time, CPU, memory and scaling;
  `lafkecorpus_report.go` and `lafkecorpus_slices.go` hold the metrics report and the slices.
- `tools.json`, `regression-thresholds.json`: what the cross-tool and regression workflows read.
- `README.md`: how to reproduce, the method, how to read results.

## Rules

- Everything here is public. Never mention private repositories, internal documents or
  unreleased results, and never commit a secret.
- A corpus is pinned to a full 40-character commit hash. Never use a branch or a tag.
- Do not copy corpus source into this repository; it is fetched at run time and keeps its license.
- Do not commit measured numbers from one machine as if they were a reference. State the
  machine, the `lafke` and engine versions, and the number of runs next to any figure.
- Present accuracy only with its caveats: the suites are synthetic or curated and Lafke is developed
  against them, so the scores are not a held-out evaluation. Never describe them as parity with, or a
  ranking against, another tool.
- Where a corpus is scored by lafke's own reading (VulnBench) or with CWE groups
  (BenchProctor), say so next to the numbers: they are not the official scores.
- Do not make timing runs parallel. Only accuracy scoring runs on the pool; a time recorded there is
  marked contended and is never compared. Timings come from runs one after the other.
- A tool is given a directory, a name prefix and a language, and nothing else. Never add a label, a
  weakness, a framework or a corpus name to what an adapter receives.
- Never rank tools, and never show a number of one tool next to another's unless both scored the same
  content under the same rules. Say which tools were not run.
- Never change the thresholds of a regression check, or an expectation, to make a run pass.
- Do not claim another tool is slower or faster without the command, the version and the
  machine used for both.
- For `lafke-corpus`: never pass an expectation to lafke, never treat `unknown` as `safe`, never count a
  failed or incomplete analysis as a TN, and never change an expectation to match a result. Refuse any
  export with holdout cases, and never write a holdout key id into a result.
- Keep the method in `README.md` in sync with `cmd/bench`.
- Use only the Go standard library, with no CGO.
- Before committing a change to `cmd/bench`, run `gofmt -l cmd` (must print nothing),
  `go vet ./...`, `GOOS=windows go vet ./...` and `go run ./cmd/bench -runs 0 -only <corpus>` for
  each corpus the change touches. Say so if one cannot run. A change to a workflow also runs
  `actionlint` (`go run github.com/rhysd/actionlint/cmd/actionlint@v1.7.12`).
- Write the name `Lafke` with a capital L in prose, and lowercase `lafke` only for code,
  commands, package names and URLs.
- Code, comments, commit messages, and everything published to GitHub are in English.
- Every commit message follows Conventional Commits, is all lowercase, and is 30 to 55
  characters long, counting the whole subject line (e.g. `docs: explain how to compare against another tool`). A commit has a
  subject line only: no body. Check the length before committing: `printf '%s' "<subject>" | wc -c`
  must print 30 to 55.

## Development scripts

Use Go and prefer its standard library for new development, build, test, evaluation,
audit and release tools. Keep complex logic in Go. Run gofmt, go vet and go test.
Use POSIX sh for public installers and bootstrap steps before Go is available.
Limit Bash to host-specific operations or features POSIX sh cannot provide.
Keep shell launchers thin. Do not add Python scripts, or Python inside shell scripts and workflows.
Avoid other languages for development tools.
Reserve Rust for the engine, reasoning and Rust-specific verification. Product code,
its tests and runtime-specific probes keep their native language. Document the
reason and scope of any exception. Keep existing release and security checks intact.
