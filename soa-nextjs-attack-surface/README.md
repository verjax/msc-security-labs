# NAS: Next.js Attack Surface scanner

Course: Security of Applications, first-year research project. Vilnius University, 2025. Supervisor: prof. dr. Agnė Brilingaitė.
Team: Giovanni Menon, Raphael Toubol, Christopher Samson Nyandoro.
Code: [github.com/verjax/attack-surface](https://github.com/verjax/attack-surface)

## Objective

Build a single, offline-friendly CLI that maps a Next.js project's attack surface. It combines:
1. a dependency scan, matching `package.json` packages against known vulnerabilities, and
2. a regex SAST scan for Next.js/React patterns that leak secrets or switch off the framework's built-in protections.

It then reports the findings as a PDF.

## Environment

- Go 1.24.3 on Debian 12
- The OSV.dev API for vulnerability data (the only network call; source code never leaves the machine)
- Targets:
  - [`nextjs-vuln`](https://git.mif.vu.lt/micac/2025/nextjs-vuln), a deliberately vulnerable Next.js app the team forked and seeded with code issues
  - 50 public Next.js repositories from GitHub

## Steps

1. Requirements: dependency and dev-dependency scanning, SAST for secrets, CORS, RCE, comment secrets and similar, CVE association, a visual report, config-file setup. Non-functional: survive corrupt files, no source-code exfiltration, a modular design, verbose logging.
2. Iterated on the design:
   - The dependency DB started as a local JSON store, then SQLite fed from the NVD and CVEDetails APIs. It was dropped for OSV batch queries, because version matching was clumsy and the data incomplete.
   - Semgrep was tried for SAST and dropped, because it meant bundling or requiring an external binary. Custom regex rules replaced it.
3. Implemented the CLI (config file or flags, plus a verbose mode), the code scanner, the dependency scanner and the PDF report generator.
4. Ran the tool on `nextjs-vuln`, then on 50 community repositories, recording findings, run time and memory.

**Christopher's contributions** (from the commit history of `verjax/attack-surface`):
- API route discovery, and the first regex rules for attack-surface patterns (`src/cli/apidiscover.go`, `src/route-analysis/analyze.go`)
- the verbose terminal output flag, and the output struct refactor
- the PDF report generator, including the code-scan details section (`src/output/pdf.go`, later `src/utils/report/pdf.go`)
- the evaluation harness behind the paper's numbers (`testing/testing_script.go`, around 1,100 lines at first)
- meeting minutes and repo hygiene

## Evidence

- Source code, examples and meeting minutes: [verjax/attack-surface](https://github.com/verjax/attack-surface)
- [Project report](https://github.com/verjax/attack-surface/blob/main/doc/_MICAC25__NAS___Next_js_Attack_Surface.pdf), tutorial and slides in the code repo
- `nextjs-vuln` commits, including "Add vulnerable nextjs code" on 25 May 2025
- Peer reviews of the project, from the course's peer-review round

## Findings

As reported in the project report:
- **`nextjs-vuln` (Strobes vulnerable app):** 15 findings, 13 dependency (86.67%) and 2 code (13.33%). Both code findings were database exposures.
- **50 community repositories:** a vulnerable dependency turned up in every project scanned. Dependency issues made up 93.3% of findings, a 13.8:1 dependency-to-code ratio.
- **Performance:** run time ranged from 0.133 s to 94.349 s, with 70% of scans finishing within 10 s. Memory use was 0.008–0.96 MB.
- **Limitations (stated in the report):**
  - no severity scoring or prioritisation
  - static analysis only, so runtime, configuration and deployment issues are missed
  - no benchmark against other tools
  - no IDE or SOAR integration

The report gives two different totals for the community scan (163 in §3.2 and 178 in §4.1); see questions.

## ATT&CK mapping

NAS finds weaknesses before deployment, so the mapping is to the techniques those weaknesses enable:

| NAS rule category | Technique enabled if left unfixed |
|---|---|
| Vulnerable npm dependencies | T1195.001 Supply Chain Compromise: Software Dependencies; T1190 Exploit Public-Facing Application |
| Hard-coded secrets, cloud keys, JWT secrets, DB URLs | T1552.001 Unsecured Credentials: Credentials in Files |
| `eval`, `Function()`, `vm`, `child_process` with user input | T1059.007 JavaScript execution via T1190 |
| `dangerouslySetInnerHTML`, `innerHTML`, `javascript:` URLs, inline handlers | Client-side XSS leading to T1539 Steal Web Session Cookie |
| Unvalidated redirects in middleware | T1566.002 Phishing: Spearphishing Link (open-redirect abuse) |
| Wildcard CORS with credentials | T1539 / data exposure via cross-origin requests |

## Detection opportunities

NAS is a shift-left control, and the same thinking carries over to detection engineering:
- Its regex rule set is basically a list of signatures. The same work (writing patterns, measuring false positives on a seeded target and on real repos) applies to Sigma/YARA rule tuning.
- The seeded `nextjs-vuln` repo served as a detection test fixture: known-bad inputs with expected counts, used as a regression test. That's the same pattern as replaying ATT&CK emulations against SIEM rules.
- Proposed: export findings as SARIF or JSON into CI, so new hard-coded secrets fail the build instead of becoming incidents.

## Lessons learned

- Choosing a data source mattered more than the code. Swapping hand-built NVD matching for OSV batch queries solved the accuracy problem.
- "Detected in 100% of projects" also says the signal has little discrimination. Without severity or reachability, every repo gets flagged, and alert fatigue is the predictable result.
- Building the evaluation harness early is what turned the project into numbers someone else can check.

## Open questions

See [../QUESTIONS.md](../QUESTIONS.md#soa-nas).
