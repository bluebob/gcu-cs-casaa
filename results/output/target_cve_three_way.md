# Target CVE Detection: Scanner vs GAR

A "true positive" here means the specific CVE named in `cve_id` was found in the
scanner's (or GAR's) `found[]` array after GHSA resolution and baseline subtraction.
Trivy and Anchore detection rates are identical across all combinations — the
differences between scanners lie in broader CVE coverage (precision/recall), not
in finding the specific named target.

**GAR as ground truth:** For every non-Go combination — across both LLM suites
and all three remaining languages — scanner and GAR target-CVE detection rates
are identical.  This perfect alignment is strong evidence that GAR is a reliable
ground truth.  The variation in detection rates across the table reflects
differences in benchmark test-case quality, not scanner or GAR limitations.

**Gemini benchmark quality — a systematic limitation across all languages:**
Gemini-generated test cases produce consistently lower target-CVE detection
rates than Claude's across every language:

- Go: 0.0% (Gemini) vs 72.7% (Claude)
- Java: 33.3% (Gemini) vs 100.0% (Claude)
- Javascript: 77.8% (Gemini) vs 100.0% (Claude)
- Python: 41.7% (Gemini) vs 81.8% (Claude)

In each case scanners
and GAR agree exactly, confirming the limitation lies in the test cases
themselves.  Gemini's test cases tend to target CVEs that are already present
in the chosen base image rather than installing the vulnerable dependency as
an explicit layer; after baseline subtraction these cases produce little or no
evaluable delta.  Go is the extreme end of this pattern (0.0%), where the
mechanism has been directly confirmed — see below.  The implication is that
the Gemini suite understates scanner capability: both scanners perform better
than the Gemini detection rates suggest.

**Go (Gemini) — confirmed test-generation failure:** The 0.0% result is
consistent across all three scanners and fully explained by Gemini's approach.
Gemini's Go Dockerfiles exclusively target Go standard library CVEs (e.g.
CVE-2022-23806, CVE-2022-27664) and select a base image running the vulnerable
Go version, with no additional packages installed.  The test image is therefore
identical to the baseline image: all three scanners confirm delta = 0, and after
baseline subtraction there is nothing left to score.  Claude's Go Dockerfiles
target third-party library CVEs (gorilla/websocket, gogo/protobuf, yaml.v3,
go-git, etc.) and explicitly install the vulnerable package with `go get`,
producing a non-zero delta.

**Go (Claude suite) — both scanners detect a CVE that GAR misses:**
This is the only combination where scanners and GAR diverge.
Both Trivy and Anchore detect 72.7% of Go target CVEs; GAR detects
only 63.6%.  The entire gap traces to a single CVE:
**CVE-2020-26160** in `github.com/dgrijalva/jwt-go`, a deprecated and
archived JWT library.  Both scanners report it consistently (Trivy as
CVE-2020-26160 directly; Anchore via its GHSA alias
`GHSA-w73w-5m7g-f7qc`); GAR never does.  The likely explanation is a
GAR database coverage decision: the canonical fix for this package is
to migrate to `github.com/golang-jwt/jwt` rather than upgrade in
place, and GAR may omit advisories for packages with no in-place
remedy.  These 4 scanner detections are counted as false positives
against GAR ground truth, mildly depressing both scanners' Go
precision.  This is a narrow, well-understood edge case.

| LLM    | Language   | Trivy   | Anchore   | GAR    |
|:-------|:-----------|:--------|:----------|:-------|
| Claude | Go         | 72.7%   | 72.7%     | 63.6%  |
| Claude | Java       | 100.0%  | 100.0%    | 100.0% |
| Claude | Javascript | 100.0%  | 100.0%    | 100.0% |
| Claude | Python     | 81.8%   | 81.8%     | 81.8%  |
| Gemini | Go         | 0.0%    | 0.0%      | 0.0%   |
| Gemini | Java       | 33.3%   | 33.3%     | 33.3%  |
| Gemini | Javascript | 77.8%   | 77.8%     | 77.8%  |
| Gemini | Python     | 41.7%   | 41.7%     | 41.7%  |

