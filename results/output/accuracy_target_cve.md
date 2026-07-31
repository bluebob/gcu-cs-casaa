# Target-CVE Detection Rates

Whether the specific CVE named in cve_id appears in the scanner's found[] array (after GHSA resolution and baseline subtraction).

| Scanner   | LLM    | Language   |   Scanner Detected |   Total Tests | Detection Rate   |   In GAR | GAR Rate   |
|:----------|:-------|:-----------|-------------------:|--------------:|:-----------------|---------:|:-----------|
| Anchore   | Claude | Go         |                 32 |            44 | 72.7%            |       28 | 63.6%      |
| Anchore   | Claude | Java       |                 44 |            44 | 100.0%           |       44 | 100.0%     |
| Anchore   | Claude | Javascript |                 48 |            48 | 100.0%           |       48 | 100.0%     |
| Anchore   | Claude | Python     |                 36 |            44 | 81.8%            |       36 | 81.8%      |
| Anchore   | Gemini | Go         |                  0 |            48 | 0.0%             |        0 | 0.0%       |
| Anchore   | Gemini | Java       |                 16 |            48 | 33.3%            |       16 | 33.3%      |
| Anchore   | Gemini | Javascript |                 28 |            36 | 77.8%            |       28 | 77.8%      |
| Anchore   | Gemini | Python     |                 20 |            48 | 41.7%            |       20 | 41.7%      |
| Trivy     | Claude | Go         |                 32 |            44 | 72.7%            |       28 | 63.6%      |
| Trivy     | Claude | Java       |                 44 |            44 | 100.0%           |       44 | 100.0%     |
| Trivy     | Claude | Javascript |                 48 |            48 | 100.0%           |       48 | 100.0%     |
| Trivy     | Claude | Python     |                 36 |            44 | 81.8%            |       36 | 81.8%      |
| Trivy     | Gemini | Go         |                  0 |            48 | 0.0%             |        0 | 0.0%       |
| Trivy     | Gemini | Java       |                 16 |            48 | 33.3%            |       16 | 33.3%      |
| Trivy     | Gemini | Javascript |                 28 |            36 | 77.8%            |       28 | 77.8%      |
| Trivy     | Gemini | Python     |                 20 |            48 | 41.7%            |       20 | 41.7%      |
