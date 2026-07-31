# Scanner Performance by Language

| Language   | Scanner        | N        |   Mean (s) |   Median (s) |   Std Dev |   IQR | Max (s)            |
|:-----------|:---------------|:---------|-----------:|-------------:|----------:|------:|:-------------------|
| go         | Trivy          | 92       |      30.16 |           30 |      0.37 |     0 | 31.00              |
| go         | Anchore        | 92       |      40.14 |           40 |      1.05 |     0 | 50.00              |
| go         | Wilcoxon p / r | 92 pairs |            |              |           |       | p=< 0.001, r=1.000 |
| java       | Trivy          | 92       |      30.2  |           30 |      0.4  |     0 | 31.00              |
| java       | Anchore        | 92       |      41.05 |           40 |      3.01 |     0 | 51.00              |
| java       | Wilcoxon p / r | 92 pairs |            |              |           |       | p=< 0.001, r=1.000 |
| javascript | Trivy          | 84       |      30.19 |           30 |      0.4  |     0 | 31.00              |
| javascript | Anchore        | 84       |      40.27 |           40 |      1.54 |     0 | 50.00              |
| javascript | Wilcoxon p / r | 84 pairs |            |              |           |       | p=< 0.001, r=1.000 |
| python     | Trivy          | 92       |      30.13 |           30 |      0.34 |     0 | 31.00              |
| python     | Anchore        | 92       |      40.03 |           40 |      0.18 |     0 | 41.00              |
| python     | Wilcoxon p / r | 92 pairs |            |              |           |       | p=< 0.001, r=1.000 |
