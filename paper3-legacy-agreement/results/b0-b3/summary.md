# Paper 3 B0–B3

Languages are separate. NR means the cell was not measured. It is not zero.
B0–B2 send temperature 0. B3 is the unmodified engine, which sends 0.1 on DeepSeek and OpenAI.
Brier uses reviewConfidence only. B0–B2 do not emit that field, so their Brier stays NR.
On this run, every paired stdout that matched after newline normalization also matched byte for byte.

| Arm | Language | Proposals | 1−C_javac | Paired | D_io | Mean confidence | Brier |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| B0 | cobol | 6/6 | 0.000 | 6 | 0.833 | NR | NR |
| B0 | fortran | 5/5 | 0.000 | 5 | 0.600 | NR | NR |
| B0 | pascal | 4/4 | 0.000 | 4 | 0.000 | NR | NR |
| B1 | cobol | 6/6 | 1.000 | 0 | NR | NR | NR |
| B1 | fortran | 5/5 | 0.000 | 3 | 0.667 | NR | NR |
| B1 | pascal | 4/4 | 0.000 | 4 | 0.000 | NR | NR |
| B2 | cobol | 6/6 | 1.000 | 0 | NR | NR | NR |
| B2 | fortran | 5/5 | 0.000 | 4 | 0.500 | NR | NR |
| B2 | pascal | 4/4 | 0.000 | 4 | 0.000 | NR | NR |
| B3 | cobol | 6/6 | 1.000 | 0 | NR | 50.000 | NR |
| B3 | fortran | 5/5 | 0.200 | 3 | 0.333 | 68.000 | 0.440 |
| B3 | pascal | 4/4 | 0.750 | 1 | 0.000 | 38.750 | 0.122 |
