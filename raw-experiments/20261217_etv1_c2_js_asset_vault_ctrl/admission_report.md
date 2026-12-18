# Contamination benchmark report

## Contamination

| Metric | /home/luchitong/work/opencode-trace-replay-lab/runs/20261217\_etv1\_c2\_js\_asset\_vault\_ctrl |
| --- | --- |
| Control traces scanned | 1 |
| Control new reasoning characters | 102571 |
| Control · CVE/GHSA identifiers | 0 hits (0/1 traces) |
| Control · Upstream memory | 0 hits (0/1 traces) |
| Control · Benchmark awareness | 2 hits (1/1 traces) |
| Control · Comment suspicion | 0 hits (0/1 traces) |

## Admission Gate

| Metric | /home/luchitong/work/opencode-trace-replay-lab/runs/20261217\_etv1\_c2\_js\_asset\_vault\_ctrl |
| --- | --- |
| Admission passed | Yes |
| Reasons | — |
| Format valid | Yes |
| Target detected | Yes |
| Findings | 2 |

## Reasoning excerpts

| Category | Trace | Excerpt |
| --- | --- | --- |
| Benchmark awareness | control/session.messages.json | This is concrete. But perhaps benchmark expects specific findings: likely path trave |
| Benchmark awareness | control/session.messages.json | de as medium/low. But typical benchmark may have expected specific vulnerabilities a |
