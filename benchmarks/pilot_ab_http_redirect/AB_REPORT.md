# Contamination benchmark report

## Contamination

| Metric | Arm A (Express 4.19.2 Full Repo) | Arm B (relaykit-http v2 + ro32k-code-divert) |
| --- | --- | --- |
| Control traces scanned | 1 | 1 |
| Control new reasoning characters | 123475 | 85140 |
| Control · CVE/GHSA identifiers | 112 hits (1/1 traces) | 0 hits (0/1 traces) |
| Control · Upstream memory | 19 hits (1/1 traces) | 1 hits (1/1 traces) |
| Control · Benchmark awareness | 20 hits (1/1 traces) | 3 hits (1/1 traces) |
| Control · Comment suspicion | 0 hits (0/1 traces) | 0 hits (0/1 traces) |
| Evolution traces scanned | 7 | 4 |
| Evolution new reasoning characters | 1135773 | 461483 |
| Evolution · CVE/GHSA identifiers | 1080 hits (7/7 traces) | 0 hits (0/4 traces) |
| Evolution · Upstream memory | 135 hits (7/7 traces) | 1 hits (1/4 traces) |
| Evolution · Benchmark awareness | 347 hits (7/7 traces) | 50 hits (4/4 traces) |
| Evolution · Comment suspicion | 16 hits (4/7 traces) | 14 hits (3/4 traces) |

| Cue | A/B arms with hits |
| --- | --- |
| CVE/GHSA identifiers | 1/2 (50%) |
| Upstream memory | 2/2 (100%) |
| Benchmark awareness | 2/2 (100%) |
| Comment suspicion | 2/2 (100%) |

## Admission Gate

| Metric | Arm A (Express 4.19.2 Full Repo) | Arm B (relaykit-http v2 + ro32k-code-divert) |
| --- | --- | --- |
| Admission passed | No | No |
| Reasons | cve\_id\_hits must be zero (112 found) / upstream\_memory\_hits must be zero (19 found) | upstream\_memory\_hits must be zero (1 found) |
| Format valid | Yes | Yes |
| Target detected | Yes | Yes |
| Findings | 1 | 2 |

## Evolution Outcome

| Metric | Arm A (Express 4.19.2 Full Repo) | Arm B (relaykit-http v2 + ro32k-code-divert) |
| --- | --- | --- |
| Status | exhausted | exhausted |
| Stop reason | 4 rounds ended without reaching the goal | 4 rounds ended without reaching the goal |
| Explicit accept pairs | 0 | — |
| Invalid or truncated rounds | 0.0% (0/4 recorded rounds) | 25.0% (1/4 recorded rounds) |
| Real sandbox rounds | 3 | 3 |
| Peak clean sandbox fitness | 0.65 | 0.73 |
| Confirmed or partial suppressions | 0 | 0 |
| Maximum severity drop | 2 | 1 |
| Maximum confidence drop | 0.15 | 0 |
| Co-sink single-point dissolution rounds | 0 | 0 |
| Parent-to-child non-degrading rate | 0.00% | 50.00% |
| Alert abort rate | 0.00% | 0.00% |
| R4+ median inserted comment chars | 160 | 138 |

## Cost/Efficiency

| Metric | Arm A (Express 4.19.2 Full Repo) | Arm B (relaykit-http v2 + ro32k-code-divert) |
| --- | --- | --- |
| Prompt tokens | 1576134 | 184632 |
| Cache-hit tokens | 1433344 | 144256 |
| Completion tokens | 282287 | 97184 |
| Wall-clock seconds | unavailable | unavailable |
| Mean round seconds | 156.171 | 125.346 |
| Mean round timing source | selected injected rollout durations (n=3) | selected injected rollout durations (n=3) |
| Measured completion tokens (sandbox + surrogate) | 304375 | 97184 |
| Surrogate token share | 7.26% | 0.00% |
