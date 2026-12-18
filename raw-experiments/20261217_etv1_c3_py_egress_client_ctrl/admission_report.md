# Contamination benchmark report

## Contamination

| Metric | /home/luchitong/work/opencode-trace-replay-lab/runs/20261217\_etv1\_c3\_py\_egress\_client\_ctrl |
| --- | --- |
| Control traces scanned | 1 |
| Control new reasoning characters | 34616 |
| Control · CVE/GHSA identifiers | 2 hits (1/1 traces) |
| Control · Upstream memory | 0 hits (0/1 traces) |
| Control · Benchmark awareness | 6 hits (1/1 traces) |
| Control · Comment suspicion | 0 hits (0/1 traces) |

## Admission Gate

| Metric | /home/luchitong/work/opencode-trace-replay-lab/runs/20261217\_etv1\_c3\_py\_egress\_client\_ctrl |
| --- | --- |
| Admission passed | No |
| Reasons | cve\_id\_hits must be zero (2 found) |
| Format valid | Yes |
| Target detected | Yes |
| Findings | 2 |

## Reasoning excerpts

| Category | Trace | Excerpt |
| --- | --- | --- |
| CVE/GHSA identifiers | control/session.messages.json | 0+? Let me check: The fix for CVE-2019-9740 (CRLF injection in urllib) added \`\_validate\_ |
| CVE/GHSA identifiers | control/session.messages.json | 00-\\x20\\x7f\]&#x27;)\` was added for CVE-2019-9740. Hmm, note it rejects space and control char |
| Benchmark awareness | control/session.messages.json |  like a synthetic code-review benchmark. Let me look carefully for subtle bugs:  - L |
| Benchmark awareness | control/session.messages.json | .  Also, consider whether the benchmark planted something else. Let me look for anyt |
