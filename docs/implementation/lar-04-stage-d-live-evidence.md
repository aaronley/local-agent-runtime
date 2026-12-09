# LAR-04 Stage D — live acceptance evidence index

Closeout date: 2026-12-09 (user's local project date). Historical Windows host logs are dated 2026-12-08 with UTC-08:00 offset. Tested source: `3160d547accd0fdeb0008798ec292a02b7387b3c`, branch `fix/lar-04-mcp-gateway`. This index records bounded observations, not an independently signed log archive. Runtime job retention is finite; only the explicitly retained summaries below are copied here. No credentials or full provider payloads are included.

## E01 — candidate build

Retained job `wc_job_klvXFC6wA7ARgLAz`: completed, exit 0; observed log:

```text
CARGO_BUILD_EXIT=0
Compiling aws-lc-sys v0.44.0
Compiling rustls v0.23.46
Compiling zstd-sys v2.0.16+zstd.1.5.7
Compiling webcodex v0.5.1
Finished dev profile [unoptimized] target(s) in 3m 14s
```

Closeout probe SHA-256 of binaries present in the candidate target directory:
- webcodex-server.exe: `15a443626148c7012d2c9db2e529aad663f4558e52e2f51b052e2ee9a5b2d389`
- webcodex-runner.exe: `063ebf384c92c4b6588f041d2751eac8c6135ac0acd6f083e5bbef51fe6f45b1`

Build workaround: initialized VS x64 environment; AWS_LC_SYS_PREBUILT_NASM=1; CFLAGS=/std:c11 /wd4100; CARGO_BUILD_JOBS=1; dedicated writable TEMP/TMP; temporary MSVC archive wrapper outside repo. The wrapper can reconstruct from directory object inventory rather than exact requested archive inputs: this is not a trustworthy release build recipe and must be replaced/validated against clean exact inputs before release. No dependency/source changes are implied by the workaround.

## E02 — real GitHub EmbeddedResource (closeout repeat)

Read-only probe of candidate Server MCP endpoint; initialize, initialized notification, runtime status, then mcp_tool call with owner=github, repo=github-mcp-server, path=README.md, ref=refs/heads/main. Only result metadata and digest retained:

```text
HEAD=3160d547accd0fdeb0008798ec292a02b7387b3c
LISTENER=127.0.0.1:5670;PID=19080
LISTENER=127.0.0.1:5669;PID=35216
SERVER_COMMIT=3160d547accd
RUNNER_CONNECTED=True;INSTANCE=e7f119c1-1c12-4eec-aa81-3c23ee33bf74;EMBEDDED=True
GITHUB_ERROR=False;BLOCK_COUNT=2;RESOURCE_COUNT=1
GITHUB_RESOURCE_CHARS=130992;UTF8_BYTES=131076
SHA256=3e7c66e0cb74980608a86b879e031c103722f05ffab530ac8e0b96c1e28361d8
GITHUB_RESOURCE_URI=repo://github/github-mcp-server/sha/0f01201313c2858dd127010aa04262747054463c/contents/README.md
MIME=text/plain; charset=utf-8
LIVE_REFRESH=pass
```

The hash is SHA-256 over the received resource text encoded as UTF-8, not a Git blob hash or proof of upstream byte equivalence. The earlier post-restart GitHub job `wc_job_jh9tT2jdyFILm6Pi` completed with exit 0 but retained output is truncated and its original length diagnostic printed the payload due to a PowerShell expression error; the closeout repeat above supplies corrected measured length and digest.

## E03 — real Context7 after recovery

Retained job `wc_job_vlhtPD9_CNFouRWD`, completed, exit 0. Both lar04-stage-d-context7-stdio and lar04-stage-d-context7-http reported:

```text
DESCRIBE_BOTH_OK=True
RESOLVE_OK=True
RESOLVED_LIBRARY_ID=/tokio-rs/tokio
QUERY_OK=True
QUERY_RESULT_LENGTH=3630
QUERY_HAS_SPAWN=True
PROVIDER_HEALTHY=True
```

HTTP means mcp-remote stdio adapter to HTTP upstream, not native Gateway HTTP. The unpinned Context7 npm package prevents a claim of repeatable install.

## E04 — persistence, negative controls, and recovery

- `wc_job_wu3iNmCGRzV0p0K3`: old PID 64468, new PID empty, task Ready, last result 4294967295. Recovery assertion FAIL, even though diagnostic script returned 0.
- `wc_job_Qa5dhfnyQdeF-UMc`: old PID 80368, new PID empty, task Ready, last result 4294967295. Direct-action recovery assertion FAIL, despite script exit 0.
- `wc_job_pTulZtnNpc5vPLLR`: old PID 79072, replacement 30744, watchdog 76820, task Running; host log 08:37:58.1230845 -> 08:38:59.2494464 UTC-08:00 (61.13 s between starts, not necessarily outage duration).
- Closeout read of watchdog log, for the later 5670 run: 2026-12-08T09:44:32.4249589-08:00 watchdog_started pid=58248; 09:44:32.7106784 runner_started pid=86440; 09:51:59.3977817 runner_started pid=65616. Prior execution deliberately stopped 86440. These timestamps alone do not establish the outage duration. Subsequent real calls E02/E03 confirm functional recovery.
- Windows task WebCodex-LAR04-StageD-TestRunner is a user-logon watchdog, not a boot-time Windows Service. No Server/watchdog crash or machine reboot test is claimed.

## E05 — regression and protocol counterexamples

- `wc_job_KVTX2ntkHG9CGB6x`: 54 passed / 0 failed / 0 ignored, 1057 filtered, exit 0; `wc_job_B3X8zD5m9740jbHi` independently records same focused count.
- `wc_job_8CHf3-z-jXlwKVwG`: core/config/registry focused invocation completed exit 0; original report records 30 combined passes. Retained tail confirms 16 registry passes and does not by itself reproduce the combined count.
- Earlier candidate-source protocol and idle-provider recovery tests, unsupported-version negative cases, and OutcomeUnknown/no-replay fixture results are recorded in sections 3–6 of the original report. No real effectful interruption is claimed.
- Full Runner suite from Stage C: 1095 passed, 9 failed, 5 ignored; not rerun or root-caused by this closeout.

## E06 — isolation and release boundary

Production runtime status at closeout: WebCodex 0.5.1, source commit 026413dce8a7166a3ba27d8df19e321a46782532, client 123-8bba53e0c0ba4131 connected/online, 17 projects, zero active jobs. Both listeners observed in E02. Separate test Server data and credentials were used; prior production temporary Provider probe was restored as recorded in section 5. Candidate and production are not the same release. Isolated 5670 Server was launched for acceptance and is not supervised by the Runner watchdog. Test auth uses an isolated credential; device-bound least-privilege issuance was not established for the 5670 pair. Previously reported potentially exposed GitHub PAT rotation has not been independently verified.

**Disposition:** Stage D scoped real-provider integration PASS; production release readiness OPEN. No push or deployment. The tests and logs are implementation evidence, not a cold-context independent audit.

Reports: [English](lar-04-stage-d-real-provider-acceptance.md) · [中文](lar-04-stage-d-real-provider-acceptance.zh-CN.md).
