# LAR-04 Stage D — Real Provider Acceptance

**Status:** Candidate-source integration passed. Live Server-to-Runner activation remains pending.

**Date:** 2026-12-08
**Branch:** fix/lar-04-mcp-gateway
**Base commit:** 4b7a62266fc07ee4d5786cdc79284357d9ca1c4c
**Publication:** No push or deployment has been performed. The local commit records the candidate source and Stage D evidence only; it does not authorize or activate a Runner.

## 1. Scope

Stage D verifies real MCP provider interoperability, protocol negotiation, result-content compatibility, and explicit recovery. All real provider calls in this stage were read-only.

The candidate implementation was built from the Stage C worktree and exercised through its McpGatewayManager using real provider processes. This is distinct from running the candidate binary as the active WebCodex Runner.

## 2. Environment and baseline

- Active WebCodex Server and Runner reported version 0.5.1, build commit 026413dce8a7.
- The active Runner advertised ResourceLink support but did not advertise mcp_gateway_embedded_resources.
- The original Runner configuration contained six MCP providers.
- The original GitHub provider was intentionally restricted to --tools=get_me; it did not expose get_file_contents.

An isolated candidate Runner was built, but registration under a new test client_id was rejected because the available agent token is bound to the existing client_id. The existing Runner was not displaced or restarted.

## 3. Real-provider results

### 3.1 GitHub MCP Server 2.3.0

A temporary read-only provider exposed only get_file_contents and used the official GitHub MCP Server 2.3.0 executable.

| Check | Result |
|---|---|
| initialize / protocol negotiation | Passed |
| Negotiated protocol version | 2025-11-25 |
| tools/list | Passed |
| get_file_contents on github/github-mcp-server:LICENSE | Passed in the Stage C candidate |
| Returned content blocks | Text + EmbeddedResource (resource on the MCP wire) |
| EmbeddedResource conversion and preservation | Passed |
| Explicit reconnect after terminating the provider connection | Passed |
| Subsequent explicit read after reconnect | Passed |

The test confirmed that the real GitHub server returns an EmbeddedResource block for this file. The Stage C candidate preserved the block and its resource content. The provider connection was then deliberately terminated; a later explicit tools/list request created a new connection, and a subsequent explicit file read succeeded.

This verifies idle-connection recovery and explicit reconnect. It does not replace the separate fake-provider test for an in-flight effectful call and no-replay semantics.

### 3.2 Context7 direct stdio provider

The configured no-auth Context7 stdio provider was exercised through the candidate implementation.

- tools/list succeeded.
- resolve-library-id succeeded.
- query-docs succeeded.
- The test used a dedicated writable npm cache mapped through npm_config_cache.

### 3.3 Context7 HTTP via mcp-remote

The configured mcp-remote 0.16.7 adapter was also exercised through the candidate implementation.

- The adapter started over the Runner's stdio boundary.
- resolve-library-id succeeded.
- query-docs succeeded.
- This verifies an HTTP upstream reached through an external stdio adapter. It does not establish native Streamable HTTP support in the Gateway.

The negotiated protocol version for Context7 was not captured in the temporary test output.

### 3.4 Protocol-version compatibility red team

The pinned rmcp 3.12.1 source identifies 2025-11-25 as the latest protocol version with the initialize lifecycle and recognizes the older 2025-06-18 and 2025-03-26 revisions.

The Stage D compatibility matrix verifies:

- Real GitHub MCP Server 2.3.0 negotiated 2025-11-25.
- The controlled provider fixture using 2025-06-18 initializes and lists tools.
- The controlled legacy fixture using 2025-03-26 initializes and lists tools.
- An unknown future version (2099-01-01) is rejected.
- A known newer revision without the initialize lifecycle (2026-07-28) is rejected.

The first negative test exposed an ordering defect: rmcp accepted the unknown response and emitted notifications/initialized before the Gateway's post-initialize version check. The stdio reader now validates the initialize response's protocol version before forwarding it to rmcp. Unsupported versions fail at the initialize stage; neither notifications/initialized nor tools/list is sent. The existing post-initialize check remains as defense in depth.

The adversarial matrix passes. The complete MCP Gateway test filter now reports 54 passed, 0 failed. This protocol matrix is a controlled compatibility test; it does not claim that every known MCP revision or optional feature is fully interoperable.
### 3.5 Failure-recovery and no-replay review

The real GitHub test terminated an idle provider connection, then issued a new explicit tools/list request and a subsequent explicit file read. Both succeeded after reconnection.

The fault-injection suite separately covers the higher-risk in-flight case:

- A provider crash after tools/call dispatch returns OutcomeUnknown.
- The dispatched call count remains one; the Gateway does not automatically replay it.
- A later explicit request may reconnect, but effectful dispatch is preceded by a fresh tool-schema preflight.
- Provider replacement or Runner stop fences queued/preflight work from dispatching against a stale instance.
- Provider status remains passive and does not start a provider; notification floods are bounded and retire the affected connection.

No real side-effectful provider call was deliberately interrupted. The no-replay guarantee is therefore supported by deterministic fault-injection tests and code-path review, not by an intentionally destructive live-provider experiment.
## 4. Environment failure and correction

The first Context7 cold-start attempt failed before MCP initialization because npx could not write to the default Windows npm cache (EPERM). The failure surfaced as provider_eof.

Mapping npm_config_cache to a dedicated writable test directory resolved the issue for both the direct stdio provider and the mcp-remote adapter.

No persistent npm configuration or original provider environment mapping was changed. The operational requirement is documented in MCP.md and MCP.zh-CN.md.

## 5. Live Runner negative control

A temporary read-only github-stage-d provider was added to the active Runner configuration solely to expose get_file_contents. The active Runner completed the provider exchange but rejected the result as an unsupported/invalid bounded result. Its provider status remained healthy.

This is consistent with the observed capability mismatch: the active Runner did not advertise mcp_gateway_embedded_resources. The candidate-source test independently confirmed that the same real GitHub provider response contains an EmbeddedResource block.

The temporary provider entry was removed. The original runner.toml was restored byte-for-byte from its verified backup, the active configuration was reloaded to generation 3, and the provider inventory returned to its original six entries. The tested original GitHub and Context7 providers reported healthy status after restoration.

## 6. Validation

| Validation | Result |
|---|---:|
| Candidate Runner build | Passed |
| MCP Gateway focused tests after cleanup | 54 passed, 0 failed |
| Core / Registry / Config MCP Gateway tests | 30 passed, 0 failed |
| cargo fmt --all -- --check | Passed |
| git diff --check | Passed |
| Full Runner suite from Stage C | 1,095 passed, 9 failed, 5 ignored |

The first Stage D Gateway test attempt used the default Windows temporary directory and failed during fixture setup with PermissionDenied (3 passed, 51 failed). Re-running serially with a writable temporary directory under target completed 54/54. The temporary directory was removed and the original TEMP, TMP, and RUSTC environment values were restored.

The nine full-suite failures were outside the focused Gateway test filter and were not root-caused in Stage D. They remain open and must not be represented as a clean full-suite result.

The temporary real-provider test harness, temporary provider configuration, temporary Runner configuration, npm caches, and helper process were removed. No temporary Stage D test code remains in the repository.

## 7. Findings

1. EmbeddedResource interoperability is verified at candidate-source level. GitHub MCP Server 2.3.0 negotiates protocol 2025-11-25 and returns a real EmbeddedResource result that the Stage C candidate accepts.
2. The currently active Runner is not the Stage C candidate. It lacks the EmbeddedResource capability advertisement and rejects the real file result.
3. Context7 works through both tested paths when npm cache permissions are controlled. The initial EOF was an environment/cache failure, not evidence of a protocol mismatch.
4. Explicit reconnect works with a real GitHub provider process. The no-replay guarantee for uncertain in-flight effects remains supported by the fake-provider regression tests; no real side-effectful call was interrupted.
5. Native Streamable HTTP remains out of scope. The Context7 HTTP test used mcp-remote as an external stdio adapter.
6. The protocol-version red team found and fixed an initialization-order defect: unsupported versions are now rejected in the stdio reader before rmcp can emit notifications/initialized.

## 8. Exit gate

Stage D candidate-source integration is accepted. Full live end-to-end acceptance remains open until the candidate Runner is activated under an authorized identity.

The remaining gate is one of:

- issue a test Runner token bound to a separate test client_id; or
- authorize a controlled stop-and-replace of the existing Runner using the candidate binary.

After activation, repeat the GitHub get_file_contents call through the live Server-to-Runner path and verify that the Runner advertises mcp_gateway_embedded_resources.

Also address the npm cache mapping and pin the unversioned Context7 npm package before treating that provider configuration as reproducible.