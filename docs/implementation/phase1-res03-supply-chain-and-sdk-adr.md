# Phase 1 RES-03 — Supply-Chain, License & Advisory Audit + Native Streamable HTTP SDK ADR Addendum

- **Date**: 2026-12-15 (UTC)
- **Inspected tree**: `37d8da4e49b122868ab551d0322912fdb9b148d8` (`main`, clean at audit start); acceptance report final verified code anchor `0076bb9688af1aa68f6a884d55ec583efb797d66`
- **Companion report**: [phase1-unified-acceptance-report.md](phase1-unified-acceptance-report.md)
- **Scope**: Read-only verification of `Cargo.toml` / `Cargo.lock` / cached crates and online advisory sources for `rmcp 3.12.1` and `reqwest 0.12.28` (plus key TLS/HTTP transitive crates); a post-`0404f30b` SDK ADR addendum; and a read-only inspection of the Windows preview packaging scripts after `61796a0f` and `71f8cbf2`. No Rust/TypeScript source, `Cargo.toml`, `Cargo.lock`, or build script was modified; no installer was rebuilt.
- **Archived Stage E evidence is untouched**: [E05 sdk-adr.md](lar-04-stage-e/evidence/E05/sdk-adr.md) remains immutable (`sha256 d55d54f4dd1980c9ed6bd841e675c33e0b14d75c2364d84163748f6aa4554f5c`). Section 3 below is an addendum to that archived decision, not an edit of it.

---

## 1. Locked Versions, Cargo Features, Licenses & Local Cache Verification

### 1.1 Source declarations and resolved features

`crates/webcodex-runner/Cargo.toml` on `37d8da4e` declares:

- `reqwest` (line 32): `version = "0.12"`, `default-features = false`, `features = ["blocking", "json", "rustls-tls", "system-proxy"]`. Line 31 comment: "Polling HTTP clients must retain system proxies in an isolated Runner build."
- `rustls = "0.23"` (line 33); `webpki-roots = "1"` (normal dependency); `rcgen = "0.13"` (dev-dependency, line 66); `rmcp = { version = "=3.12.1", default-features = false, features = ["client"] }` (line 36).
- `Cargo.lock` pins `rmcp 3.12.1` and `reqwest 0.12.28`. `cargo metadata --locked` exited `0`, confirming the manifest and lockfile are consistent.

Resolved feature data (from `cargo tree -p webcodex-runner -e features -i <crate> --locked` and cached crate `Cargo.toml` files):

| Crate | Declared / unified features relevant to the Runner | Notes |
|---|---|---|
| `rmcp 3.12.1` | `client` only | `client` enables `dep:tokio-stream`. None of `transport-streamable-http-client`, `transport-streamable-http-client-reqwest`, `transport-streamable-http-server`, `reqwest`, or `reqwest-tls-no-provider` is enabled. Protocol types/correlation are used with WebCodex's own transports. |
| `reqwest 0.12.28` | Declared in Runner: `blocking`, `json`, `rustls-tls`, `system-proxy`; unified graph additionally enables `stream` | `rustls-tls` expands to `rustls-tls-webpki-roots` -> `rustls-tls-webpki-roots-no-provider` + `__rustls-ring` + `__tls`. `stream` is not declared in the Runner manifest; it is enabled transitively through `webcodex-environment` / `webcodex-openai-tunnel` via workspace feature unification. `http2` is not enabled, so `h2` is not in the Runner graph. |
| `rustls 0.23.46` | `aws-lc-rs`, `aws_lc_rs`, `default`, `log`/`logging`, `prefer-post-quantum`, `ring`, `std`, `tls12` | `mcp_gateway_http.rs:592` installs `rustls::crypto::aws_lc_rs::default_provider()` before building the pinned client. Both `aws-lc-rs` and `ring` are in the resolved graph. |

Runner graph membership was checked with `cargo tree -p webcodex-runner -i <crate> --locked`. `reqwest 0.13.4` and `webpki-root-certs 1.0.10` are present in the workspace `Cargo.lock` but are **not** in the `webcodex-runner` dependency graph. `h2 0.4.16` is likewise in the lockfile but not in the Runner graph.

### 1.2 Locked versions and checksums

All archive SHA-256 values below matched the corresponding `Cargo.lock` checksum and the cached `.crate` archive under `%USERPROFILE%\.cargo\registry\cache\index.crates.io-1949cf8c6b5b557f\`.

| Crate | Version | Cargo.lock / archive SHA-256 | Declared license | In Runner graph |
|---|---|---|---|---|
| `rmcp` | 3.12.1 | `cd5a841e76c67fd1268613d8117baaf6b021019b07bc152b2dca77865865fc2d` | `Apache-2.0` | yes |
| `reqwest` | 0.12.28 | `eddd3ca559203180a307f12d114c268abf583f59b03cb906fd0b3ff8646c1147` | `MIT OR Apache-2.0` | yes |
| `reqwest` | 0.13.4 | `219c5811de6525e5416c7d5d53bb656d3afdbc6c5af816e0802bcfa42dbdc1c3` | `MIT OR Apache-2.0` | no (lockfile only) |
| `rustls` | 0.23.46 | `48e13bd8c0e9365c43cfa5c9e8f9ad49d3c8444926c9aac819e0e4dc503c8fdf` | `Apache-2.0 OR ISC OR MIT` | yes |
| `rustls-webpki` | 0.103.16 | `4443b1b6d39d7c663139942cc4558262562d2c84123bb6282ef177009ca8b281` | `ISC` | yes |
| `rustls-pki-types` | 1.14.1 | `30a7197ae7eb376e574fe940d068c30fe0462554a3ddbe4eca7838e049c937a9` | `MIT OR Apache-2.0` | yes |
| `rustls-native-certs` | 0.8.3 | `612460d5f7bea540c490b2b6395d8e34a953e52b491accd6c86c8164c5932a63` | `Apache-2.0 OR ISC OR MIT` | yes |
| `tokio-rustls` | 0.26.4 | `1729aa945f29d91ba541258c8df89027d5792d85a8841fb65e8bf0f4ede4ef61` | `MIT OR Apache-2.0` | yes |
| `webpki-roots` | 1.0.10 | `1c1c8e20c8a38fc7d65abfe74eb7280e4aa667e8eec8bc84996d2874810748d9` | `CDLA-Permissive-2.0` | yes |
| `webpki-roots` | 0.26.11 | `521bc38abb08001b01866da9f51eb7c5d647a19260e00054a8c7fd5f9e57f7a9` | `CDLA-Permissive-2.0` | yes (via `tokio-tungstenite 0.29.0`) |
| `webpki-root-certs` | 1.0.10 | `58ec80e73fd8baf57bf0d9615554c75348bda990d6d5bbeab964dd068319fecb` | `CDLA-Permissive-2.0` | no (lockfile only) |
| `hyper` | 1.9.0 | `6299f016b246a94207e63da54dbe807655bf9e00044f73ded42c3ac5305fbcca` | `MIT` | yes |
| `hyper-util` | 0.1.20 | `96547c2556ec9d12fb1578c4eaf448b04993e7fb79cbaad930a656880a6bdfa0` | `MIT` | yes |
| `h2` | 0.4.16 | `a9f37a958b41b3b19ee2707c06439c0e9e547e847223eb791ecb0cb821c65e27` | `MIT` | no (lockfile only) |
| `http` | 1.4.1 | `8be7462df143984c4598a256ef469b251d7d7f9e271135073e78fc535414f3d0` | `MIT OR Apache-2.0` | yes |
| `http-body` | 1.0.1 | `1efedce1fb8e6913f23e0c92de8e62cd5b772a67e7b3946df930a62566c93184` | `MIT` | yes |
| `http-body-util` | 0.1.3 | `b021d93e26becf5dc7e1b75b1bed1fd93124b374ceb73f43d4d4eafec896a64a` | `MIT` | yes |
| `bytes` | 1.11.1 | `1e748733b7cbc798e1434b6ac524f0c1ff2ab456fe201501e6497c8417a4fc33` | `MIT` | yes |
| `tower` | 0.5.3 | `ebe5ef63511595f1344e2d5cfa636d973292adc0eec1f0ad45fae9f0851ab1d4` | `MIT` | yes |
| `tower-service` | 0.3.3 | `8df9b6e13f2d32c91b9bd719c00d1958837bc7dec474d94952798cc8e69eeec3` | `MIT` | yes |
| `tokio` | 1.52.3 | `8fc7f01b389ac15039e4dc9531aa973a135d7a4135281b12d7c1bc79fd57fffe` | `MIT` | yes |
| `aws-lc-rs` | 1.18.0 | `ce2b2dcc879c3bae0d371e77c99f2238400ef24ec001394befa67b6e543add9e` | `ISC AND (Apache-2.0 OR ISC)` | yes |
| `ring` | 0.17.14 | `a4689e6c2294d81e88dc6261c768b63bc4fcdb852be6d1352498b114f61383b7` | `Apache-2.0 AND ISC` | yes |
| `rcgen` | 0.13.2 | `75e669e5202259b5314d1ea5397316ad400819437857b90861765f24c4cf80a2` | dev-dependency | dev only |

### 1.3 Local cached license files

License text files were verified in the extracted crate sources under `%USERPROFILE%\.cargo\registry\src\index.crates.io-1949cf8c6b5b557f\<crate>-<version>\`:

| Crate | Version | Cached license file(s) and SHA-256 | Manifest/license metadata |
|---|---|---|---|
| `rmcp` | 3.12.1 | `LICENSE` (12,227 bytes): `0382b0057770ca05e9c350a50aa3b1c1fea84da0bc81d723bf00b9aa841be58a` | `license = "Apache-2.0"`, `rust-version = "1.88"`, `edition = "2024"`, repository `modelcontextprotocol/rust-sdk` |
| `reqwest` | 0.12.28 | `LICENSE-APACHE` (10,833 bytes): `751963a8b88c0e3a9f27e98933079fbcf09b9998b2c13ac49c2e4d58444520d6`; `LICENSE-MIT` (1,063 bytes): `47d4e1803702728e03d30f8a848ae2249ba274bbd9f8443e803f7924d83cd371` | `license = "MIT OR Apache-2.0"`, `rust-version = "1.64.0"`, `edition = "2021"`, repository `seanmonstar/reqwest` |
| `rustls` | 0.23.46 | `LICENSE-APACHE` (10,847 bytes): `a60eea817514531668d7e00765731449fe14d059d3249e0bc93b36de45f759f2`; `LICENSE-ISC` (775 bytes): `7cfafc877eccc46c0e346ccbaa5c51bb6b894d2b818e617d970211e232785ad4`; `LICENSE-MIT` (1,082 bytes): `709e3175b4212f7b13aa93971c9f62ff8c69ec45ad8c6532a7e0c41d7a7d6f8c` | `license = "Apache-2.0 OR ISC OR MIT"` |
| `webpki-roots` | 1.0.10 | `LICENSE` (2,371 bytes): `e271993808fec50ab29350b39539cdec611a9103f827e0aa26d61da70e2d33f8` | `license = "CDLA-Permissive-2.0"`, `rust-version = "1.71"` |
| `webpki-roots` | 0.26.11 | `LICENSE` (2,371 bytes): `e271993808fec50ab29350b39539cdec611a9103f827e0aa26d61da70e2d33f8` | `license = "CDLA-Permissive-2.0"` |
| `rustls-pki-types` | 1.14.1 | `LICENSE-APACHE` (10,835 bytes): `45fd05c4865e7c350b98ad7ac50e1b15462d49af4a91e9b0c9dd933dc9a69742`; `LICENSE-MIT` (1,080 bytes): `9117d922e667125508dde62b02c1f57ed22f5ad21eb536aa2e2d99e1c796e639` | `license = "MIT OR Apache-2.0"` |
| `rustls-webpki` | 0.103.16 | `LICENSE` (916 bytes): `5b698ca13897be3afdb7174256fa1574f8c6892b8bea1a66dd6469d3fe27885a` | `license = "ISC"` |
| `rustls-native-certs` | 0.8.3 | `LICENSE` (286 bytes): `d75967ce788187f83c3bd3328210974acfc443d4dc44909f1d7e34f21623a0c6`; `LICENSE-APACHE`: `a60eea817514531668d7e00765731449fe14d059d3249e0bc93b36de45f759f2`; `LICENSE-ISC`: `7cfafc877eccc46c0e346ccbaa5c51bb6b894d2b818e617d970211e232785ad4`; `LICENSE-MIT`: `709e3175b4212f7b13aa93971c9f62ff8c69ec45ad8c6532a7e0c41d7a7d6f8c` | `license = "Apache-2.0 OR ISC OR MIT"` |
| `tokio-rustls` | 0.26.4 | `LICENSE-APACHE` (10,832 bytes): `cc117d90b498b32b11a886f279b359da16a73c3b01efbb2f5cc004b20262334e`; `LICENSE-MIT` (1,056 bytes): `e20fa2b8e0a2565f24a792b94b4bf4b6c2b9d36f781d8a9516e218a036e6677a` | `license = "MIT OR Apache-2.0"` |
| `hyper` | 1.9.0 | `LICENSE` (1,062 bytes): `2d01890414494742ba4a509fcec8efa40f6d8be22cbd72be7cff08d6fda4ec89` | `license = "MIT"`, `rust-version = "1.63"` |
| `hyper-util` | 0.1.20 | `LICENSE` (1,062 bytes): `9e0a97848ea543aef745c98e84fde696a9a3e0735538f6daefdd3cb1942effc1` | `license = "MIT"`, `rust-version = "1.64"` |
| `aws-lc-rs` | 1.18.0 | `LICENSE` (11,085 bytes): `b50b376e7d24a0598488b730c3034ffcd0b58dd36c0913a24b9903a3cfd04bf7` | `license = "ISC AND (Apache-2.0 OR ISC)"`, `rust-version = "1.71.0"` |
| `ring` | 0.17.14 | `LICENSE` (499 bytes): `b3d734001a94efff3579978d953391aa7115f877657d25eb54037a43875d078a`; `LICENSE-BoringSSL` (14,870 bytes): `005fc765ddc5115da796cca915baa9557abae13ff35e0a47c47affc56f6c414d`; `LICENSE-other-bits` (731 bytes): `f025ccfb7dfb6bdfedc75ca0f67acc69e6fb4998143d834f7c2f38a29989680f` | `license = "Apache-2.0 AND ISC"` |

All listed crates are permissively licensed open-source components; no copyleft license was found in the audited direct or key TLS/HTTP transitive set. License file presence was verified physically in the local Cargo cache rather than inferred from metadata alone.

---

## 2. Upstream Security Advisory, Yank & Maintenance Verification

**Query window**: 2026-12-15, approximately `15:12`–`15:18` UTC. **Tooling limitation**: `cargo audit` is not installed on this host (`error: no such command: audit`), so verification used read-only HTTPS APIs instead.

Endpoints queried:

- crates.io: `GET https://crates.io/api/v1/crates/<crate>` and `GET https://crates.io/api/v1/crates/<crate>/<version>` for `rmcp 3.12.1`, `reqwest 0.12.28`, and key locked transitive crates (`rustls 0.23.46`, `webpki-roots 1.0.10`, `hyper 1.9.0`, `hyper-util 0.1.20`, `h2 0.4.16`, `rustls-webpki 0.103.16`, `aws-lc-rs 1.18.0`, `ring 0.17.14`, `tokio-rustls 0.26.4`, `webpki-root-certs 1.0.10`, `rustls-pki-types 1.14.1`).
- OSV: `POST https://api.osv.dev/v1/query` with exact package/version queries for the same locked versions, plus `GET https://api.osv.dev/v1/vulns/RUSTSEC-2026-0189` to confirm advisory mapping.
- RustSec advisory database: `GET https://api.github.com/repos/rustsec/advisory-db/contents/crates/<crate>` and raw advisory files from `https://raw.githubusercontent.com/rustsec/advisory-db/main/crates/<crate>/<file>`.

### 2.1 Crates.io yank, checksum and maintenance status

| Crate | Locked version | Yanked | License (API) | Checksum matches lock | Latest published (query time) | Maintenance observation |
|---|---|---|---|---|---|---|
| `rmcp` | 3.12.1 | `false` | `Apache-2.0` | yes (`cd5a841e…`) | `3.14.0` (stable; crate updated 2026-12-14) | Actively published upstream; locked version is behind latest minor but not yanked and within all published advisory patched ranges. |
| `reqwest` | 0.12.28 | `false` | `MIT OR Apache-2.0` | yes (`eddd3ca5…`) | `0.13.5` (crate updated 2026-09-08) | Maintained upstream; locked `0.12.28` is an older release line. |
| `rustls` | 0.23.46 | `false` | `Apache-2.0 OR ISC OR MIT` | yes | — | All queried transitive locked versions are unyanked and checksum-match. |
| `webpki-roots` | 1.0.10 | `false` | `CDLA-Permissive-2.0` | yes | — | Unyanked. |
| `hyper` / `hyper-util` | 1.9.0 / 0.1.20 | `false` / `false` | `MIT` | yes / yes | — | Unyanked. |
| `h2` / `rustls-webpki` | 0.4.16 / 0.103.16 | `false` / `false` | `MIT` / `ISC` | yes / yes | — | Unyanked (`h2` is lockfile-only for the Runner). |
| `aws-lc-rs` / `ring` | 1.18.0 / 0.17.14 | `false` / `false` | `ISC AND (Apache-2.0 OR ISC)` / `Apache-2.0 AND ISC` | yes / yes | — | Unyanked. |
| `tokio-rustls` / `webpki-root-certs` / `rustls-pki-types` | 0.26.4 / 1.0.10 / 1.14.1 | `false` / `false` / `false` | permissive as listed above | yes / yes / yes | — | Unyanked. |

Exact version metadata: `rmcp 3.12.1` reports `rust_version = 1.88`, `edition = 2024`, repository `modelcontextprotocol/rust-sdk`, version record timestamp `2026-12-02T18:54:31Z`; `reqwest 0.12.28` reports `rust_version = 1.64.0`, `edition = 2021`, repository `seanmonstar/reqwest`, version record timestamp `2025-12-22T19:52:49Z`.

### 2.2 Advisory results

OSV exact-version queries returned **no matching vulnerabilities** (`vulns` absent / count `0`) for every queried locked version: `rmcp@3.12.1`, `reqwest@0.12.28`, `rustls@0.23.46`, `webpki-roots@1.0.10`, `hyper@1.9.0`, `hyper-util@0.1.20`, `h2@0.4.16`, `rustls-webpki@0.103.16`, `aws-lc-rs@1.18.0`, `ring@0.17.14`, `tokio-rustls@0.26.4`, and `webpki-root-certs@1.0.10`.

RustSec advisory-database checks:

| Crate | RustSec advisory database result | Locked version assessment |
|---|---|---|
| `rmcp` | Directory exists with 4 advisory files. `RUSTSEC-2026-0189` (DNS rebinding in Streamable HTTP server transport; patched `>=1.4.0`; aliases `CVE-2026-42559`, `GHSA-89vp-x53w-74fx`, `GHSA-fvh2-gm75-j4j7`). `RUSTSEC-2026-0457` (OAuth client SSRF; patched `>=3.7.0`; `GHSA-5p52-q7pq-9fq2`). `RUSTSEC-2026-0461` (unbounded tool-schema cache DoS in Streamable HTTP server transport; patched `>=3.6.0`; `GHSA-4432-vg92-fqh6`). `RUSTSEC-2026-0462` (unbounded response-body buffering DoS in Streamable HTTP clients; patched `>=3.9.0`; `GHSA-c9f9-cp8h-jcj5`). | `3.12.1` is at or above every listed patched threshold: **not affected** per RustSec metadata. The server-transport advisories also do not apply to WebCodex's client-only use, and the client buffering advisory is independently mitigated by WebCodex's bounded JSON/SSE adapter (§3). |
| `reqwest` | `GET .../contents/crates/reqwest` returned HTTP `404` — no `reqwest` advisory directory in RustSec at query time. OSV exact-version query returned no matches. | No known RustSec advisory affecting `0.12.28` found at query time. |
| `webpki-roots` | 1 advisory file: `RUSTSEC-2026-0381` (distrusted emSign intermediates, `CVE-2026-111943`; patched `>=1.0.10`; `=0.26.11` listed as unaffected). | Locked `1.0.10` and `0.26.11` are **not affected**. |
| `rustls` | 7 advisory files. Fetched metadata includes `RUSTSEC-2026-0285` (patched `>=0.23.45`) and `RUSTSEC-2026-0346` / `-0347` / `-0348` / `-0349` (patched `>=0.23.46`). | Locked `0.23.46` is at or above all listed patched thresholds; OSV exact-version query returned no matches. |
| `rustls-webpki` | 6 advisory files. Fetched metadata includes `RUSTSEC-2026-0049` (patched `>=0.103.10`), `RUSTSEC-2026-0098` / `-0099` (patched `>=0.103.12`), `RUSTSEC-2026-0104` (patched `>=0.103.13, <0.104.0-alpha.1` or `>=0.104.0-alpha.7`), and `RUSTSEC-2026-0382` (distrusted intermediates, `CVE-2026-111943`; patched `>=0.103.16`). | Locked `0.103.16` is at or above all listed patched thresholds (including the `>=0.103.16` backport fix); OSV exact-version query returned no matches. |
| `h2` | 4 advisory files; fetched metadata includes `RUSTSEC-2026-0258` (unbounded empty DATA frames DoS, `GHSA-q83h-524g-xf6h`; patched `>=0.4.16`). | Locked `0.4.16` is patched; `h2` is not in the Runner graph anyway (`reqwest` `http2` disabled). |
| `hyper` | 7 advisory files, historical entries (2016–2022); OSV exact-version query for `1.9.0` returned no matches. | No OSV match found for `1.9.0`; historical files were not individually transcribed into this audit. |
| `hyper-util` | Directory `404`; OSV exact-version query returned no matches. | No RustSec advisory found at query time. |

**Honest limits**: These are point-in-time checks dated 2026-12-15 UTC against crates.io, OSV, and the RustSec advisory database's `main` branch. They do not prove the absence of future or undisclosed vulnerabilities. Direct GitHub Advisory Database REST/GraphQL queries were not separately executed; GitHub advisory IDs above were captured through RustSec alias metadata. `cargo audit` was not available locally. Re-run this verification before formal release.

---

## 3. Native Streamable HTTP SDK ADR Addendum (Post-`0404f30b`)

### 3.1 Context and decision

The archived [E05 SDK ADR](lar-04-stage-e/evidence/E05/sdk-adr.md) chose partial adoption of `rmcp 3.12.1` for protocol types, request correlation, and session lifecycle while preserving WebCodex's own process, transport, authority, and resource boundaries. It predated commit `0404f30b`, which added the native Streamable HTTP provider transport. This addendum records the resulting architecture decision without modifying E05.

**Decision**: Retain the partial `rmcp 3.12.1` adoption with `features = ["client"]` and keep the dedicated WebCodex `reqwest 0.12.28` adapter in `crates/webcodex-runner/src/webcodex_runner/mcp_gateway_http.rs`. Do **not** enable `rmcp`'s built-in Streamable HTTP client transport features.

### 3.2 Options compared

| Criterion | A. Custom `reqwest` adapter + `rmcp` protocol layer (chosen) | B. Enable `rmcp` built-in Streamable HTTP client transport |
|---|---|---|
| Protocol framing / correlation | Reuses `rmcp` `client` types and correlation with existing Gateway lifecycle; outbound transport remains project-owned. | Shifts HTTP transport, session, SSE/JSON framing, and retry behavior into the SDK. |
| Network authority / SSRF | Per-endpoint URL validation, public IPv4/IPv6 allowlist, resolver-time validation of every returned address, and per-host address pinning before connect. | Upstream client builder would need to expose equivalent hooks for URL policy, resolver pinning, and custom TLS roots. Current locked SDK/reqwest integration does not provide WebCodex's fail-closed allowlist/pinning policy out of the box. |
| Proxy / redirect / retry | `.no_proxy()`, `.redirect(Policy::none())`, `.retry(reqwest::retry::never())`, `.https_only(true)` explicitly set on the client; any 3xx is `RedirectBlocked`. | Requires assuming upstream defaults or configuration surface; redirect/retry/proxy behavior would need re-proving across SDK updates. |
| TLS | Explicit `aws_lc_rs::default_provider()`, `use_rustls_tls()`, WebPKI roots; untrusted certs fail closed. | Uses SDK-owned reqwest/TLS feature wiring; test-root injection and provider selection depend on upstream feature combinations. |
| Secrets / headers | Header names/values sourced only from Runner env vars; reserved transport headers and sensitive env names rejected; `HeaderValue` marked sensitive; no value logging. | Needs upstream support for env-only sourcing and reserved-header rejection; otherwise a parallel policy layer is still required. |
| Bounded responses / DoS | Explicit header, message, JSON body, SSE bytes/events/lines caps; bounded chunk reads; stop once matching reply arrives; notification-flood guards. | Must rely on upstream limits; the project still needs to enforce its own bounds because model/provider payload limits are project contracts. |
| Replay safety | Single POST attempt; no transport retry; after-dispatch failures map to `OutcomeUnknown` and are never auto-retried. | Operation/idempotency/retry semantics owned by upstream transport; preserving "no automatic replay after dispatch" requires proving/overriding SDK behavior. |
| Shutdown / Tokio safety | Bounded `DELETE` (500 ms) and runtime shutdown offloaded to a dedicated OS thread when called inside outer Tokio runtime; `shutdown_background()` fallback. | SDK shutdown/drop behavior would need Tokio-nested-runtime guarantees; existing regressions specifically cover this boundary. |
| Authority boundaries | Transport is only a Runner provider client; `ManagedChild` STDIO ownership, Gateway identity/reload fencing, and `ToolRuntime` authorization remain unchanged. | Transport expansion must still not replace `ManagedChild`/Gateway/ToolRuntime contracts; little code is saved once policy is re-implemented. |
| Feature / advisory surface | `rmcp` only `client`; no SDK HTTP transport feature dependencies enabled. | Enables additional `rmcp` transport/reqwest features and increases surface requiring re-audit on each SDK bump. |

### 3.3 Code invariants supporting the decision (`mcp_gateway_http.rs` unless noted)

- **HTTPS-only, SSRF and DNS pinning**: `validate_streamable_http_url_static` (L225–277) allows only `https`, rejects userinfo/fragment/private hostnames, validates ports, and requires public literal IPs; `ipv4_is_public` (L303–319) and fail-closed `ipv6_is_public` allowlist (L334–352, permitting `::ffff:<public IPv4>` and selected `2000::/3` ranges while rejecting SIIT, IPv4-compatible, SRv6, `2001:db8::/32`, `2002::/16`, `3fff::/20`, ULA/link-local/multicast). `resolve_and_pin_endpoint` (L478–585) resolves the host under a timeout capped at 10 s, rejects any non-public record (including mixed public/private answers), deduplicates addresses, and stores pinned `SocketAddr`s.
- **Pinned hardened HTTP client**: `build_pinned_http_client` (L587–615) installs the `aws_lc_rs` provider (L592), then sets `.no_proxy()` (L594), `.redirect(reqwest::redirect::Policy::none())` (L595), `.retry(reqwest::retry::never())` (L596), `.https_only(true)` (L597), `.use_rustls_tls()` (L598), bounded connect timeout (L599), `pool_max_idle_per_host(1)` (L600), and `resolve_to_addrs(host, &endpoint.pinned_addrs)` (L601–603) for domain endpoints. `dispatch_http_message` maps any 3xx to `RedirectBlocked` (L795–796), 401/403 to `HttpAuthFailed` (L798–800), and validates session headers (L819–833).
- **Env-only secret headers**: `RESERVED_HTTP_HEADERS` (L45–67) and `validate_secret_header_name` / header-name checks block transport-reserved headers; `validate_secret_header_value` (L361–372) rejects non-visible/empty/oversized values and marks `HeaderValue` sensitive; `resolve_streamable_http_headers` (L374–422) resolves bearer tokens and headers only from Runner process env vars, rejects sensitive env-key names, and never stores values in model-visible config or diagnostics.
- **Bounded JSON and SSE**: header/session/DNS/DELETE limits are fixed at L34–43 (`MAX_HEADER_NAME_BYTES=128`, `MAX_HEADER_VALUE_BYTES=8 KiB`, `MAX_SESSION_ID_BYTES=256`, `MAX_SSE_RESPONSE_BYTES` bounded, `MAX_SSE_EVENTS_PER_RESPONSE=64`, `MAX_SSE_LINES_PER_RESPONSE=4096`, `DNS_RESOLUTION_TIMEOUT_CAP=10 s`, `SESSION_DELETE_TIMEOUT=500 ms`). `read_bounded_http_body` (L932–956) enforces content-length and streaming caps with cancellation; `handle_json_payload` (L959–1007) validates/bounds JSON; `BoundedSseParser` (L1027–1150) enforces total bytes, line length, line count, event-type length, data size, and event count; `read_bounded_sse_response` (L1153–1211) reads chunks under cancellation and stops as soon as the matching pending reply arrives (L1190–1192).
- **Session lifecycle and Tokio-safe shutdown**: `StreamableHttpHandle` tracks the session id and cancellation (L82–89); `close_best_effort` sends cancel and a bounded 500 ms `DELETE` with `Mcp-Session-Id` (L92–115); `close_best_effort_and_shutdown` (L120–158) offloads cleanup plus runtime shutdown to a dedicated OS thread (`wc-mcp-http-close`) when invoked inside an active Tokio runtime, uses `shutdown_timeout(1 s)`, and falls back to `shutdown_background()` rather than dropping a runtime inside an async context.
- **No replay / `OutcomeUnknown`**: `dispatch_http_message` issues one POST attempt and classifies transport/HTTP errors into `ReaderFault` (L726–903; TLS/redirect/close_notify classification L905–930). In `mcp_gateway.rs`, `ProviderFailure::before_send` maps to `NotStarted` (L183–190), `after_send` to `OutcomeUnknown` (L192–199), and `effect_outcome` turns unusable completed results into `OutcomeUnknown` (L242–250); `with_connection` never replays failed requests and only permits a later explicit request to replace a retired connection (L701–819); `provider_failure_response` emits the non-retryable `OutcomeUnknown` contract text (L2409–2424).
- **Existing regression coverage** (`mcp_gateway_http_tests.rs` / `mcp_gateway_tests.rs`): SSRF/URL rejection, mixed/non-public DNS rejection before connect, IPv6 SIIT/IPv4-compatible/SRv6/unallocated rejection, TLS verification/untrusted-cert rejection, redirect/auth/version/oversized-SSE rejection, env-only secret injection non-leakage, stateful session header + DELETE on retire, reconnect isolation, `streamable_http_disconnect_during_tools_call_returns_outcome_unknown_without_replay_and_isolates_peers`, and `streamable_http_shutdown_and_reload_inside_tokio_runtime_do_not_panic_and_send_delete`.

### 3.4 Revisit triggers

Revisit only if upstream `rmcp` exposes sufficient policy hooks (custom DNS resolver/pinning, redirect/retry/proxy disablement, bounded body/SSE limits, env-only header injection, no-replay semantics, and nested-Tokio shutdown guarantees) and a parity test matrix proves all invariants above; otherwise keep the project-owned adapter. This decision preserves the archived E05 architecture: partial `rmcp` protocol adoption, WebCodex-owned `ManagedChild` process-tree ownership and STDIO transport, and unchanged `ToolRuntime` authorization and tool-effect authority.

---

## 4. Windows Preview Packaging Readiness (Read-Only Inspection)

Inspected source at `37d8da4e`: `scripts/build_desktop_windows_local.ps1`, `scripts/build_windows_unified_preview.ps1`, and `scripts/prepare_desktop_bundle.ps1`, including commits `61796a0f` and `71f8cbf2`. **No packaging script was executed and no installer was rebuilt during RES-03.**

### 4.1 What is verified in the scripts

- **PS7-safe SHA-256 (`61796a0f`)**: all three scripts now implement `Get-Sha256Hex` using `[System.IO.File]::OpenRead` and `SHA256.ComputeHash` instead of `Get-FileHash`. `prepare_desktop_bundle.ps1` uses it to verify source and copied runtime EXE hashes (L23–35, L88–95); `build_desktop_windows_local.ps1` uses it for the final installer hash (L26, L181); `build_windows_unified_preview.ps1` uses it for inner/outer hash verification and final installer hash (L18, L190, L213, L222).
- **Medium integrity marking (`71f8cbf2`)**: `Set-InstallerMediumIntegrity` was added to `build_desktop_windows_local.ps1` (L40, invoked L179) and `build_windows_unified_preview.ps1` (L32, invoked L221). It calls Windows `icacls.exe /setintegritylevel M` as a warning-only best effort; because it runs before `Get-Sha256Hex`, and changes only NTFS integrity metadata (not file bytes), it does not alter the recorded `.sha256`.
- **`build_desktop_windows_local.ps1`**: requires `git`, `node`, `npm`, `cargo`; enforces Node `^v22`; requires a clean worktree unless `-AllowDirty`; stages exact source commit/dirty/built-at identity into the binaries; builds `webcodex`, `webcodex-cli`, `webcodex-runner` with `cargo build --locked --profile dogfood`; runs `prepare_desktop_bundle.ps1`; builds the Tauri NSIS bundle with `--ci --no-sign -- --locked`; copies the single installer to `target\desktop-local-dist\webcodex-desktop-local-<short12>-v<version>-<platform>-setup.exe`; writes a `.sha256`; optionally runs the install smoke script with `-Smoke`.
- **`build_windows_unified_preview.ps1`**: requires a clean worktree, native AMD64, Python exactly `3.12` (via `WEBCODEX_PYTHON312` or `py.exe -3.12`), NSIS `>=3.13` (via `WEBCODEX_NSIS` or the default ProgramFilesX86 path), 7-Zip (via `WEBCODEX_7ZIP`, PATH, or common install paths), and a fresh `target\unified-preview\<short12>` output directory (refuses an existing directory). It invokes the local desktop build with `-CargoTargetDir`, builds `webcodex-cli --features local-preview-installer`, validates `--build-info-json` for `webcodex`, `webcodex-server`, `webcodex-runner`, and `webcodex-desktop` against the source SHA, `dirty=false`, version, and `x86_64-pc-windows-msvc`, stages/prepares the inner Tauri NSIS installer, extracts and re-verifies runtime EXE bytes plus all four manifest SHA-256 values, builds the outer guarded bootstrap, marks it Medium integrity, writes `.sha256`, and prints `PREVIEW_BUILD_OK`. It is explicitly a local preview, not an official release.
- **`prepare_desktop_bundle.ps1`**: verifies version regex, 40-hex source SHA, positive build timestamp, refusal to overwrite existing output, non-reparse source files, exact `--version` identity lines, and copied-file length + SHA-256 equality; writes `tauri.bundle.conf.json` and `desktop-bundle.json`; removes partial output on failure. Commit `71f8cbf2` did not modify this script.

### 4.2 Artifacts present on disk (read-only observation)

| Artifact | Source commit / timestamp | Size | SHA-256 | Readiness assessment |
|---|---|---:|---|---|
| `target\desktop-local-dist\webcodex-desktop-local-61796a0fcb5d-v0.5.1-win32-x64-setup.exe` | `61796a0f`; 2026-12-14 06:53:12 (-08:00) | 36,324,636 bytes | `43e0cd31f6348cd9795d626b2409057bdffe0cbf48d1aa132c5e3b858d74d854` | Built before `71f8cbf2` (Medium integrity + Cloudflare 429 guidance) and does not include `37d8da4e` docs; not current `HEAD`. |
| `target\unified-preview\cf26d3c3cfae\...` | `cf26d3c3cfae`; 2026-12-14 06:27 | inner installer `sha256 9b4784f4…`; outer installer `d22b7c9c…` | provenance recorded in that directory | Predates `61796a0f` and `71f8cbf2`; no unified preview exists for `61796a0f`, `71f8cbf2`, or `HEAD`. |
| `target\unified-preview\dc1e0a3a8f92\...` | 2026-12-13 | — | — | Older preview; no current-HEAD preview exists. |
| `target\windows-trial-delivery\WebCodex-0.5.1-Windows-x64-Trial-61796a0fcb5d.zip` | packaged 2026-12-14 06:54:38 from `61796a0f` installer | 36,344,354 bytes | `43a28095434aa2271918017a5fa048c652d3bff6e89e97056b4df642dfd8e5bf` | Extracted `WebCodex-0.5.1-Windows-x64-Trial.exe` is 36,324,636 bytes, SHA-256 `43e0cd31f6348cd9795d626b2409057bdffe0cbf48d1aa132c5e3b858d74d854` (identical to the `61796a0f` desktop installer). Trial package predates `71f8cbf2` and `37d8da4e`. |

### 4.3 Current host prerequisite check (read-only)

At inspection time the host had PowerShell `7.7.1`, `rustc`/`cargo 1.99.0`, `git`, and clean tree at `37d8da4e`, but did **not** satisfy the preview build prerequisites as-is:

| Requirement | Observed on this host |
|---|---|
| Node `^v22` (`build_desktop_windows_local.ps1`) | `node v24.20.0` — does not match `^v22` |
| Python `3.12` (`build_windows_unified_preview.ps1`) | `WEBCODEX_PYTHON312` unset; `py -3.12` fails with exit `101` because `%LOCALAPPDATA%\Programs\Python\Python312\python.exe` is missing; default `py` is Python `3.14.7` |
| NSIS `>=3.13` | `WEBCODEX_NSIS` unset; `C:\Program Files (x86)\NSIS\makensis.exe` not present |
| 7-Zip | `WEBCODEX_7ZIP` unset; `7z` resolves only to the `WindowsApps` alias stub, not verified functional |
| `icacls.exe` | present in `C:\Windows\System32` |

### 4.4 Readiness conclusion

The source-level fixes from `61796a0f` (PS7-safe SHA-256) and `71f8cbf2` (best-effort Medium integrity on final installers, plus Cloudflare 429 guidance in source) are present and internally consistent in the inspected scripts. However, **no current-HEAD (`71f8cbf2` / `37d8da4e`) installer or unified preview was built**, and the existing trial zip is from `61796a0f`. Before distributing a trial installer to users, rebuild from reviewed `main` on a host that meets the Node 22 / Python 3.12 / NSIS / 7-Zip prerequisites (or supplies the documented override variables), run the local preview smoke path, and verify the resulting hashes. This remains a conditional release-packaging step until such a build is executed.

---

## 5. Factual Drift Found in the Acceptance Report

| Location | Earlier report wording | Verified actual state on `37d8da4e` | Provenance / disposition |
|---|---|---|---|
| [phase1-unified-acceptance-report.md](phase1-unified-acceptance-report.md) §2.3 LAR-03 item 7 | Said `reqwest` was added with `default-features = false`, `rustls-tls-webpki-roots`, `stream`. | `crates/webcodex-runner/Cargo.toml:32` declares `reqwest` with `default-features = false` and features `["blocking", "json", "rustls-tls", "system-proxy"]`. `rustls-tls` enables WebPKI roots; `stream` is enabled transitively via workspace feature unification, not declared in the Runner manifest. The `reqwest` declaration line predates `0404f30b`; `0404f30b`'s manifest change only added `rcgen` under `[dev-dependencies]` (earlier `3160d547` introduced `rmcp`). | Corrected in the acceptance report §2.3 with a provenance note and link to this addendum. E05's `rmcp` facts (`=3.12.1`, `default-features = false`, `features = ["client"]`) match the manifest and lockfile. |
| Report header toolchain vs. current audit host | Report records the Phase 1 verification host as Node `v22.24.0` and Python `3.12.13`. | RES-03 inspection host is Node `v24.20.0` / Python `3.14.7`, with `py -3.12` broken and NSIS absent. | Left unchanged as the historical report header; recorded here as a packaging-readiness fact for the required trial rebuild. |

No other dependency/license/advisory claims in the acceptance report were contradicted by the inspected lockfile, cache, manifest, or online checks. The archived Stage E evidence under `docs/implementation/lar-04-stage-e/` was not modified.
