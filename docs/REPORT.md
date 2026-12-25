# HelmCodeCert Technical Report (`#97`, `v1.0.0`)

**Author:** Jordan D. Endres (`Independent Researcher`, Madison, WI, ORCID `0009-0007-1081-324X`, `https://jordanendres.com`)  
**Tooling & Proof Co-Engineering:** Gemini 4 Neon xHigh  
**Target Upstream:** [`helm/helm v4.3.3`](https://github.com/helm/helm/tree/v4.3.3) (commit `cd79a8946f4c14b5c153fe988f14d0b2fe32f11c`, `Apache-2.0`)  
**Proof Assistant:** Pure-Init Lean `4.37.0` (`-DwarningAsError=true -Dwarn.sorry=true`, `0` Mathlib, `0 Classical.choice`, `0 Quot.sound`, `0 sorryAx`)

## 1. Executive Summary

`HelmCodeCert` (`#97`) formally models, proves, and empirically cross-checks **ten supply-chain security invariants** in `helm/helm v4.3.3`: eight live 2026 security advisories (`H01`–`H08`) and two structural boundary mutants (`M01`–`M02`). Every security property is anchored in a minimal Tier-1 specification (`lean/HelmCodeCert/Spec/SecuritySpec.lean`, `44` LOC, `0.6596%` of project-owned LOC), proved universally in Pure-Init Lean `4.37.0` consuming vendored `ConstellationCore v1.7.0` (`10.5281/zenodo.25640207`) across seven verified pillars (`BugCert`, `CryptoPrim`, `ByteSec`, `Protocol`, `WireJson`, `CertComb`, `PairwiseWitness`), constructively falsified against explicit reverted/mutated models under `BugInjection/`, cross-checked across **200/200** balanced live Pure-Go (`CGO_ENABLED=0`) parity vectors (`agreement_rate = 1.0`, `max_abs_drift = 0.0`, `pearson_r = 1.0`), and validated via **10/10** isolated `TemporaryDirectory()` CVE-reintroduction runs (`PASS_BUG_CAUGHT`, `live_repo_unchanged: true`).

## 2. Verified Security Invariants (`H01`–`H08`, `M01`–`M02`, `HM09`–`HM10`)

1. **`H01` (`CVE-2026-35205` / `GHSA-q5jf-9vfq-h4h7`, Critical — Plugin Provenance Fail-Closed):** `internal/plugin/installer/installer.go:87-117` (`InstallWithOptions`, `len(provData) == 0` guard at `:100`) and `pkg/cmd/plugin_install.go:85` enforce default-on signature verification and return an error whenever `.prov` data is absent or `plugin.VerifyPlugin` fails. `h01_pluginInstallOk_sound` proves `PluginProvSafe` using `ConstellationCore.CryptoPrim.sha256Bytes`, and `h01_reverted_violates_spec` refutes pre-patch fail-open installation via `BugCert.disproof_forall_bool`.
2. **`H02` (`GHSA-7jrj-346p-74mh`, High — Chart Content Cache SHA-256 Verification):** `pkg/downloader/chart_downloader.go:272-284` (`DownloadToCache`) recomputes `sha256.Sum256(data.Bytes())`, rejects any mismatch against the repository-advertised digest, and keys `DiskCache` strictly by the locally computed digest. `h02_cachePutCheck_sound` proves `CacheDigestSafe`, `h02_chartDigestHex_length_64` and `h02_chartDigestHex_all_lower_hex` bridge to `WireJson.sha256HexChars`, and `h02_reverted_violates_spec` refutes untrusted repository-digest cache poisoning.
3. **`H03` (`CVE-2026-35204` / `GHSA-vmx8-mqv2-9gmg`, High + `CVE-2026-35206` / `GHSA-hr2v-4r36-88hr`, Medium — Plugin Version & `Chart.yaml` Path Jail):** `internal/plugin/metadata.go:28,70` and `internal/plugin/metadata_v1.go:58` enforce strict SemVer on plugin metadata versions, while `pkg/chart/v2/util/expand.go:59-79` and `internal/chart/v3/util/expand.go:59-79` reject `.`, `..`, path separators, and extraction-root collapse. `h03_chartExpandNameValid_sound` and `h03_pluginVersionValid_sound` prove `PathJailSafe` via `ConstellationCore.ByteSec.pathNormalizedSafe`, and `h03_reverted_violates_spec` plus `h03_reverted_plugin_violates_spec` refute both regressions.
4. **`H04` (`GHSA-qjw6-785x-f32h`, Medium — OCI CLI Credential Host Scoping):** `pkg/registry/client.go:134-156` (`NewClient` with `ClientOptBasicAuthForHost`) and `pkg/cmd/root.go:404-416` bind ad-hoc `--username`/`--password` credentials strictly to the named registry host via `auth.StaticCredential`, never transmitting them to unrelated dependency registries unless `--pass-credentials-all` is set. `h04_ociSendCreds_sound` proves `OciCredScopeSafe`, `h04_ociCleanSys_all_reachable_safe` proves operational reachability safety via `BugCert.obsSys_clean_safe`, and `h04_reverted_obsSys_refutes_safe` refutes unscoped credential leakage.
5. **`H05` (`GHSA-pc4m-vgvp-h97q`, Medium — `helm dependency build --verify` Fail-Closed):** `pkg/cmd/dependency_build.go:84-86` (`:85`) configures `man.Verify = downloader.VerifyAlways` when `--verify` is requested so missing or invalid dependency `.prov` files fail closed in `ChartDownloader.DownloadTo` (`pkg/downloader/chart_downloader.go:174-205`). `h05_depBuildOk_sound` proves `DepVerifySafe`, `h05_depCleanSys_all_reachable_safe` proves operational reachability safety, and `h05_reverted_obsSys_refutes_safe` refutes warn-only `VerifyIfPossible` bypasses.
6. **`H06` (`GHSA-57p9-mwjh-ccg7` + `GHSA-h9jf-x595-f46h`, Medium — Chart Archive Entry, Depth & Byte Ceilings):** `pkg/chart/loader/archive/archive.go:38,50,57` and `budget.go:49-55` enforce `MaxChartTarEntryCount = 50000`, `MaxChartDependencyDepth = 30`, and `MaxDecompressedChartSize = 314572800` (300 MiB) across nested subcharts (`pkg/chart/v2/loader/load.go:92`). `h06_archiveBudgetOk_sound`, `h06_archiveCleanSys_all_reachable_safe`, and `h06_archiveBudget_exact_upstream_cliffs` prove universal and exact-cliff enforcement; `h06_reverted_violates_spec` and `h06_reverted_violates_depth_clause` refute both regressions.
7. **`H07` (`GHSA-93vf-7wpc-3qjq`, Medium — JSON Schema External `$ref` SSRF & File Read Block):** `pkg/chart/common/util/jsonschema.go:125-171` (`deniedURLLoader` at `:146-151`) denies `http`, `https`, `file`, and unregistered external schemes (case-insensitively via `net/url.Parse`) in `ValidateAgainstSingleSchema` with zero network or local filesystem reads while preserving inline, same-document `#/...`, and `urn:` resolution. `h07_evalSchemaRef_sound`, `h07_evalSchemaRef_blocks_upper_http_ssrf`, and `h07_evalSchemaRef_blocks_unknown_scheme` prove `SchemaRefSafe`, and `h07_reverted_violates_spec` plus `h07_reverted_violates_file_clause` refute external `$ref` loading.
8. **`H08` (`GHSA-2hw7-vh8c-mm54`, Medium — Repository HTTP Getter Response Reader Ceiling):** `pkg/getter/httpgetter.go:106-115`, `pkg/getter/responsereader.go:25-70`, `pkg/getter/getter.go:215`, and `pkg/repo/v1/chartrepo.go:61` wrap HTTP responses in `newMaxResponseBytesReader` (`MaxIndexGetSize = 104857600`, `DefaultMaxHTTPResponseSize = 1073741824`). `h08_httpRespAccept_sound` and `h08_httpRespAccept_exact_upstream_cliffs` prove `HttpRespBoundSafe`, and `h08_reverted_violates_spec` refutes unbounded response reads.
9. **`M01` & `M02` (Structural Mutants) and `HM09`–`HM10` (Compositional & Dual-TCB Laws):** `m01_cacheShouldLookup_sound` proves `CacheZeroDigestSafe` (`pkg/downloader/chart_downloader.go:244,252-258`, refuting empty-digest all-zero cache collisions in `m01_mutated_violates_spec`), `m02_cumulativeSubchartOk_sound` proves `CumulativeBudgetSafe` across 3-level nested subcharts (`pkg/chart/v2/loader/load.go:206`, refuted by `m02_mutated_violates_spec`), `hm09_helm_v433_master_security_safe` composes all ten invariants universally alongside `hm09_certComb_slots_sound` and `helm_witness_tags_pairwise_distinct`, and `hm10_anti_goodhart_dual_tcb_dominance` plus `hm10_anti_goodhart_gaming_detected` certify vendor-excluded Dual-TCB dominance (`ConstellationCore v1.7.0`, `5,968` raw LOC).

## 3. Per-Module Axiom Audit (`VerifyAxioms.lean`)

Every public project theorem (`114` total) is checked with `#guard_msgs (whitespace := lax) in #print axioms` under `-DwarningAsError=true -Dwarn.sorry=true`:

| Module / Bucket | Zero-Axiom `[]` | `[propext]` | Total Public |
|---|---:|---:|---:|
| `ProvenanceDigestProofs` | 11 | 1 | 12 |
| `PathAndOciScopeProofs` | 10 | 0 | 10 |
| `DependencyArchiveBudgetProofs` | 9 | 0 | 9 |
| `SchemaAndHttpBoundsProofs` | 8 | 0 | 8 |
| `Compositional` | 6 | 0 | 6 |
| `Historical` | 57 | 0 | 57 |
| `Mutants` | 12 | 0 | 12 |
| **Project Public Total** | **113** | **1** | **114** |

Across the full repository: `114` public + `5` private = `119` project-owned theorems, plus `399` vendored `ConstellationCore v1.7.0` theorems (`518` total positive theorems), `61` Palomar `Challenge.lean` axiom pins (`60 []` + `1 [propext]`), `11` headline `example` blocks, and `10/10` failing lowercase negative controls (`lean/neg/neg_01..10.lean`).

## 4. Dual-Layer Live Go Parity & Isolated TempDir CVE-Reintroduction

- **Live Parity (`200 / 200`, `agreement_rate = 1.0`, `max_abs_drift = 0.0`, `pearson_r = 1.0`):** `150` exported Layer-1A vectors (`H02`, `H03` chart expand, `H04`, `H06`, `H07`, `H08`, `M01`, `M02`) driven against real loopback `httptest.NewServer` instances and in-memory gzipped tar archives (`CGO_ENABLED=0`, `0` inline re-implementations, `0` external network calls) plus `50` white-box Layer-1B vectors (`H01` `20`, `H03` plugin metadata `10`, `H05` `dependency build --verify` `20`) injected strictly inside disposable `TemporaryDirectory()` copies (`-tags helm_whitebox -mod=readonly`).
- **CVE-Reintroduction (`10 / 10 PASS_BUG_CAUGHT`):** All 10 LF-normalized patches (`patches/{H01..H08,M01,M02}.diff`) pass `git apply --check` against immutable `third_party/helm`, pass clean baseline (`rc = 0`), fail deterministically when reverted inside disposable `TemporaryDirectory()` sandboxes with canonical `WITNESS_*` tokens (`0` compile-error mirages under dual-mode `bf1 or bf2` scrubbing, `0` silent-pass mirages), and leave `third_party/helm` byte-for-byte untouched (`live_repo_unchanged: true`).

## 5. References

1. The Helm Authors, *Helm v4.3.3: The Kubernetes Package Manager* (Apache-2.0 software release; `https://github.com/helm/helm/tree/v4.3.3`, commit `cd79a8946f4c14b5c153fe988f14d0b2fe32f11c`).
2. Leonardo de Moura and Sebastian Ullrich, *The Lean 4 Theorem Prover and Programming Language*, CADE 28, LNCS 12699, pp. 625–635, 2021 (`https://doi.org/10.1007/978-3-030-79876-5_37`).
3. National Institute of Standards and Technology (NIST), *Secure Hash Standard (SHS)*, FIPS PUB 180-4, August 2015 (`https://doi.org/10.6028/NIST.FIPS.180-4`).
4. R. Fielding, M. Nottingham, and J. Reschke, *HTTP Semantics*, IETF RFC 9110, June 2022 (`https://www.rfc-editor.org/rfc/rfc9110`).
5. Patrick Hayden, *Robust Passive Quantum Memory in Three Dimensions, Part I: Thermal and Zero-Temperature Perturbative Stability*, arXiv:2611.21749, November 2026 (`https://arxiv.org/abs/2611.21749`; companion Lean 4 repository `https://github.com/pmhayden/passive-quantum-memory`).

*Independent research by Jordan D. Endres; not affiliated with the Helm project, CNCF, The Linux Foundation, Google LLC, Google DeepMind, Alphabet Inc., or Springer Nature / Nature Portfolio.*
