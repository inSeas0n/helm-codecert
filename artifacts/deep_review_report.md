# Deep Review Report — `HelmCodeCert` (`#97`, `v1.0.0`)

**Repository:** `helm-codecert`  
**Target Upstream:** `helm/helm v4.3.3` (`cd79a8946f4c14b5c153fe988f14d0b2fe32f11c`, Apache-2.0)  
**Review Protocol:** Independent read-only two-round blind audit (`Round 1` adversarial triage -> full remediation -> `Round 2` independent live & static verification).

---

## Final Round-2 Verdict: **`PASS`**

| Severity | Round-1 Findings | Round-2 Resolved | Round-2 New | Remaining Open |
|---|---:|---:|---:|---:|
| **CRITICAL** | 0 | 0 | 0 | **0** |
| **HIGH** | 2 | 2 | 0 | **0** |
| **MEDIUM** | 5 | 5 | 0 | **0** |
| **LOW** | 4 | 4 | 0 | **0** |
| **Total** | **11** | **11** | **0** | **0** |

---

## Round-1 Findings & Round-2 Resolution Ledger

| ID | Severity | Round-1 Finding Summary | Round-2 Verification Status & Evidence |
|---|---|---|---|
| **HIGH-1** | High | Stale sibling package name in `lean/lake-manifest.json`; kebab-only sibling regex missed PascalCase names. | **RESOLVED:** `lean/lake-manifest.json` sets `"name": "HelmCodeCert"`. PascalCase `PASCAL_SLUG_RE` / `PASCAL_CODECERT_RE` allowlist guards (`{"HelmCodeCert", "LibcruxCodeCert", "WasmtimeCodeCert"}`, excluding immutable vendored `ConstellationCoreSingle.lean`) enforced in `scripts/verify_all.py` and `tests/test_helm_codecert.py` (`0` unallowlisted slugs repo-wide). |
| **HIGH-2** | High | Root `SHA256SUMS.txt` not yet generated before Round 1 and `.github/workflows/ci.yml` passed `--skip-sha256`. | **RESOLVED:** Root `SHA256SUMS.txt` generated (LF-clean, covering all git-tracked files with `0` mismatches and `0` missing tracked files). `.github/workflows/ci.yml` runs `python3 scripts/verify_all.py --strict --pretty` without `--skip-sha256`. Fixed-point verification of `artifacts/verify_all_report.json` + `SHA256SUMS.txt` converged with `0` byte diff (`sha256sums.ok: true`). |
| **MEDIUM-1** | Medium | `patches/H07.diff` and `TestWitnessH07_JsonSchemaRefSSRF` only reverted/tested `http`/`https` loaders, omitting `file://`. | **RESOLVED:** `patches/H07.diff` reverts `"file"` (`jsonschema.FileLoader{}`), `"http"`, and `"https"`. `TestWitnessH07_JsonSchemaRefSSRF` tests both loopback `http://` SSRF and a real `file:///` temporary schema read (`2/2 clauses violated` in `cve_reintro_report.json` & `rc_cve_reintro_receipt.json`, zero host paths). `scripts/audit_live_helm.py` verifies all three loaders (`17/17` checks passed). |
| **MEDIUM-2** | Medium | `SchemaRefSafe` / `helmEvalSchemaRef` included an ungrounded `steps <= maxSteps` counter and lacked case-insensitive & unregistered-scheme coverage. | **RESOLVED:** Removed `steps`/`maxSteps` across `SecuritySpec.lean`, `SchemaAndHttpBounds.lean`, `SchemaAndHttpBoundsProofs.lean`, `Compositional.lean`, `H07/*`, `neg_07`, `EmitGoldenVectors.lean`, and `golden_vectors_parity_test.go`. Added case-insensitive `http:`/`https:`/`file:` + unregistered external scheme denial (`h07_evalSchemaRef_blocks_upper_http_ssrf`, `h07_evalSchemaRef_blocks_unknown_scheme`) with live Go parity vectors `HTTP://LOOPBACK/upper.json` and `ftp://127.0.0.1/x.json` (`114` public theorems, `61` Challenge pins, `200/200` parity). |
| **MEDIUM-3** | Medium | Minor line-number offsets in upstream `v4.3.3` citations across docs, `emit_exports.py`, and Lean docstrings. | **RESOLVED:** Synchronized all upstream `helm/helm v4.3.3` line references across `docs/REPORT.md`, `docs/TRUSTED_BASE.md`, `scripts/emit_exports.py`, `artifacts/hf_bug_injection_export.json`, `BugInjection/*/README.md`, and `lean/HelmCodeCert/Spec/*.lean`. |
| **MEDIUM-4** | Medium | Harbor 1.3 seeds `S1` (`archive.go`) and `S3` (`coalesce.go`) descriptions over-claimed symlink/YAML-alias guards not present in those specific files. | **RESOLVED:** Re-grounded `S1` (`seed-go-s1-helm-archive-path-confinement`) on `archive.go`'s real path-confinement, dot-escape, `..`, `drivePathPattern`, and `Chart.yaml` checks, and `S3` (`seed-go-s3-helm-values-coalesce-guards`) on `coalesce.go`'s real precedence, nil-stripping vs. `MergeValues` retention, non-table mismatch, and global table conflict guards (`audit_seeds.py --strict` PASS; `0` advisory/file overlap). |
| **MEDIUM-5** | Medium | `docs/TRUSTED_BASE.md` referenced stale predicate `ChartNameSafe` instead of `PathJailSafe`. | **RESOLVED:** Updated `docs/TRUSTED_BASE.md` to `PathJailSafe` / `helmChartExpandNameValid` and reconciled all theorem counts and Dual-TCB metrics across all docs, metadata, SVGs, comparator, and receipts with `0` residual (`44 / 6,671 = 0.6596%` Tier-1 owned, `44 / 11,477 = 0.3834%` 5-strata, `10,069 + 34 + 1,374 = 11,477`). |
| **LOW-1** | Low | `H05/Disproof.lean` incremented `depsCompleted` unconditionally in `helmDepRevertedStep`. | **RESOLVED:** Updated `st'.depsCompleted` conditionally on `helmDepBuildReverted` for strict clean/reverted `obsSys` symmetry. |
| **LOW-2** | Low | `buildNestedChartTgz` in `golden_vectors_parity_test.go` did not thread `p.TotalBytes`. | **RESOLVED:** Threaded `p.TotalBytes` into `buildNestedChartTgz` leaf payload construction. |
| **LOW-3** | Low | `patches/H03.diff` and white-box H03 witness covered `metadata_v1.go` and `v2/util/expand.go` without `metadata.go` and `v3/util/expand.go`. | **RESOLVED:** Extended `patches/H03.diff` to all 4 listed H03 files (`internal/plugin/metadata.go`, `metadata_v1.go`, `pkg/chart/v2/util/expand.go`, `internal/chart/v3/util/expand.go`) and extended `TestWhiteboxH03_PluginVersionTraversal` to verify all 3 internal clauses (`3/3 whitebox clauses violated`) alongside exported `v2util.Expand`. |
| **LOW-4** | Low | `dep_build_h05_whitebox_test.go` relied on host proxy defaults during loopback `httptest.NewServer` requests. | **RESOLVED:** Explicitly isolated loopback traffic via `t.Setenv` clearing `HTTP_PROXY`/`HTTPS_PROXY`/`http_proxy`/`https_proxy` and setting `NO_PROXY=127.0.0.1,localhost`. |

---

## Independent Round-2 Verification Summary

- **Pure-Init Lean 4.37.0 Tower:** `114` audited public project theorems (`113 []` + `1 [propext]`, `0` Mathlib, `0 Classical.choice`, `0 Quot.sound`, `0 sorryAx`, `0 native_decide`), `119` project-owned (`518` repo-wide with `ConstellationCore v1.7.0`), `61/61` Palomar `Challenge.lean` / `comparator.json` pins, `10/10` failing lowercase negative controls, `200/200` exact golden vector replay (`sha256:9c4e4a141d48629edd3db104ce9593453718c900691e47b071b38bc1293b4476`).
- **Live Pure-Go (`CGO_ENABLED=0`) Harness & CVE-Reintro:** `go vet -mod=readonly .` (`rc = 0`), `go test -mod=readonly -count=1 .` (`rc = 0`), `200/200` Dual-Layer parity (`r = 1.0`, `max_abs_drift = 0.0`, `0` inline stubs), `10/10 PASS_BUG_CAUGHT` isolated TempDir CVE-reintroduction (`live_repo_unchanged: true`, `0` compile-error or silent-pass mirages).
- **Anti-Goodhart Dual-TCB & `rc` Audits:** `44 / 6,671 = 0.6596% <= 5.0%` Tier-1 project-owned (`Vendor/` excluded), `44 / 11,477 = 0.3834%` 5-strata, `0` residual vs `rc trust-audit boundary` (`10,069 + 34 + 1,374 = 11,477`), `20/20` `trust_audit --self-test`, `PIN_VERIFIED` on `rc trust-audit reuse-audit` (`7/13` pillars, `0` duplicates), `0` vacuities / `0` sorry on `rc trust-audit mutant-audit`.
- **Hygiene & Determinism:** `verify_all.py --strict` (`rc = 0`, `sha256sums.ok: true`), `pytest` (`13/13`), `ruff` (`0` issues), `ty` (`0` issues), `0` CRLF files, `0` workstation path leaks, `0` forbidden labels, `0` unallowlisted sibling slugs, `llms.txt` (`2,400 <= 2,560 B`), `AGENTS.md` (`2,014 <= 2,048 B`), `0 B` GPU VRAM.
