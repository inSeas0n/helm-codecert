<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/hero-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/hero-light.svg">
  <img alt="HelmCodeCert (#95) v1.0.0 Verification Hero" src="assets/hero-light.svg" width="900">
</picture>

# HelmCodeCert (`#95`, `v1.0.0`)

Machine-checked **Pure-Init Lean 4.37.0** real-code formal verification of [`helm/helm v4.3.3`](https://github.com/helm/helm/tree/v4.3.3) (commit `cd79a8946f4c14b5c153fe988f14d0b2fe32f11c`, `Apache-2.0`), covering **8 live 2026 security advisories (`H01`–`H08`)** and **2 structural mutants (`M01`–`M02`)**, paired with **200/200 live Pure-Go (`CGO_ENABLED=0`) parity vectors (`r = 1.0`, `max_abs_drift = 0.0`)**, **10/10 isolated TempDir CVE-reintroduction catches**, vendored **`ConstellationCore v1.7.0`** (`7/13` pillars, `PIN_VERIFIED`, `0` duplicates), and **Palomar multi-kernel replay**.

## Headline Verification Metrics

| Dimension | Verified Result | Artifact / Gate |
|---|---|---|
| **Upstream Pin** | `helm/helm v4.3.3` (`cd79a8946f4c14b5c153fe988f14d0b2fe32f11c`, `Apache-2.0`, 28 LF-pinned files) | [`artifacts/upstream_pin.json`](artifacts/upstream_pin.json) |
| **Pure-Init Lean 4.37.0 Tower** | **114** audited public project theorems (`113 []` + `1 [propext]`, `0` Mathlib, `0 Classical.choice`, `0 Quot.sound`, `0 sorryAx`) + `5` private (`119` project-owned; `518` w/ canon) | [`lean/VerifyAxioms.lean`](lean/VerifyAxioms.lean) |
| **Palomar Multi-Kernel Spec** | **61** `Challenge.lean` axiom pins (`60 []` + `1 [propext]`, `11` headline `example` blocks, `10/10` lowercase negative controls refuted) | [`comparator.json`](comparator.json) · [`formalization.yaml`](formalization.yaml) |
| **Dual-Layer Pure-Go Parity** | **200 / 200** agreed (`100` accept + `100` reject, `150` exported + `50` white-box, `r = 1.0`, `max_abs_drift = 0.0`, `0` inline stubs) | [`artifacts/go_parity_receipt.json`](artifacts/go_parity_receipt.json) |
| **Isolated TempDir CVE-Reintro** | **10 / 10 `PASS_BUG_CAUGHT`** (`H01`–`H08`, `M01`–`M02`), `live_repo_unchanged: true`, `0` mirages | [`artifacts/rc_cve_reintro_receipt.json`](artifacts/rc_cve_reintro_receipt.json) |
| **Anti-Goodhart Dual-TCB** | **0.6596%** Tier-1 project-owned (`44 / 6,671` LOC `<= 5.0%`, `Vendor/` excluded); **0.3834%** 5-strata (`44 / 11,477` LOC); `0` residual vs `rc` | [`artifacts/trust_boundary_report.json`](artifacts/trust_boundary_report.json) · [`docs/TRUSTED_BASE.md`](docs/TRUSTED_BASE.md) |
| **ConstellationCore v1.7.0 Canon** | Verbatim `ConstellationCoreSingle.lean` (`735f976`, Zenodo `10.5281/zenodo.25640207`, `7/13` pillars, `0` duplicates, `PIN_VERIFIED`) | [`artifacts/constellation_core_pin.json`](artifacts/constellation_core_pin.json) |

## Verified Vulnerability & Mutant Matrix (`H01`–`H08`, `M01`–`M02`)

| ID | Advisory / Class | Target Upstream Source (`v4.3.3`) | Lean Headline Theorem | Witness Token | Parity | Reintro |
|---|---|---|---|---|---|---|
| **H01** | `CVE-2026-35205` (`GHSA-q5jf-9vfq-h4h7`, Critical) | `internal/plugin/installer/installer.go`, `pkg/cmd/plugin_install.go` | `h01_pluginInstallOk_sound` | `WITNESS_H01_PLUGIN_PROV_FAIL_OPEN` | 20/20 | `PASS_BUG_CAUGHT` |
| **H02** | `GHSA-7jrj-346p-74mh` (High) | `pkg/downloader/chart_downloader.go` (`DownloadToCache`) | `h02_cachePutCheck_sound` | `WITNESS_H02_CACHE_DIGEST_POISONING` | 20/20 | `PASS_BUG_CAUGHT` |
| **H03** | `CVE-2026-35204` (High) + `CVE-2026-35206` (Medium) | `internal/plugin/metadata*.go`, `pkg/chart/v2/util/expand.go`, `internal/chart/v3/util/expand.go` | `h03_chartExpandNameValid_sound` | `WITNESS_H03_PATH_TRAVERSAL_OR_DOT_COLLAPSE` | 20/20 | `PASS_BUG_CAUGHT` |
| **H04** | `GHSA-qjw6-785x-f32h` (Medium) | `pkg/registry/client.go` (`ClientOptBasicAuthForHost`) | `h04_ociCleanSys_all_reachable_safe` | `WITNESS_H04_OCI_CRED_CROSS_REGISTRY_LEAK` | 20/20 | `PASS_BUG_CAUGHT` |
| **H05** | `GHSA-pc4m-vgvp-h97q` (Medium) | `pkg/cmd/dependency_build.go` (`VerifyAlways`) | `h05_depCleanSys_all_reachable_safe` | `WITNESS_H05_DEP_BUILD_VERIFY_WARN_ONLY` | 20/20 | `PASS_BUG_CAUGHT` |
| **H06** | `GHSA-57p9-mwjh-ccg7` + `GHSA-h9jf-x595-f46h` (Medium) | `pkg/chart/loader/archive/budget.go`, `pkg/chart/v2/loader/load.go` | `h06_archiveCleanSys_all_reachable_safe` | `WITNESS_H06_ARCHIVE_ENTRY_OR_DEPTH_DOS` | 20/20 | `PASS_BUG_CAUGHT` |
| **H07** | `GHSA-93vf-7wpc-3qjq` (Medium) | `pkg/chart/common/util/jsonschema.go` (`deniedURLLoader`) | `h07_evalSchemaRef_sound` | `WITNESS_H07_JSONSCHEMA_REF_SSRF` | 20/20 | `PASS_BUG_CAUGHT` |
| **H08** | `GHSA-2hw7-vh8c-mm54` (Medium) | `pkg/getter/httpgetter.go`, `pkg/getter/responsereader.go` | `h08_httpRespAccept_sound` | `WITNESS_H08_UNBOUNDED_HTTP_RESPONSE_OOM` | 20/20 | `PASS_BUG_CAUGHT` |
| **M01** | Empty-Digest Cache Collision Mutant | `pkg/downloader/chart_downloader.go` (`len(digest) > 0`) | `m01_cacheShouldLookup_sound` | `WITNESS_M01_EMPTY_DIGEST_CACHE_COLLISION` | 20/20 | `PASS_BUG_CAUGHT` |
| **M02** | Subchart Cumulative Budget Reset Mutant | `pkg/chart/v2/loader/load.go` (`depth >= 2` budget) | `m02_cumulativeSubchartOk_sound` | `WITNESS_M02_SUBCHART_BUDGET_RESET_BYPASS` | 20/20 | `PASS_BUG_CAUGHT` |

## Quick Verification (Run from Repository Root)

```bash
# 1. Build Pure-Init Lean 4.37.0 proof tower & replay 200 golden vectors
(cd lean && lake build && lake env lean -D warningAsError=true -D warn.sorry=true --run EmitGoldenVectors.lean --stdout | diff -u ../artifacts/golden_vectors.json -)

# 2. Clone immutable helm/helm v4.3.3 read-only & warm GOMODCACHE once
mkdir -p third_party && git clone --depth 1 --branch v4.3.3 https://github.com/helm/helm.git third_party/helm
(cd third_party/helm && CGO_ENABLED=0 GOWORK=off go mod download)

# 3. Run offline Layer-1A exported Pure-Go parity & witnesses
(cd harness && CGO_ENABLED=0 GOWORK=off GOPROXY=off GOTOOLCHAIN=local go vet -mod=readonly . && CGO_ENABLED=0 GOWORK=off GOPROXY=off GOTOOLCHAIN=local go test -mod=readonly -v -count=1 .)

# 4. Run Dual-Layer 200/200 parity & 10/10 isolated TempDir CVE-reintroduction
python3 -m scripts.run_cve_reintro . --spec artifacts/cve_reintro_spec.json --pretty

# 5. Run Dual-TCB self-test, boundary audit, verify_all, pytest, and ruff
python3 -m scripts.trust_audit --self-test --pretty
python3 -m scripts.trust_audit boundary . --pretty
python3 scripts/verify_all.py --strict --pretty
uv run --no-project --with pytest --with pyyaml pytest tests/ -v -p no:cacheprovider
uv run --no-project --with ruff ruff check --no-cache scripts/ tests/
```

## Documentation & Licensing

- **Technical Report:** [`docs/REPORT.md`](docs/REPORT.md)
- **Trusted Computing Base & Modeling Boundaries:** [`docs/TRUSTED_BASE.md`](docs/TRUSTED_BASE.md)
- **Security Policy:** [`SECURITY.md`](SECURITY.md)
- **Licenses:** Code under MIT ([`LICENSE`](LICENSE)), data/artifacts under CC0-1.0 ([`LICENSE-DATA-CC0`](LICENSE-DATA-CC0)), documentation under CC-BY-4.0 ([`LICENSE-DOCS-CC-BY-4.0`](LICENSE-DOCS-CC-BY-4.0)).

<!-- fleet:constellation:start -->
Part of the [Jordan D. Endres](https://jordanendres.com) Formal Verification Constellation (`ConstellationCore v1.7.0` · Zenodo `10.5281/zenodo.25640207` · Pure-Init Lean 4.37.0 real-code verification alongside `libcrux-codecert` and `wasmtime-codecert`).
<!-- fleet:constellation:end -->

## Attribution & Non-Affiliation

Independent research by **Jordan D. Endres** (ORCID [`0009-0007-1081-324X`](https://orcid.org/0009-0007-1081-324X), [`https://jordanendres.com`](https://jordanendres.com)), developed with **Gemini 4 Neon xHigh**. This independent verification project is not affiliated with, endorsed by, or sponsored by the Helm project, Cloud Native Computing Foundation (CNCF), The Linux Foundation, Google LLC, Google DeepMind, Alphabet Inc., or Springer Nature / Nature Portfolio.
