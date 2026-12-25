# Trusted Computing Base & Modeling Boundaries (`HelmCodeCert #97 v1.0.0`)

## 1. Anti-Goodhart Dual-TCB Partition

`HelmCodeCert` enforces the `<= 5.0%` Tier-1 specification budget strictly over **project-owned LOC** (Strata 1–4, excluding vendored `lean/Vendor/ConstellationCoreSingle.lean`), verified by both `scripts/trust_audit.py boundary` and the `anti_goodhart_vendor_excluded` negative unit test in `scripts/trust_audit.py --self-test`.

### 4-Strata Project-Owned Accounting (`Vendor/` Excluded)

| Stratum | Scope | Code LOC | Share of Owned |
|---|---|---:|---:|
| **Stratum 1 (Tier-1 Spec)** | `lean/HelmCodeCert/Spec/SecuritySpec.lean` (0 project imports; transitive closure = `44` LOC) | **44** | **0.6596%** (`<= 5.0%` PASS) |
| **Stratum 2 (Tier-2 Models)** | `ProvenanceDigest.lean` (`32`) + `PathAndOciScope.lean` (`69`) + `DependencyArchiveBudget.lean` (`65`) + `SchemaAndHttpBounds.lean` (`38`) | **204** | 3.0580% |
| **Stratum 3 (Disjoint Proofs)** | `Proofs/*.lean`, `BugInjection/**/*.lean`, `HelmCodeCert.lean`, `Challenge.lean`, `VerifyAxioms.lean`, `EmitGoldenVectors.lean` | **1,911** | 28.6464% |
| **Stratum 4 (Safe Host)** | Pure-Go harness (`1,374` LOC, `0` `"unsafe"`/`"C"`/`//go:linkname`) + Python scripts/tests (`3,138` LOC, `0` `eval`/`exec`/`ctypes`) | **4,512** | 67.6360% |
| **Project-Owned Total** | Exact partition sum (`44 + 204 + 1,911 + 4,512`) | **6,671** | **100.0000%** |

### 5-Strata Full-Repository Accounting (Including Vendored Canon)

| Component | Stripped LOC | Raw Lines | Notes |
|---|---:|---:|---|
| Strata 1–4 (Project-Owned) | 6,671 | — | `0.6596%` Tier-1 normative gate (`<= 5.0%`) |
| **Stratum 5 (Vendored Canon)** | **4,806** | **5,968** | `lean/Vendor/ConstellationCoreSingle.lean` (`v1.7.0`, Zenodo `10.5281/zenodo.25640207`, verbatim SHA-256 pinned) |
| **Full-Repo 5-Strata Total** | **11,477** | — | `0.3834%` Tier-1 informational only |

### Zero-Residual Reconciliation with `rc trust-audit boundary`

`rc trust-audit boundary . --exclude-dir third_party --exclude-dir neg` scans Lean (`46` files, `6,965` LOC) and Python excluding triple-quoted docstrings (`3,104` LOC) for `total_loc = 10,069` (`sorry_count = 0`, `boundary_count = 0`). Reconciling against `scripts/trust_audit.py`:

$`10{,}069\ (\text{rc total\_loc}) + 34\ (\text{non-blank Python docstrings}) + 1{,}374\ (\text{Go safe-host LOC}) = 11{,}477\ (\text{full-repo 5-strata total})`$

Lean LOC delta: **`0`**. Python LOC delta: **`0`**. Total reconciliation residual: **`0`**.

## 2. Safe Host & Kernel Verification Boundaries

- **Pure-Init Lean 4.37.0 & Palomar Replay:** All `114` public project theorems use strictly `<= {propext}` (`113 []` + `1 [propext]`, `0` Mathlib, `0 Classical.choice`, `0 Quot.sound`, `0 sorryAx`, `0 native_decide`). All `61` `Challenge.lean` pins are manifest-locked in `comparator.json` and `comparator/helm-codecert.json`.
- **Pure-Go (`CGO_ENABLED=0`) Harness:** All `5` Go files under `harness/` contain `0` `"unsafe"` imports, `0` `"C"` (cgo) imports, and `0` `//go:linkname` directives (verified by the string-literal-aware Go lexer in `scripts/trust_audit.py`). Ephemeral OpenPGP signing keys for `H01` and `H05` are generated in-memory per test run using pure-Go `github.com/ProtonMail/go-crypto/openpgp` (`0` checked-in private keys).
- **Isolated TempDir Execution:** `third_party/helm` is never mutated (`live_repo_unchanged: true`). All `10` patches (`patches/*.diff`) and `3` `//go:build helm_whitebox` test files execute strictly inside disposable `TemporaryDirectory()` sandboxes with `CGO_ENABLED=0`, `GOWORK=off`, `GOPROXY=off`, `GOTOOLCHAIN=local`, and `-mod=readonly`. White-box tests for `internal/plugin/installer` (`H01`) and `internal/plugin` + `internal/chart/v3/util` (`H03`) execute inside an ephemeral `internal/helmcodecert_wb` package within the TempDir copy so upstream Unix-only test files (`http_installer_test.go` calling `syscall.Umask`) do not block Windows compilation.

## 3. Modeling Boundaries & Explicit Assumptions

1. **H01 (`internal/plugin/installer/installer.go:87-117`, `pkg/cmd/plugin_install.go:85`):** Lean models `--verify` fail-closed acceptance (`provPresent ∧ sigValid ∧ sha256(archive) == provDigest`), treating PGP signature validity (`sigValid`) as an abstract boolean verified live in Go via `provenance.Signatory.Verify` (`openpgp.CheckDetachedSignature`) over ephemeral in-memory keys.
2. **H02 (`pkg/downloader/chart_downloader.go:272-284`):** Lean models full FIPS 180-4 SHA-256 via `ConstellationCore.CryptoPrim.sha256Bytes` and rejects any advertised-digest mismatch before keying `DiskCache`. Live Go parity drives `ChartDownloader.DownloadToCache` against loopback `httptest.NewServer` responses and verifies both error status and on-disk cache key filename.
3. **H03 (`internal/plugin/metadata.go:28,70`, `metadata_v1.go:58`, `pkg/chart/v2/util/expand.go:59-79`, `internal/chart/v3/util/expand.go:59-79`):** Lean models `Chart.yaml` extraction name confinement (`PathJailSafe` via `helmChartExpandNameValid`) and SemVer plugin version path-jail validation (`PathJailSafe` via `helmPluginVersionValid`: non-empty, no `.`/`..`, `ByteSec.pathNormalizedSafe`, no `/` or `\`, ASCII digit prefix + SemVer charset + `>= 2` dots). Full `Masterminds/semver/v3` strict grammar corner cases (e.g., numeric leading zeros in pre-release identifiers) are exercised live in Go across `MetadataV1.Validate()`, `Metadata.Validate()`, `v2util.Expand()`, and `v3util.Expand()`.
4. **H04 (`pkg/registry/client.go:134-156`, `pkg/cmd/root.go:404-416`):** Lean models exact `host:port` equality for `ClientOptBasicAuthForHost` and `ClientOptBasicAuthAllHosts` (`passAll`), abstracting `oras-go` Docker Hub normalization (`docker.io` -> `registry-1.docker.io`) and fallback credentials-store lookups; live Go tests verify isolated `Authorization: Basic` dispatch across three distinct ephemeral loopback `httptest.NewServer` registries.
5. **H05 (`pkg/cmd/dependency_build.go:84-86`, `pkg/downloader/chart_downloader.go:174-205`):** Lean models fail-closed dependency provenance enforcement (`VerifyAlways`) over `helmDepCleanSys`; live Go white-box tests execute `newDependencyBuildCmd` end-to-end with `--skip-refresh --verify --keyring` and explicit loopback proxy isolation (`HTTP_PROXY`/`HTTPS_PROXY` cleared, `NO_PROXY=127.0.0.1,localhost`).
6. **H06 (`pkg/chart/loader/archive/{archive.go:38,50,57, budget.go:49-55}`, `pkg/chart/v2/loader/load.go:92`):** Lean models the exact upstream defaults (`MaxChartTarEntryCount = 50000`, `MaxChartDependencyDepth = 30`, `MaxDecompressedChartSize = 314572800`) and parameterized budgets; live Go parity exercises real gzipped tar archives (`v2loader.LoadArchive`) across exact entry, depth, and byte cliffs while restoring package globals via `t.Cleanup`.
7. **H07 (`pkg/chart/common/util/jsonschema.go:125-171`, `:146-151`):** Lean models case-insensitive `http:`, `https:`, `file:`, and unregistered external scheme denial (`deniedURLLoader` / `SchemeURLLoader` lookup) with zero external fetches, while permitting inline, same-document `#/...`, and `urn:` schemas. Live Go parity and multi-clause CVE-reintro witnesses exercise `ValidateAgainstSingleSchema` against loopback HTTP SSRF (including uppercase `HTTP://`), unregistered `ftp://`, real `file:///` temp files, local `#/$defs/...`, and back-compat unresolved `urn:` refs.
8. **H08 (`pkg/getter/httpgetter.go:106-115`, `responsereader.go:25-70`, `getter.go:215`, `pkg/repo/v1/chartrepo.go:61`):** Lean models exact byte-ceiling acceptance when `maxRespBytes > 0` (`respBytes <= maxRespBytes`) and disabled-cap semantics when `maxRespBytes = 0` (`WithMaxResponseBodySize`), verified live across `0..32768`-byte loopback responses.
9. **M01 & M02 (`chart_downloader.go:244,252-258`, `pkg/chart/v2/loader/load.go:206`):** M01 verifies cache lookup strictly requires a 32-byte digest key (`len(digest) == 32`), blocking all-zero `[32]byte{}` cache collisions on empty repository digests. M02 models 3-level nested subchart cumulative byte budgets (`parent + sub1 + sub2 <= maxBytes`), exercised live via real 3-level nested `.tgz` charts where gzip encapsulation overhead (`~400` B) stays well inside the test margin (`>= 1024` B).
