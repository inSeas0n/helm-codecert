# H03 (CVE-2026-35204)

- **Upstream:** `https://github.com/helm/helm` (`v4.3.3`, commit `cd79a8946f4c14b5c153fe988f14d0b2fe32f11c`)
- **Target Files:** `internal/plugin/metadata.go`, `internal/plugin/metadata_v1.go`, `pkg/chart/v2/util/expand.go`, `internal/chart/v3/util/expand.go`
- **Revert Patch:** `patches/H03.diff` (LF SHA-256: `526034c62d4e9188cf98c1987d71e17beaf7091060545593263e8b913e2542cf`)
- **Lean Disproof:** `HelmCodeCert.BugInjection.Historical.H03.h03_reverted_violates_spec` (`lean/HelmCodeCert/BugInjection/Historical/H03/Disproof.lean`)
- **Canonical Witness Token:** `WITNESS_H03_PATH_TRAVERSAL_OR_DOT_COLLAPSE`

Revert SemVer version traversal guards in internal/plugin/metadata.go:70 and internal/plugin/metadata_v1.go:58 (CVE-2026-35204) and dot-segment extraction root-collapse guards in pkg/chart/v2/util/expand.go:59-79 and internal/chart/v3/util/expand.go:59-79 (CVE-2026-35206).
