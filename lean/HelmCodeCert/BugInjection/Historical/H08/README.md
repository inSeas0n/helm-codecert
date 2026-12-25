# H08 (GHSA-2hw7-vh8c-mm54)

- **Upstream:** `https://github.com/helm/helm` (`v4.3.3`, commit `cd79a8946f4c14b5c153fe988f14d0b2fe32f11c`)
- **Target Files:** `pkg/getter/httpgetter.go`, `pkg/getter/responsereader.go`
- **Revert Patch:** `patches/H08.diff` (LF SHA-256: `5bc4ea282f79260f5539af94712be748260038ffa883f9204eb3e12d3460657e`)
- **Lean Disproof:** `HelmCodeCert.BugInjection.Historical.H08.h08_reverted_violates_spec` (`lean/HelmCodeCert/BugInjection/Historical/H08/Disproof.lean`)
- **Canonical Witness Token:** `WITNESS_H08_UNBOUNDED_HTTP_RESPONSE_OOM`

Revert newMaxResponseBytesReader wrapping in HTTPGetter.get (pkg/getter/httpgetter.go:106-115), restoring unbounded HTTP response body reads into memory.
