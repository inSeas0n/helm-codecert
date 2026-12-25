# H07 (GHSA-93vf-7wpc-3qjq)

- **Upstream:** `https://github.com/helm/helm` (`v4.3.3`, commit `cd79a8946f4c14b5c153fe988f14d0b2fe32f11c`)
- **Target Files:** `pkg/chart/common/util/jsonschema.go`
- **Revert Patch:** `patches/H07.diff` (LF SHA-256: `59c55fc54e658bfc4da1c3e4ecda3bab6405ff08b991cfe3d0bdbef4ad341c2c`)
- **Lean Disproof:** `HelmCodeCert.BugInjection.Historical.H07.h07_reverted_violates_spec` (`lean/HelmCodeCert/BugInjection/Historical/H07/Disproof.lean`)
- **Canonical Witness Token:** `WITNESS_H07_JSONSCHEMA_REF_SSRF`

Revert deniedURLLoader to jsonschema.FileLoader and HTTPURLLoader for file/http/https $ref schemes in ValidateAgainstSingleSchema (pkg/chart/common/util/jsonschema.go:146-151), re-enabling local file reads and remote JSON Schema SSRF fetches.
