# H04 (GHSA-qjw6-785x-f32h)

- **Upstream:** `https://github.com/helm/helm` (`v4.3.3`, commit `cd79a8946f4c14b5c153fe988f14d0b2fe32f11c`)
- **Target Files:** `pkg/registry/client.go`
- **Revert Patch:** `patches/H04.diff` (LF SHA-256: `6791db308450e69209ce0cf58bc0e3995b56b854fe4cc22d87693fef885390f3`)
- **Lean Disproof:** `HelmCodeCert.BugInjection.Historical.H04.h04_reverted_violates_spec` (`lean/HelmCodeCert/BugInjection/Historical/H04/Disproof.lean`)
- **Canonical Witness Token:** `WITNESS_H04_OCI_CRED_CROSS_REGISTRY_LEAK`

Revert adHocCredentialRegistryScope host-scoping in registry.NewClient (pkg/registry/client.go:134-156), leaking CLI --username/--password basic auth credentials to unrelated dependency OCI registries.
