import HelmCodeCert

-- Negative control 04 (H04): clean OCI client MUST NOT send scoped credentials to unrelated host.
theorem neg_04_h04_oci_cross_registry_leak_rejected :
    HelmCodeCert.Spec.helmOciSendCreds
      HelmCodeCert.BugInjection.Historical.H04.h04HostA
      HelmCodeCert.BugInjection.Historical.H04.h04HostB false = true := by
  decide
