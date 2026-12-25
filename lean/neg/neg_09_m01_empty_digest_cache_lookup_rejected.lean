import HelmCodeCert

-- Negative control 09 (M01): chart cache lookup MUST reject empty 0-byte digest key.
theorem neg_09_m01_empty_digest_cache_lookup_rejected :
    HelmCodeCert.Spec.helmCacheShouldLookup 0 = true := by
  decide
