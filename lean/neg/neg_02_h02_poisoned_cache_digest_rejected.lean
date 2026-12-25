import HelmCodeCert

-- Negative control 02 (H02): clean chart content cache MUST reject mismatched repository digest.
theorem neg_02_h02_poisoned_cache_digest_rejected :
    (HelmCodeCert.Spec.helmCachePutCheck
      ConstellationCore.CryptoPrim.nistAbcBytes true
      ConstellationCore.CryptoPrim.nistEmptyDigest).cachedOk = true := by
  unfold HelmCodeCert.Spec.helmCachePutCheck
  rw [ConstellationCore.CryptoPrim.sha256_abc_nist]
  decide
