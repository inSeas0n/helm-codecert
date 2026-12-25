/-
  H02 (`GHSA-7jrj-346p-74mh`): Non-vacuity proofs for clean `helmCachePutCheck`.
-/
import HelmCodeCert.Proofs.ProvenanceDigestProofs
import HelmCodeCert.BugInjection.Historical.H02.Witness

namespace HelmCodeCert.BugInjection.Historical.H02

open HelmCodeCert.Spec
open HelmCodeCert.Proofs

theorem h02_clean_accepts_benign :
    (helmCachePutCheck h02BenignInput.payload h02BenignInput.hasRepoDigest
      h02BenignInput.repoDigest).cachedOk = true := by
  unfold helmCachePutCheck h02BenignInput
  rw [ConstellationCore.CryptoPrim.sha256_abc_nist]
  rfl

theorem h02_clean_rejects_attack :
    (helmCachePutCheck h02AttackInput.payload h02AttackInput.hasRepoDigest
      h02AttackInput.repoDigest).cachedOk = false := by
  unfold helmCachePutCheck h02AttackInput
  rw [ConstellationCore.CryptoPrim.sha256_abc_nist]
  rfl

theorem h02_clean_satisfies_spec_on_attack :
    CacheDigestSafe h02AttackInput.payload h02AttackInput.hasRepoDigest
      h02AttackInput.repoDigest
      (helmCachePutCheck h02AttackInput.payload h02AttackInput.hasRepoDigest
        h02AttackInput.repoDigest).cacheKey
      (helmCachePutCheck h02AttackInput.payload h02AttackInput.hasRepoDigest
        h02AttackInput.repoDigest).cachedOk :=
  h02_cachePutCheck_sound h02AttackInput.payload h02AttackInput.hasRepoDigest
    h02AttackInput.repoDigest

end HelmCodeCert.BugInjection.Historical.H02
