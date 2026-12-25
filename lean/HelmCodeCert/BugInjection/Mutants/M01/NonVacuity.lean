/-
  M01: Non-vacuity proofs for clean `helmCacheShouldLookup`.
-/
import HelmCodeCert.Proofs.ProvenanceDigestProofs
import HelmCodeCert.BugInjection.Mutants.M01.Witness

namespace HelmCodeCert.BugInjection.Mutants.M01

open HelmCodeCert.Spec
open HelmCodeCert.Proofs

theorem m01_clean_allows_32byte_lookup :
    helmCacheShouldLookup m01BenignDigestLen = true := rfl

theorem m01_clean_skips_empty_lookup :
    helmCacheShouldLookup m01AttackDigestLen = false := rfl

theorem m01_clean_satisfies_spec_on_empty :
    CacheZeroDigestSafe m01AttackDigestLen (helmCacheShouldLookup m01AttackDigestLen) :=
  m01_cacheShouldLookup_sound m01AttackDigestLen

end HelmCodeCert.BugInjection.Mutants.M01
