/-
  M01: Constructive `ConstellationCore.BugCert` disproof of mutant allowing empty digest
  (`len(digest) >= 0`) to query `c.Cache.Get([32]byte{}, CacheChart)` in `chart_downloader.go`.
-/
import HelmCodeCert.BugInjection.Mutants.M01.NonVacuity

namespace HelmCodeCert.BugInjection.Mutants.M01

open HelmCodeCert.Spec
open ConstellationCore.BugCert

/-- Mutated cache lookup gate: allows empty (`len = 0`) or 32-byte digests to hit `c.Cache.Get`. -/
def helmCacheShouldLookupMutated (digestLen : Nat) : Bool :=
  decide (digestLen = 0) || decide (digestLen = 32)

def m01SpecBool (digestLen : Nat) (lookupUsed : Bool) : Bool :=
  (!lookupUsed) || decide (digestLen = 32)

theorem m01_mutated_allows_empty_lookup :
    helmCacheShouldLookupMutated m01AttackDigestLen = true := rfl

/-- Constructive `BugCert.disproof_forall_bool` refutation. -/
theorem m01_mutated_violates_spec :
    ¬ (∀ dlen : Nat, m01SpecBool dlen (helmCacheShouldLookupMutated dlen) = true) :=
  disproof_forall_bool (fun d => m01SpecBool d (helmCacheShouldLookupMutated d)) m01AttackDigestLen rfl

/-- Constructive separation via `BugCert.clean_ne_buggy_of_bool_witness`. -/
theorem m01_clean_separates_mutated :
    helmCacheShouldLookup ≠ helmCacheShouldLookupMutated :=
  (clean_ne_buggy_of_bool_witness helmCacheShouldLookupMutated helmCacheShouldLookup m01AttackDigestLen rfl rfl).symm

end HelmCodeCert.BugInjection.Mutants.M01
