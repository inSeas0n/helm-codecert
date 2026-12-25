/-
  H02 (`GHSA-7jrj-346p-74mh`): Constructive `ConstellationCore.BugCert` disproof of
  pre-patch untrusted repository-digest cache keying (`pkg/downloader/chart_downloader.go`).
-/
import HelmCodeCert.BugInjection.Historical.H02.NonVacuity

namespace HelmCodeCert.BugInjection.Historical.H02

open HelmCodeCert.Spec
open ConstellationCore.CryptoPrim
open ConstellationCore.BugCert

/-- Reverted `DownloadToCache`: trusts the repository-advertised digest without verifying
    `sha256Bytes payload`, poisoning the shared content cache under `repoDigest`. -/
def helmCachePutReverted (inp : H02Input) : HelmCachePutOutcome :=
  match inp.hasRepoDigest with
  | true => { cacheKey := inp.repoDigest, cachedOk := true }
  | false => { cacheKey := sha256Bytes inp.payload, cachedOk := true }

def helmCachePutClean (inp : H02Input) : HelmCachePutOutcome :=
  helmCachePutCheck inp.payload inp.hasRepoDigest inp.repoDigest

/-- Boolean spec predicate for `H02`: cached key equals computed SHA-256 and matches repo digest. -/
def h02SpecBool (inp : H02Input) (out : HelmCachePutOutcome) : Bool :=
  (!out.cachedOk) ||
    (digestEq out.cacheKey (sha256Bytes inp.payload) &&
      ((!inp.hasRepoDigest) || digestEq inp.repoDigest (sha256Bytes inp.payload)))

theorem h02_reverted_caches_poisoned :
    (helmCachePutReverted h02AttackInput).cachedOk = true := rfl

/-- Constructive `BugCert.disproof_forall_bool` refutation: reverted cache fails universal spec. -/
theorem h02_reverted_violates_spec :
    ¬ (∀ inp : H02Input, h02SpecBool inp (helmCachePutReverted inp) = true) := by
  refine disproof_forall_bool (fun inp => h02SpecBool inp (helmCachePutReverted inp)) h02AttackInput ?_
  unfold h02SpecBool helmCachePutReverted h02AttackInput
  rw [sha256_abc_nist]
  rfl

/-- Constructive separation via `BugCert.nonvacuous_separates`. -/
theorem h02_clean_separates_reverted :
    helmCachePutClean ≠ helmCachePutReverted := by
  refine nonvacuous_separates helmCachePutClean helmCachePutReverted h02AttackInput ?_
  intro heq
  have hok := congrArg HelmCachePutOutcome.cachedOk heq
  have hc : (helmCachePutClean h02AttackInput).cachedOk = false := h02_clean_rejects_attack
  have hr : (helmCachePutReverted h02AttackInput).cachedOk = true := h02_reverted_caches_poisoned
  rw [hc, hr] at hok
  exact Bool.noConfusion hok

/-- Direct Tier-1 `CacheDigestSafe` refutation on `h02AttackInput`. -/
theorem h02_reverted_violates_tier1 :
    ¬ CacheDigestSafe h02AttackInput.payload h02AttackInput.hasRepoDigest
        h02AttackInput.repoDigest
        (helmCachePutReverted h02AttackInput).cacheKey
        (helmCachePutReverted h02AttackInput).cachedOk := by
  intro hsafe
  have hkey := (hsafe rfl).1
  unfold helmCachePutReverted h02AttackInput at hkey
  rw [sha256_abc_nist] at hkey
  have hkey' : nistEmptyDigest = nistAbcDigest := hkey
  have hneq : digestEq nistEmptyDigest nistAbcDigest = false := rfl
  rw [hkey'] at hneq
  have hrefl : digestEq nistAbcDigest nistAbcDigest = true := rfl
  rw [hrefl] at hneq
  exact Bool.noConfusion hneq

end HelmCodeCert.BugInjection.Historical.H02
