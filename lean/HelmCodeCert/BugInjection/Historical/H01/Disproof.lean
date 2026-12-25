/-
  H01 (`CVE-2026-35205` / `GHSA-q5jf-9vfq-h4h7`): Constructive `ConstellationCore.BugCert`
  disproof of pre-patch fail-open plugin installation when `.prov` is absent.
-/
import HelmCodeCert.BugInjection.Historical.H01.NonVacuity

namespace HelmCodeCert.BugInjection.Historical.H01

open HelmCodeCert.Spec
open ConstellationCore.CryptoPrim
open ConstellationCore.BugCert

/-- Reverted `InstallWithOptions` (`internal/plugin/installer/installer.go:100`):
    when `provPresent = false` (`len(provData) == 0`), skips signature verification and installs. -/
def helmPluginInstallReverted (inp : H01Input) : Bool :=
  match inp.verifyReq with
  | false => true
  | true =>
    match inp.provPresent with
    | false => true
    | true => inp.sigValid && digestEq (sha256Bytes inp.archiveBytes) inp.provDigest

/-- Clean wrapper on `H01Input`. -/
def helmPluginInstallClean (inp : H01Input) : Bool :=
  helmPluginInstallOk inp.verifyReq inp.provPresent inp.sigValid inp.archiveBytes inp.provDigest

/-- Boolean spec-compliance predicate for `H01` (`ConstellationCore.BugCert` target). -/
def h01SpecBool (inp : H01Input) (installed : Bool) : Bool :=
  (!installed) || (!inp.verifyReq) ||
    (inp.provPresent && inp.sigValid && digestEq (sha256Bytes inp.archiveBytes) inp.provDigest)

theorem h01_reverted_accepts_attack :
    helmPluginInstallReverted h01AttackInput = true := rfl

/-- Constructive `BugCert.disproof_forall_bool` refutation: reverted installer fails universal spec. -/
theorem h01_reverted_violates_spec :
    ¬ (∀ inp : H01Input, h01SpecBool inp (helmPluginInstallReverted inp) = true) :=
  disproof_forall_bool (fun inp => h01SpecBool inp (helmPluginInstallReverted inp)) h01AttackInput rfl

/-- Constructive separation via `BugCert.clean_ne_buggy_of_bool_witness`. -/
theorem h01_clean_separates_reverted :
    helmPluginInstallClean ≠ helmPluginInstallReverted :=
  (clean_ne_buggy_of_bool_witness helmPluginInstallReverted helmPluginInstallClean h01AttackInput rfl rfl).symm

/-- Direct Tier-1 `PluginProvSafe` refutation on `h01AttackInput`. -/
theorem h01_reverted_violates_tier1 :
    ¬ PluginProvSafe h01AttackInput.verifyReq h01AttackInput.provPresent
        h01AttackInput.sigValid h01AttackInput.archiveBytes h01AttackInput.provDigest
        (helmPluginInstallReverted h01AttackInput) := by
  intro hsafe
  have hor := hsafe h01_reverted_accepts_attack
  cases hor with
  | inl hf => exact Bool.noConfusion hf
  | inr hand => exact Bool.noConfusion hand.1

end HelmCodeCert.BugInjection.Historical.H01
