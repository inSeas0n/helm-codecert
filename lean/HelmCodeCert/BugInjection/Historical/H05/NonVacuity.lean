/-
  H05 (`GHSA-pc4m-vgvp-h97q`): Non-vacuity proofs for clean `helmDepBuildOk`.
-/
import HelmCodeCert.Proofs.DependencyArchiveBudgetProofs
import HelmCodeCert.BugInjection.Historical.H05.Witness

namespace HelmCodeCert.BugInjection.Historical.H05

open HelmCodeCert.Spec
open HelmCodeCert.Proofs

theorem h05_clean_accepts_benign :
    helmDepBuildOk h05BenignInput.verifyFlag h05BenignInput.provPresent h05BenignInput.sigValid = true := rfl

theorem h05_clean_rejects_attack :
    helmDepBuildOk h05AttackInput.verifyFlag h05AttackInput.provPresent h05AttackInput.sigValid = false := rfl

theorem h05_clean_satisfies_spec_on_attack :
    DepVerifySafe h05AttackInput.verifyFlag h05AttackInput.provPresent h05AttackInput.sigValid
      (helmDepBuildOk h05AttackInput.verifyFlag h05AttackInput.provPresent h05AttackInput.sigValid) :=
  h05_depBuildOk_sound h05AttackInput.verifyFlag h05AttackInput.provPresent h05AttackInput.sigValid

end HelmCodeCert.BugInjection.Historical.H05
