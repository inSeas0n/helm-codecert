/-
  M02: Non-vacuity proofs for clean `helmCumulativeSubchartOk`.
-/
import HelmCodeCert.Proofs.DependencyArchiveBudgetProofs
import HelmCodeCert.BugInjection.Mutants.M02.Witness

namespace HelmCodeCert.BugInjection.Mutants.M02

open HelmCodeCert.Spec
open HelmCodeCert.Proofs

theorem m02_clean_accepts_benign :
    helmCumulativeSubchartOk m02BenignInput.parentBytes m02BenignInput.sub1Bytes
      m02BenignInput.sub2Bytes m02BenignInput.maxBytes = true := rfl

theorem m02_clean_rejects_attack :
    helmCumulativeSubchartOk m02AttackInput.parentBytes m02AttackInput.sub1Bytes
      m02AttackInput.sub2Bytes m02AttackInput.maxBytes = false := rfl

theorem m02_clean_satisfies_spec_on_attack :
    CumulativeBudgetSafe m02AttackInput.parentBytes m02AttackInput.sub1Bytes
      m02AttackInput.sub2Bytes m02AttackInput.maxBytes
      (helmCumulativeSubchartOk m02AttackInput.parentBytes m02AttackInput.sub1Bytes
        m02AttackInput.sub2Bytes m02AttackInput.maxBytes) :=
  m02_cumulativeSubchartOk_sound m02AttackInput.parentBytes m02AttackInput.sub1Bytes
    m02AttackInput.sub2Bytes m02AttackInput.maxBytes

end HelmCodeCert.BugInjection.Mutants.M02
