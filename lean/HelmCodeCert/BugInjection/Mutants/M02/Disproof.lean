/-
  M02: Constructive `ConstellationCore.BugCert` disproof of mutant resetting the shared
  `BudgetedReader` when unpacking nested subcharts at `depth >= 2` (`pkg/chart/v2/loader/load.go:206`).
-/
import HelmCodeCert.BugInjection.Mutants.M02.NonVacuity

namespace HelmCodeCert.BugInjection.Mutants.M02

open HelmCodeCert.Spec
open ConstellationCore.BugCert

/-- Mutated subchart loader: resets budget at `depth >= 2`, checking `parent + sub1 ≤ max`
    and `sub2 ≤ max` independently rather than `parent + sub1 + sub2 ≤ max`. -/
def helmCumulativeSubchartMutated (inp : M02Input) : Bool :=
  decide (inp.parentBytes ≤ inp.maxBytes) &&
  decide (inp.parentBytes + inp.sub1Bytes ≤ inp.maxBytes) &&
  decide (inp.sub2Bytes ≤ inp.maxBytes)

def helmCumulativeSubchartClean (inp : M02Input) : Bool :=
  helmCumulativeSubchartOk inp.parentBytes inp.sub1Bytes inp.sub2Bytes inp.maxBytes

def m02SpecBool (inp : M02Input) (loaded : Bool) : Bool :=
  (!loaded) || decide (inp.parentBytes + inp.sub1Bytes + inp.sub2Bytes ≤ inp.maxBytes)

theorem m02_mutated_accepts_attack :
    helmCumulativeSubchartMutated m02AttackInput = true := rfl

/-- Constructive `BugCert.disproof_forall_bool` refutation. -/
theorem m02_mutated_violates_spec :
    ¬ (∀ inp : M02Input, m02SpecBool inp (helmCumulativeSubchartMutated inp) = true) :=
  disproof_forall_bool (fun inp => m02SpecBool inp (helmCumulativeSubchartMutated inp)) m02AttackInput rfl

/-- Constructive separation via `BugCert.clean_ne_buggy_of_bool_witness`. -/
theorem m02_clean_separates_mutated :
    helmCumulativeSubchartClean ≠ helmCumulativeSubchartMutated :=
  (clean_ne_buggy_of_bool_witness helmCumulativeSubchartMutated helmCumulativeSubchartClean m02AttackInput rfl rfl).symm

end HelmCodeCert.BugInjection.Mutants.M02
