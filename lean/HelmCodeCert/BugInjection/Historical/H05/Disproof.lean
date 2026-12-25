/-
  H05 (`GHSA-pc4m-vgvp-h97q`): Constructive `ConstellationCore.BugCert` disproof & operational
  `obsSys_buggy_refutes_safe` refutation of warn-only `VerifyIfPossible` dependency build bypass.
-/
import HelmCodeCert.BugInjection.Historical.H05.NonVacuity

namespace HelmCodeCert.BugInjection.Historical.H05

open HelmCodeCert.Spec
open ConstellationCore.Protocol
open ConstellationCore.BugCert

/-- Reverted `newDependencyBuildCmd` (`pkg/cmd/dependency_build.go:84`): uses `VerifyIfPossible`
    (warn-only on missing `.prov`), allowing build success without provenance. -/
def helmDepBuildReverted (inp : H05Input) : Bool :=
  match inp.verifyFlag with
  | false => true
  | true =>
    match inp.provPresent with
    | false => true
    | true => inp.sigValid

def helmDepBuildClean (inp : H05Input) : Bool :=
  helmDepBuildOk inp.verifyFlag inp.provPresent inp.sigValid

def h05SpecBool (inp : H05Input) (ok : Bool) : Bool :=
  (!ok) || (!inp.verifyFlag) || (inp.provPresent && inp.sigValid)

/-- Operational reverted dependency step sharing `helmDepInit` and `helmDepViol`. -/
def helmDepRevertedStep (st st' : HelmDepCoreState) : Prop :=
  ∃ provPresent sigValid : Bool,
    st'.verifyFlag = st.verifyFlag ∧
    st'.lastProvPresent = provPresent ∧
    st'.lastSigValid = sigValid ∧
    st'.lastDepAccepted = helmDepBuildReverted { verifyFlag := st.verifyFlag, provPresent := provPresent, sigValid := sigValid } ∧
    st'.depsCompleted =
      if helmDepBuildReverted { verifyFlag := st.verifyFlag, provPresent := provPresent, sigValid := sigValid } then
        st.depsCompleted + 1
      else st.depsCompleted

def helmDepRevertedSys (verifyFlag : Bool) : TransSys (ObsState HelmDepCoreState) :=
  obsSys (helmDepInit verifyFlag) helmDepRevertedStep helmDepViol

/-- Constructive `BugCert.disproof_forall_bool` refutation. -/
theorem h05_reverted_violates_spec :
    ¬ (∀ inp : H05Input, h05SpecBool inp (helmDepBuildReverted inp) = true) :=
  disproof_forall_bool (fun inp => h05SpecBool inp (helmDepBuildReverted inp)) h05AttackInput rfl

/-- Operational `BugCert.obsSys_buggy_refutes_safe` refutation: missing `.prov` latches violation. -/
theorem h05_reverted_obsSys_refutes_safe :
    ¬ (∀ st, Reachable (helmDepRevertedSys true) st → noViolation st) :=
  obsSys_buggy_refutes_safe
    (s0 := { verifyFlag := true, depsCompleted := 0, lastProvPresent := false, lastSigValid := false, lastDepAccepted := false })
    (s1 := { verifyFlag := true, depsCompleted := 1, lastProvPresent := false, lastSigValid := false, lastDepAccepted := true })
    ⟨rfl, rfl, rfl⟩
    ⟨false, false, rfl, rfl, rfl, rfl, rfl⟩
    rfl

/-- Constructive separation via `BugCert.clean_ne_buggy_of_bool_witness`. -/
theorem h05_clean_separates_reverted :
    helmDepBuildClean ≠ helmDepBuildReverted :=
  (clean_ne_buggy_of_bool_witness helmDepBuildReverted helmDepBuildClean h05AttackInput rfl rfl).symm

end HelmCodeCert.BugInjection.Historical.H05
