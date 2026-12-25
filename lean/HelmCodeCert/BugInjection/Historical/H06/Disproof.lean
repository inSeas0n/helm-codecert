/-
  H06 (`GHSA-57p9-mwjh-ccg7` + `GHSA-h9jf-x595-f46h`): Constructive `ConstellationCore.BugCert`
  disproofs & operational `obsSys_buggy_refutes_safe` refutation when entry count & depth checks are reverted.
-/
import HelmCodeCert.BugInjection.Historical.H06.NonVacuity

namespace HelmCodeCert.BugInjection.Historical.H06

open HelmCodeCert.Spec
open ConstellationCore.Protocol
open ConstellationCore.BugCert

/-- Reverted loader (`budget.go` `countTarEntry` no-op + `load.go` depth check removed):
    only checks `totalBytes ≤ maxBytes`, ignoring tar entry count and subchart recursion depth. -/
def helmArchiveBudgetReverted (inp : H06Input) : Bool :=
  decide (inp.totalBytes ≤ inp.maxBytes)

def helmArchiveBudgetClean (inp : H06Input) : Bool :=
  helmArchiveBudgetOk inp.entries inp.maxEntries inp.depth inp.maxDepth inp.totalBytes inp.maxBytes

def h06SpecBool (inp : H06Input) (loaded : Bool) : Bool :=
  (!loaded) || helmArchiveBudgetOk inp.entries inp.maxEntries inp.depth inp.maxDepth inp.totalBytes inp.maxBytes

/-- Operational reverted archive step sharing `helmArchiveInit` and `helmArchiveViol`. -/
def helmArchiveRevertedStep (st st' : HelmArchiveCoreState) : Prop :=
  ∃ d sz : Nat,
    st.loadedOk = true ∧
    st'.maxEntries = st.maxEntries ∧
    st'.maxDepth = st.maxDepth ∧
    st'.maxBytes = st.maxBytes ∧
    st'.entries = st.entries + 1 ∧
    st'.depth = d ∧
    st'.totalBytes = st.totalBytes + sz ∧
    st'.loadedOk = decide (st.totalBytes + sz ≤ st.maxBytes)

def helmArchiveRevertedSys (maxEntries maxDepth maxBytes : Nat) : TransSys (ObsState HelmArchiveCoreState) :=
  obsSys (helmArchiveInit maxEntries maxDepth maxBytes) helmArchiveRevertedStep helmArchiveViol

/-- Constructive `BugCert.disproof_forall_bool` refutation (`GHSA-57p9-mwjh-ccg7` entry cap). -/
theorem h06_reverted_violates_spec :
    ¬ (∀ inp : H06Input, h06SpecBool inp (helmArchiveBudgetReverted inp) = true) :=
  disproof_forall_bool (fun inp => h06SpecBool inp (helmArchiveBudgetReverted inp)) h06AttackEntryInput rfl

/-- Constructive `BugCert.disproof_forall_bool` refutation (`GHSA-h9jf-x595-f46h` depth cap). -/
theorem h06_reverted_violates_depth_clause :
    ¬ (∀ inp : H06Input, h06SpecBool inp (helmArchiveBudgetReverted inp) = true) :=
  disproof_forall_bool (fun inp => h06SpecBool inp (helmArchiveBudgetReverted inp)) h06AttackDepthInput rfl

/-- Operational `BugCert.obsSys_buggy_refutes_safe` refutation: depth overflow latches violation. -/
theorem h06_reverted_obsSys_refutes_safe :
    ¬ (∀ st, Reachable (helmArchiveRevertedSys 8 3 4096) st → noViolation st) :=
  obsSys_buggy_refutes_safe
    (s0 := { entries := 0, maxEntries := 8, depth := 0, maxDepth := 3, totalBytes := 0, maxBytes := 4096, loadedOk := true })
    (s1 := { entries := 1, maxEntries := 8, depth := 4, maxDepth := 3, totalBytes := 64, maxBytes := 4096, loadedOk := true })
    ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩
    ⟨4, 64, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩
    rfl

/-- Constructive separation via `BugCert.clean_ne_buggy_of_bool_witness`. -/
theorem h06_clean_separates_reverted :
    helmArchiveBudgetClean ≠ helmArchiveBudgetReverted :=
  (clean_ne_buggy_of_bool_witness helmArchiveBudgetReverted helmArchiveBudgetClean h06AttackEntryInput rfl rfl).symm

end HelmCodeCert.BugInjection.Historical.H06
