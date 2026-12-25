/-
  H04 (`GHSA-qjw6-785x-f32h`): Constructive `ConstellationCore.BugCert` disproof & operational
  `obsSys_buggy_refutes_safe` refutation of unscoped OCI CLI credential transmission.
-/
import HelmCodeCert.BugInjection.Historical.H04.NonVacuity

namespace HelmCodeCert.BugInjection.Historical.H04

open HelmCodeCert.Spec
open ConstellationCore.Protocol
open ConstellationCore.BugCert

/-- Reverted `NewClient` (`pkg/registry/client.go:134`): ignores `adHocCredentialRegistryScope`,
    transmitting CLI username/password to every registry host contacted. -/
def helmOciSendCredsReverted (_inp : H04Input) : Bool := true

def helmOciSendCredsClean (inp : H04Input) : Bool :=
  helmOciSendCreds inp.scopedHost inp.targetHost inp.passAll

def h04SpecBool (inp : H04Input) (sent : Bool) : Bool :=
  (!sent) || inp.passAll || (helmNonEmpty inp.scopedHost && helmListEq inp.targetHost inp.scopedHost)

/-- Operational reverted OCI step sharing the exact same `helmOciInit` and `helmOciViol` observer. -/
def helmOciRevertedStep (st st' : HelmOciCoreState) : Prop :=
  ∃ targetHost : List Nat,
    st'.scopedHost = st.scopedHost ∧
    st'.passAll = st.passAll ∧
    st'.lastTarget = targetHost ∧
    st'.lastCredsSent = true

def helmOciRevertedSys (scopedHost : List Nat) (passAll : Bool) : TransSys (ObsState HelmOciCoreState) :=
  obsSys (helmOciInit scopedHost passAll) helmOciRevertedStep helmOciViol

/-- Constructive `BugCert.disproof_forall_bool` refutation. -/
theorem h04_reverted_violates_spec :
    ¬ (∀ inp : H04Input, h04SpecBool inp (helmOciSendCredsReverted inp) = true) :=
  disproof_forall_bool (fun inp => h04SpecBool inp (helmOciSendCredsReverted inp)) h04AttackInput rfl

/-- Operational `BugCert.obsSys_buggy_refutes_safe` refutation: reverted system reaches credential leak. -/
theorem h04_reverted_obsSys_refutes_safe :
    ¬ (∀ st, Reachable (helmOciRevertedSys h04HostA false) st → noViolation st) :=
  obsSys_buggy_refutes_safe
    (s0 := { scopedHost := h04HostA, passAll := false, lastTarget := [], lastCredsSent := false })
    (s1 := { scopedHost := h04HostA, passAll := false, lastTarget := h04HostB, lastCredsSent := true })
    ⟨rfl, rfl, rfl⟩
    ⟨h04HostB, rfl, rfl, rfl, rfl⟩
    rfl

/-- Constructive separation via `BugCert.clean_ne_buggy_of_bool_witness`. -/
theorem h04_clean_separates_reverted :
    helmOciSendCredsClean ≠ helmOciSendCredsReverted :=
  (clean_ne_buggy_of_bool_witness helmOciSendCredsReverted helmOciSendCredsClean h04AttackInput rfl rfl).symm

end HelmCodeCert.BugInjection.Historical.H04
