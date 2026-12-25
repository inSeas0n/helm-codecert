/-
  H04 (`GHSA-qjw6-785x-f32h`): Concrete OCI credential host-scoping witnesses.
-/
import HelmCodeCert.Spec.PathAndOciScope

namespace HelmCodeCert.BugInjection.Historical.H04

/-- Authorized scoped registry host `"reg-a.local:5000"`. -/
def h04HostA : List Nat := [114, 101, 103, 45, 97, 46, 108, 111, 99, 97, 108, 58, 53, 48, 48, 48]

/-- Unrelated dependency registry host `"reg-b.local:5000"`. -/
def h04HostB : List Nat := [114, 101, 103, 45, 98, 46, 108, 111, 99, 97, 108, 58, 53, 48, 48, 48]

structure H04Input where
  scopedHost : List Nat
  targetHost : List Nat
  passAll : Bool

def h04BenignInput : H04Input :=
  { scopedHost := h04HostA, targetHost := h04HostA, passAll := false }

def h04AttackInput : H04Input :=
  { scopedHost := h04HostA, targetHost := h04HostB, passAll := false }

end HelmCodeCert.BugInjection.Historical.H04
