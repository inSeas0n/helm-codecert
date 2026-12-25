/-
  H05 (`GHSA-pc4m-vgvp-h97q`): Concrete `helm dependency build --verify` witnesses.
-/
import HelmCodeCert.Spec.DependencyArchiveBudget

namespace HelmCodeCert.BugInjection.Historical.H05

structure H05Input where
  verifyFlag : Bool
  provPresent : Bool
  sigValid : Bool

def h05BenignInput : H05Input :=
  { verifyFlag := true, provPresent := true, sigValid := true }

/-- Adversarial input: `--verify` set while dependency `.prov` is absent. -/
def h05AttackInput : H05Input :=
  { verifyFlag := true, provPresent := false, sigValid := false }

end HelmCodeCert.BugInjection.Historical.H05
