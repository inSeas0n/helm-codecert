/-
  M02 (Structural Mutant): Concrete multi-level subchart cumulative byte-budget witnesses.
-/
import HelmCodeCert.Spec.DependencyArchiveBudget

namespace HelmCodeCert.BugInjection.Mutants.M02

structure M02Input where
  parentBytes : Nat
  sub1Bytes : Nat
  sub2Bytes : Nat
  maxBytes : Nat

/-- Benign 3-level chart: `1000 + 1000 + 1000 = 3000 ≤ 4096`. -/
def m02BenignInput : M02Input :=
  { parentBytes := 1000, sub1Bytes := 1000, sub2Bytes := 1000, maxBytes := 4096 }

/-- Adversarial 3-level chart: each level `2000 ≤ 4096`, yet cumulative `6000 > 4096`. -/
def m02AttackInput : M02Input :=
  { parentBytes := 2000, sub1Bytes := 2000, sub2Bytes := 2000, maxBytes := 4096 }

end HelmCodeCert.BugInjection.Mutants.M02
