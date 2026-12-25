/-
  H06 (`GHSA-57p9-mwjh-ccg7` + `GHSA-h9jf-x595-f46h`): Concrete archive entry & depth witnesses.
-/
import HelmCodeCert.Spec.DependencyArchiveBudget

namespace HelmCodeCert.BugInjection.Historical.H06

open HelmCodeCert.Spec

structure H06Input where
  entries : Nat
  maxEntries : Nat
  depth : Nat
  maxDepth : Nat
  totalBytes : Nat
  maxBytes : Nat

def h06BenignInput : H06Input :=
  { entries := 8, maxEntries := 8, depth := 2, maxDepth := 3, totalBytes := 1024, maxBytes := 4096 }

/-- Adversarial input A (`GHSA-57p9-mwjh-ccg7`): tar entry count exceeds `maxEntries`. -/
def h06AttackEntryInput : H06Input :=
  { entries := 50001, maxEntries := HELM_MAX_CHART_TAR_ENTRY_COUNT,
    depth := 0, maxDepth := HELM_MAX_CHART_DEPENDENCY_DEPTH,
    totalBytes := 1024, maxBytes := HELM_MAX_DECOMPRESSED_CHART_SIZE }

/-- Adversarial input B (`GHSA-h9jf-x595-f46h`): subchart nesting depth exceeds `maxDepth`. -/
def h06AttackDepthInput : H06Input :=
  { entries := 32, maxEntries := HELM_MAX_CHART_TAR_ENTRY_COUNT,
    depth := 31, maxDepth := HELM_MAX_CHART_DEPENDENCY_DEPTH,
    totalBytes := 1024, maxBytes := HELM_MAX_DECOMPRESSED_CHART_SIZE }

end HelmCodeCert.BugInjection.Historical.H06
