/-
  H06 (`GHSA-57p9-mwjh-ccg7` + `GHSA-h9jf-x595-f46h`): Non-vacuity proofs for clean archive budgets.
-/
import HelmCodeCert.Proofs.DependencyArchiveBudgetProofs
import HelmCodeCert.BugInjection.Historical.H06.Witness

namespace HelmCodeCert.BugInjection.Historical.H06

open HelmCodeCert.Spec
open HelmCodeCert.Proofs

theorem h06_clean_accepts_benign :
    helmArchiveBudgetOk h06BenignInput.entries h06BenignInput.maxEntries
      h06BenignInput.depth h06BenignInput.maxDepth
      h06BenignInput.totalBytes h06BenignInput.maxBytes = true := rfl

theorem h06_clean_rejects_entry_overflow :
    helmArchiveBudgetOk h06AttackEntryInput.entries h06AttackEntryInput.maxEntries
      h06AttackEntryInput.depth h06AttackEntryInput.maxDepth
      h06AttackEntryInput.totalBytes h06AttackEntryInput.maxBytes = false := rfl

theorem h06_clean_rejects_depth_overflow :
    helmArchiveBudgetOk h06AttackDepthInput.entries h06AttackDepthInput.maxEntries
      h06AttackDepthInput.depth h06AttackDepthInput.maxDepth
      h06AttackDepthInput.totalBytes h06AttackDepthInput.maxBytes = false := rfl

theorem h06_clean_satisfies_spec_on_entry_attack :
    ArchiveBudgetSafe h06AttackEntryInput.entries h06AttackEntryInput.maxEntries
      h06AttackEntryInput.depth h06AttackEntryInput.maxDepth
      h06AttackEntryInput.totalBytes h06AttackEntryInput.maxBytes
      (helmArchiveBudgetOk h06AttackEntryInput.entries h06AttackEntryInput.maxEntries
        h06AttackEntryInput.depth h06AttackEntryInput.maxDepth
        h06AttackEntryInput.totalBytes h06AttackEntryInput.maxBytes) :=
  h06_archiveBudgetOk_sound h06AttackEntryInput.entries h06AttackEntryInput.maxEntries
    h06AttackEntryInput.depth h06AttackEntryInput.maxDepth
    h06AttackEntryInput.totalBytes h06AttackEntryInput.maxBytes

end HelmCodeCert.BugInjection.Historical.H06
