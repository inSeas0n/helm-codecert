/-
  HelmCodeCert — Pillar P3 Tier-2 Model: Dependency Build Verify & Chart Archive Budgets
  Targets:
    - H05 (`GHSA-pc4m-vgvp-h97q`): `pkg/cmd/dependency_build.go`, `pkg/downloader/chart_downloader.go`
    - H06 (`GHSA-57p9-mwjh-ccg7` + `GHSA-h9jf-x595-f46h`): `pkg/chart/loader/archive/{archive,budget}.go`, `pkg/chart/v2/loader/load.go`
    - M02 (Structural Mutant): cumulative subchart decompressed byte budget across depths >= 2
  Consumes: `ConstellationCore.Protocol`, `ConstellationCore.BugCert`.
-/
import HelmCodeCert.Spec.SecuritySpec

namespace HelmCodeCert.Spec

open ConstellationCore.Protocol
open ConstellationCore.BugCert

/-- Exact upstream default `archive.MaxDecompressedChartSize` (`pkg/chart/loader/archive/archive.go:38`): 300 MiB. -/
def HELM_MAX_DECOMPRESSED_CHART_SIZE : Nat := 314572800

/-- Exact upstream default `archive.MaxChartDependencyDepth` (`pkg/chart/loader/archive/archive.go:50`): 30. -/
def HELM_MAX_CHART_DEPENDENCY_DEPTH : Nat := 30

/-- Exact upstream default `archive.MaxChartTarEntryCount` (`pkg/chart/loader/archive/archive.go:57`): 50,000. -/
def HELM_MAX_CHART_TAR_ENTRY_COUNT : Nat := 50000

/-- H05 (`pkg/cmd/dependency_build.go:84-86`, `pkg/downloader/chart_downloader.go:174-205`):
    `helm dependency build --verify` sets `VerifyAlways` and fails closed when `.prov` is absent or invalid. -/
def helmDepBuildOk (verifyFlag provPresent sigValid : Bool) : Bool :=
  match verifyFlag with
  | false => true
  | true => provPresent && sigValid

/-- Core operational state for `helm dependency build` provenance verification (`H05`). -/
structure HelmDepCoreState where
  verifyFlag : Bool
  depsCompleted : Nat
  lastProvPresent : Bool
  lastSigValid : Bool
  lastDepAccepted : Bool

/-- Shared symmetric violation observer for clean and reverted dependency build systems (`H05`). -/
def helmDepViol (st : HelmDepCoreState) : Bool :=
  st.lastDepAccepted && st.verifyFlag && (!(st.lastProvPresent && st.lastSigValid))

/-- Initial dependency build state before downloading dependencies. -/
def helmDepInit (verifyFlag : Bool) (st : HelmDepCoreState) : Prop :=
  st.verifyFlag = verifyFlag ∧ st.depsCompleted = 0 ∧ st.lastDepAccepted = false

/-- Operational clean dependency download & verification step (`pkg/downloader/manager.go:298-326`). -/
def helmDepCleanStep (st st' : HelmDepCoreState) : Prop :=
  ∃ provPresent sigValid : Bool,
    st'.verifyFlag = st.verifyFlag ∧
    st'.lastProvPresent = provPresent ∧
    st'.lastSigValid = sigValid ∧
    st'.lastDepAccepted = helmDepBuildOk st.verifyFlag provPresent sigValid ∧
    st'.depsCompleted =
      if helmDepBuildOk st.verifyFlag provPresent sigValid then st.depsCompleted + 1 else st.depsCompleted

/-- Canonical `ConstellationCore.BugCert.obsSys` for clean dependency build verification (`H05`). -/
def helmDepCleanSys (verifyFlag : Bool) : TransSys (ObsState HelmDepCoreState) :=
  obsSys (helmDepInit verifyFlag) helmDepCleanStep helmDepViol

/-- H06 (`pkg/chart/loader/archive/budget.go:49-55`, `pkg/chart/v2/loader/load.go:92`):
    enforces tar entry cap, subchart recursion depth ceiling, and cumulative decompressed byte cap. -/
def helmArchiveBudgetOk (entries maxEntries depth maxDepth totalBytes maxBytes : Nat) : Bool :=
  decide (entries ≤ maxEntries) && decide (depth ≤ maxDepth) && decide (totalBytes ≤ maxBytes)

/-- Core operational state for incremental archive & subchart loading (`H06`). -/
structure HelmArchiveCoreState where
  entries : Nat
  maxEntries : Nat
  depth : Nat
  maxDepth : Nat
  totalBytes : Nat
  maxBytes : Nat
  loadedOk : Bool

/-- Shared symmetric violation observer for clean and reverted archive loader systems (`H06`). -/
def helmArchiveViol (st : HelmArchiveCoreState) : Bool :=
  st.loadedOk && (!helmArchiveBudgetOk st.entries st.maxEntries st.depth st.maxDepth st.totalBytes st.maxBytes)

/-- Initial archive loader state before reading tar entries. -/
def helmArchiveInit (maxEntries maxDepth maxBytes : Nat) (st : HelmArchiveCoreState) : Prop :=
  st.entries = 0 ∧ st.maxEntries = maxEntries ∧
  st.depth = 0 ∧ st.maxDepth = maxDepth ∧
  st.totalBytes = 0 ∧ st.maxBytes = maxBytes ∧
  st.loadedOk = true

/-- Operational clean archive step: adds one entry (with payload `sz` and target nesting `d`)
    only when all three shared ceilings remain satisfied. -/
def helmArchiveCleanStep (st st' : HelmArchiveCoreState) : Prop :=
  ∃ d sz : Nat,
    st.loadedOk = true ∧
    st'.maxEntries = st.maxEntries ∧
    st'.maxDepth = st.maxDepth ∧
    st'.maxBytes = st.maxBytes ∧
    st'.entries = st.entries + 1 ∧
    st'.depth = d ∧
    st'.totalBytes = st.totalBytes + sz ∧
    st'.loadedOk = helmArchiveBudgetOk (st.entries + 1) st.maxEntries d st.maxDepth (st.totalBytes + sz) st.maxBytes

/-- Canonical `ConstellationCore.BugCert.obsSys` for clean archive loading (`H06`). -/
def helmArchiveCleanSys (maxEntries maxDepth maxBytes : Nat) : TransSys (ObsState HelmArchiveCoreState) :=
  obsSys (helmArchiveInit maxEntries maxDepth maxBytes) helmArchiveCleanStep helmArchiveViol

/-- M02 (`pkg/chart/v2/loader/load.go:206`, `pkg/chart/loader/archive/budget.go`):
    cumulative byte budget threaded across root chart (`depth=0`), subchart (`depth=1`), and nested subchart (`depth=2`). -/
def helmCumulativeSubchartOk (parentBytes sub1Bytes sub2Bytes maxBytes : Nat) : Bool :=
  decide (parentBytes ≤ maxBytes) &&
  decide (parentBytes + sub1Bytes ≤ maxBytes) &&
  decide (parentBytes + sub1Bytes + sub2Bytes ≤ maxBytes)

end HelmCodeCert.Spec
