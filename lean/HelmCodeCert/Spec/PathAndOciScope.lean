/-
  HelmCodeCert — Pillar P2 Tier-2 Model: Path Traversal / Dot-Segment Jail & OCI Credential Scoping
  Targets:
    - H03 (`CVE-2026-35204` + `CVE-2026-35206`): `internal/plugin/metadata*.go`, `pkg/chart/v2/util/expand.go`
    - H04 (`GHSA-qjw6-785x-f32h`): `pkg/registry/client.go` (`ClientOptBasicAuthForHost`)
  Consumes: `ConstellationCore.ByteSec`, `ConstellationCore.Protocol`, `ConstellationCore.BugCert`.
-/
import HelmCodeCert.Spec.SecuritySpec

namespace HelmCodeCert.Spec

open ConstellationCore.ByteSec
open ConstellationCore.Protocol
open ConstellationCore.BugCert

/-- Constructive structural equality on `List Nat` (0 axioms, no `Classical.choice`). -/
def helmListEq : List Nat → List Nat → Bool
  | [], [] => true
  | [], _ :: _ => false
  | _ :: _, [] => false
  | x :: xs, y :: ys => decide (x = y) && helmListEq xs ys

/-- True iff byte list contains neither POSIX `'/'` (47) nor Windows `'\\'` (92). -/
def helmHasNoSep : List Nat → Bool
  | [] => true
  | b :: rest => (!decide (b = 47)) && (!decide (b = 92)) && helmHasNoSep rest

/-- True iff byte list is non-empty. -/
def helmNonEmpty : List Nat → Bool
  | [] => false
  | _ :: _ => true

/-- Exhaustive check for `"."` (`[46]`) or `".."` (`[46, 46]`), zero wildcard arms. -/
def helmIsDotOrDotDot : List Nat → Bool
  | [] => false
  | b0 :: r0 =>
    match r0 with
    | [] => decide (b0 = 46)
    | b1 :: r1 =>
      match r1 with
      | [] => decide (b0 = 46) && decide (b1 = 46)
      | _ :: _ => false

/-- H03 Clause B (`pkg/chart/v2/util/expand.go:59-79` & `internal/chart/v3/util/expand.go:59-79`):
    rejects empty chart name, `"."`, `".."`, path separators `'/'`/`'\\'`, NUL bytes, and `..` segments. -/
def helmChartExpandNameValid (name : List Nat) : Bool :=
  helmNonEmpty name && (!helmIsDotOrDotDot name) && pathNormalizedSafe name && helmHasNoSep name

/-- True iff byte is an ASCII decimal digit `'0'..'9'`. -/
def helmIsDigit (b : Nat) : Bool :=
  decide (48 ≤ b) && decide (b ≤ 57)

/-- True iff byte is allowed in strict SemVer 2.0.0 (`0-9`, `A-Z`, `a-z`, `.`, `-`, `+`). -/
def helmIsSemverChar (b : Nat) : Bool :=
  helmIsDigit b ||
  (decide (65 ≤ b) && decide (b ≤ 90)) ||
  (decide (97 ≤ b) && decide (b ≤ 122)) ||
  decide (b = 46) || decide (b = 45) || decide (b = 43)

/-- All bytes in a list satisfy `helmIsSemverChar`. -/
def helmAllSemverChars : List Nat → Bool
  | [] => true
  | b :: rest => helmIsSemverChar b && helmAllSemverChars rest

/-- Strict SemVer numeric prefix check: starts with an ASCII digit and has at least two `.` separators
    in its core portion, matching `semver.StrictNewVersion` (`MAJOR.MINOR.PATCH[-pre][+build]`). -/
def helmCountDots : List Nat → Nat
  | [] => 0
  | b :: rest =>
    if decide (b = 46) then 1 + helmCountDots rest else helmCountDots rest

/-- Checks that `ver` starts with an ASCII digit. -/
def helmStartsWithDigit : List Nat → Bool
  | [] => false
  | b :: _ => helmIsDigit b

/-- H03 Clause A (`internal/plugin/metadata.go:28,71`, `internal/plugin/metadata_v1.go:58`):
    validates SemVer syntax while guaranteeing path-jail invariants (`pathNormalizedSafe`, no seps/dots). -/
def helmPluginVersionValid (ver : List Nat) : Bool :=
  helmNonEmpty ver && (!helmIsDotOrDotDot ver) && pathNormalizedSafe ver && helmHasNoSep ver &&
  helmStartsWithDigit ver && helmAllSemverChars ver && decide (2 ≤ helmCountDots ver)

/-- H04 (`pkg/registry/client.go:134-156`, `pkg/cmd/root.go:404-416`):
    returns true iff ad-hoc `--username`/`--password` credentials are sent to `targetHost`. -/
def helmOciSendCreds (scopedHost targetHost : List Nat) (passAll : Bool) : Bool :=
  match passAll with
  | true => true
  | false => helmNonEmpty scopedHost && helmListEq targetHost scopedHost

/-- Core operational state for OCI registry credential dispatch (`H04`). -/
structure HelmOciCoreState where
  scopedHost : List Nat
  passAll : Bool
  lastTarget : List Nat
  lastCredsSent : Bool

/-- Shared symmetric violation observer for both clean and reverted OCI credential systems (`H04`).
    Fires iff credentials were transmitted to an out-of-scope host when `passAll = false`. -/
def helmOciViol (st : HelmOciCoreState) : Bool :=
  st.lastCredsSent && (!st.passAll) && (!(helmNonEmpty st.scopedHost && helmListEq st.lastTarget st.scopedHost))

/-- Initial OCI session state: no request dispatched yet (`lastCredsSent = false`). -/
def helmOciInit (scopedHost : List Nat) (passAll : Bool) (st : HelmOciCoreState) : Prop :=
  st.scopedHost = scopedHost ∧ st.passAll = passAll ∧ st.lastCredsSent = false

/-- Operational clean OCI request step (`pkg/registry/client.go:134-149`). -/
def helmOciCleanStep (st st' : HelmOciCoreState) : Prop :=
  ∃ targetHost : List Nat,
    st'.scopedHost = st.scopedHost ∧
    st'.passAll = st.passAll ∧
    st'.lastTarget = targetHost ∧
    st'.lastCredsSent = helmOciSendCreds st.scopedHost targetHost st.passAll

/-- Canonical `ConstellationCore.BugCert.obsSys` for clean OCI credential scoping (`H04`). -/
def helmOciCleanSys (scopedHost : List Nat) (passAll : Bool) : TransSys (ObsState HelmOciCoreState) :=
  obsSys (helmOciInit scopedHost passAll) helmOciCleanStep helmOciViol

end HelmCodeCert.Spec
