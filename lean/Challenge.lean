/-
  HelmCodeCert — Palomar Multi-Kernel Challenge (`comparator.json["challenge_file"]`)
  Mirrors all 61 headline soundness, boundary, operational reachability, compositional,
  Dual-TCB, and BugInjection disproof theorems with strict `#guard_msgs (whitespace := lax)` pins.
-/
import HelmCodeCert

open HelmCodeCert.Spec
open HelmCodeCert.Proofs
open ConstellationCore.CryptoPrim
open ConstellationCore.Protocol
open ConstellationCore.BugCert

-- Headline Soundness, Operational Reachability & Anti-Goodhart Dual-TCB Examples (11 blocks)
example (verifyReq provPresent sigValid : Bool) (archiveBytes : List Nat) (provDigest : Digest256) :
    PluginProvSafe verifyReq provPresent sigValid archiveBytes provDigest
      (helmPluginInstallOk verifyReq provPresent sigValid archiveBytes provDigest) :=
  h01_pluginInstallOk_sound verifyReq provPresent sigValid archiveBytes provDigest

example (payload : List Nat) (hasRepoDigest : Bool) (repoDigest : Digest256) :
    CacheDigestSafe payload hasRepoDigest repoDigest
      (helmCachePutCheck payload hasRepoDigest repoDigest).cacheKey
      (helmCachePutCheck payload hasRepoDigest repoDigest).cachedOk :=
  h02_cachePutCheck_sound payload hasRepoDigest repoDigest

example (name : List Nat) : PathJailSafe name (helmChartExpandNameValid name) :=
  h03_chartExpandNameValid_sound name

example (ver : List Nat) : PathJailSafe ver (helmPluginVersionValid ver) :=
  h03_pluginVersionValid_sound ver

example (scopedHost : List Nat) (passAll : Bool) :
    ∀ st, Reachable (helmOciCleanSys scopedHost passAll) st → noViolation st :=
  h04_ociCleanSys_all_reachable_safe scopedHost passAll

example (verifyFlag : Bool) :
    ∀ st, Reachable (helmDepCleanSys verifyFlag) st → noViolation st :=
  h05_depCleanSys_all_reachable_safe verifyFlag

example (maxEntries maxDepth maxBytes : Nat) :
    ∀ st, Reachable (helmArchiveCleanSys maxEntries maxDepth maxBytes) st → noViolation st :=
  h06_archiveCleanSys_all_reachable_safe maxEntries maxDepth maxBytes

example (refBytes : List Nat) (valuesMatch : Bool) :
    SchemaRefSafe (helmLowerAsciiBytes refBytes)
      (helmEvalSchemaRef refBytes valuesMatch).refFetched
      (helmEvalSchemaRef refBytes valuesMatch).accepted :=
  h07_evalSchemaRef_sound refBytes valuesMatch

example (respBytes maxRespBytes : Nat) :
    HttpRespBoundSafe respBytes maxRespBytes (helmHttpRespAccept respBytes maxRespBytes) :=
  h08_httpRespAccept_sound respBytes maxRespBytes

example (digestLen : Nat) :
    CacheZeroDigestSafe digestLen (helmCacheShouldLookup digestLen) :=
  m01_cacheShouldLookup_sound digestLen

example (parentBytes sub1Bytes sub2Bytes maxBytes : Nat) :
    CumulativeBudgetSafe parentBytes sub1Bytes sub2Bytes maxBytes
      (helmCumulativeSubchartOk parentBytes sub1Bytes sub2Bytes maxBytes) :=
  m02_cumulativeSubchartOk_sound parentBytes sub1Bytes sub2Bytes maxBytes

-- Palomar Axiom Pins (strictly 1:1 with comparator.json["theorem_names"])
/-- info: 'HelmCodeCert.Proofs.h01_pluginInstallOk_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.Proofs.h01_pluginInstallOk_sound

/-- info: 'HelmCodeCert.Proofs.h01_pluginInstallOk_rejects_missing_prov' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.Proofs.h01_pluginInstallOk_rejects_missing_prov

/-- info: 'HelmCodeCert.Proofs.h01_pluginInstallOk_rejects_invalid_sig' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.Proofs.h01_pluginInstallOk_rejects_invalid_sig

/-- info: 'HelmCodeCert.Proofs.h01_pluginInstallOk_rejects_digest_mismatch' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.Proofs.h01_pluginInstallOk_rejects_digest_mismatch

/-- info: 'HelmCodeCert.Proofs.h02_cachePutCheck_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.Proofs.h02_cachePutCheck_sound

/-- info: 'HelmCodeCert.Proofs.h02_cachePutCheck_rejects_mismatch' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.Proofs.h02_cachePutCheck_rejects_mismatch

/-- info: 'HelmCodeCert.Proofs.h02_chartDigestHex_length_64' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.Proofs.h02_chartDigestHex_length_64

/-- info: 'HelmCodeCert.Proofs.h02_chartDigestHex_all_lower_hex' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.Proofs.h02_chartDigestHex_all_lower_hex

/-- info: 'HelmCodeCert.Proofs.h03_chartExpandNameValid_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.Proofs.h03_chartExpandNameValid_sound

/-- info: 'HelmCodeCert.Proofs.h03_pluginVersionValid_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.Proofs.h03_pluginVersionValid_sound

/-- info: 'HelmCodeCert.Proofs.h03_chartExpandNameValid_rejects_dot' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.Proofs.h03_chartExpandNameValid_rejects_dot

/-- info: 'HelmCodeCert.Proofs.h03_chartExpandNameValid_rejects_dotdot' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.Proofs.h03_chartExpandNameValid_rejects_dotdot

/-- info: 'HelmCodeCert.Proofs.h03_pluginVersionValid_rejects_traversal' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.Proofs.h03_pluginVersionValid_rejects_traversal

/-- info: 'HelmCodeCert.Proofs.h04_ociSendCreds_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.Proofs.h04_ociSendCreds_sound

/-- info: 'HelmCodeCert.Proofs.h04_ociSendCreds_blocks_empty_scope' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.Proofs.h04_ociSendCreds_blocks_empty_scope

/-- info: 'HelmCodeCert.Proofs.h04_ociCleanSys_all_reachable_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.Proofs.h04_ociCleanSys_all_reachable_safe

/-- info: 'HelmCodeCert.Proofs.h05_depBuildOk_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.Proofs.h05_depBuildOk_sound

/-- info: 'HelmCodeCert.Proofs.h05_depBuildOk_rejects_missing_prov' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.Proofs.h05_depBuildOk_rejects_missing_prov

/-- info: 'HelmCodeCert.Proofs.h05_depBuildOk_rejects_invalid_sig' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.Proofs.h05_depBuildOk_rejects_invalid_sig

/-- info: 'HelmCodeCert.Proofs.h05_depCleanSys_all_reachable_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.Proofs.h05_depCleanSys_all_reachable_safe

/-- info: 'HelmCodeCert.Proofs.h06_archiveBudgetOk_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.Proofs.h06_archiveBudgetOk_sound

/-- info: 'HelmCodeCert.Proofs.h06_archiveCleanSys_all_reachable_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.Proofs.h06_archiveCleanSys_all_reachable_safe

/-- info: 'HelmCodeCert.Proofs.h06_archiveBudget_exact_upstream_cliffs' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.Proofs.h06_archiveBudget_exact_upstream_cliffs

/-- info: 'HelmCodeCert.Proofs.h07_evalSchemaRef_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.Proofs.h07_evalSchemaRef_sound

/-- info: 'HelmCodeCert.Proofs.h07_evalSchemaRef_blocks_http_ssrf' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.Proofs.h07_evalSchemaRef_blocks_http_ssrf

/-- info: 'HelmCodeCert.Proofs.h07_evalSchemaRef_blocks_https_ssrf' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.Proofs.h07_evalSchemaRef_blocks_https_ssrf

/-- info: 'HelmCodeCert.Proofs.h07_evalSchemaRef_blocks_file_read' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.Proofs.h07_evalSchemaRef_blocks_file_read

/-- info: 'HelmCodeCert.Proofs.h07_evalSchemaRef_blocks_upper_http_ssrf' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.Proofs.h07_evalSchemaRef_blocks_upper_http_ssrf

/-- info: 'HelmCodeCert.Proofs.h07_evalSchemaRef_blocks_unknown_scheme' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.Proofs.h07_evalSchemaRef_blocks_unknown_scheme

/-- info: 'HelmCodeCert.Proofs.h08_httpRespAccept_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.Proofs.h08_httpRespAccept_sound

/-- info: 'HelmCodeCert.Proofs.h08_httpRespAccept_exact_upstream_cliffs' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.Proofs.h08_httpRespAccept_exact_upstream_cliffs

/-- info: 'HelmCodeCert.Proofs.m01_cacheShouldLookup_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.Proofs.m01_cacheShouldLookup_sound

/-- info: 'HelmCodeCert.Proofs.m01_cacheShouldLookup_rejects_empty' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.Proofs.m01_cacheShouldLookup_rejects_empty

/-- info: 'HelmCodeCert.Proofs.m01_cacheDigestLenValid_rejects_truncated' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.Proofs.m01_cacheDigestLenValid_rejects_truncated

/-- info: 'HelmCodeCert.Proofs.m02_cumulativeSubchartOk_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.Proofs.m02_cumulativeSubchartOk_sound

/-- info: 'HelmCodeCert.Proofs.m02_cumulativeSubchartOk_rejects_depth2_overflow' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.Proofs.m02_cumulativeSubchartOk_rejects_depth2_overflow

/-- info: 'HelmCodeCert.Proofs.hm09_helm_v433_master_security_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.Proofs.hm09_helm_v433_master_security_safe

/-- info: 'HelmCodeCert.Proofs.hm09_certComb_slots_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.Proofs.hm09_certComb_slots_sound

/-- info: 'HelmCodeCert.Proofs.hm10_anti_goodhart_dual_tcb_dominance' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.Proofs.hm10_anti_goodhart_dual_tcb_dominance

/-- info: 'HelmCodeCert.Proofs.hm10_anti_goodhart_v170_vendor_5968' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.Proofs.hm10_anti_goodhart_v170_vendor_5968

/-- info: 'HelmCodeCert.Proofs.hm10_anti_goodhart_gaming_detected' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.Proofs.hm10_anti_goodhart_gaming_detected

/-- info: 'HelmCodeCert.Proofs.helm_witness_tags_pairwise_distinct' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.Proofs.helm_witness_tags_pairwise_distinct

-- BugInjection Disproof Pins (19 constructive ConstellationCore.BugCert refutations across H01-H08, M01-M02)
/-- info: 'HelmCodeCert.BugInjection.Historical.H01.h01_reverted_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.BugInjection.Historical.H01.h01_reverted_violates_spec

/-- info: 'HelmCodeCert.BugInjection.Historical.H01.h01_reverted_violates_tier1' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.BugInjection.Historical.H01.h01_reverted_violates_tier1

/-- info: 'HelmCodeCert.BugInjection.Historical.H02.h02_reverted_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.BugInjection.Historical.H02.h02_reverted_violates_spec

/-- info: 'HelmCodeCert.BugInjection.Historical.H02.h02_reverted_violates_tier1' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.BugInjection.Historical.H02.h02_reverted_violates_tier1

/-- info: 'HelmCodeCert.BugInjection.Historical.H03.h03_reverted_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.BugInjection.Historical.H03.h03_reverted_violates_spec

/-- info: 'HelmCodeCert.BugInjection.Historical.H03.h03_reverted_plugin_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.BugInjection.Historical.H03.h03_reverted_plugin_violates_spec

/-- info: 'HelmCodeCert.BugInjection.Historical.H03.h03_reverted_violates_tier1' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.BugInjection.Historical.H03.h03_reverted_violates_tier1

/-- info: 'HelmCodeCert.BugInjection.Historical.H04.h04_reverted_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.BugInjection.Historical.H04.h04_reverted_violates_spec

/-- info: 'HelmCodeCert.BugInjection.Historical.H04.h04_reverted_obsSys_refutes_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.BugInjection.Historical.H04.h04_reverted_obsSys_refutes_safe

/-- info: 'HelmCodeCert.BugInjection.Historical.H05.h05_reverted_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.BugInjection.Historical.H05.h05_reverted_violates_spec

/-- info: 'HelmCodeCert.BugInjection.Historical.H05.h05_reverted_obsSys_refutes_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.BugInjection.Historical.H05.h05_reverted_obsSys_refutes_safe

/-- info: 'HelmCodeCert.BugInjection.Historical.H06.h06_reverted_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.BugInjection.Historical.H06.h06_reverted_violates_spec

/-- info: 'HelmCodeCert.BugInjection.Historical.H06.h06_reverted_violates_depth_clause' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.BugInjection.Historical.H06.h06_reverted_violates_depth_clause

/-- info: 'HelmCodeCert.BugInjection.Historical.H06.h06_reverted_obsSys_refutes_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.BugInjection.Historical.H06.h06_reverted_obsSys_refutes_safe

/-- info: 'HelmCodeCert.BugInjection.Historical.H07.h07_reverted_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.BugInjection.Historical.H07.h07_reverted_violates_spec

/-- info: 'HelmCodeCert.BugInjection.Historical.H07.h07_reverted_violates_file_clause' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.BugInjection.Historical.H07.h07_reverted_violates_file_clause

/-- info: 'HelmCodeCert.BugInjection.Historical.H08.h08_reverted_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.BugInjection.Historical.H08.h08_reverted_violates_spec

/-- info: 'HelmCodeCert.BugInjection.Mutants.M01.m01_mutated_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.BugInjection.Mutants.M01.m01_mutated_violates_spec

/-- info: 'HelmCodeCert.BugInjection.Mutants.M02.m02_mutated_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.BugInjection.Mutants.M02.m02_mutated_violates_spec
