/-
  HelmCodeCert — Complete Public Theorem Axiom Audit (`<= {propext}`, 0 Classical.choice, 0 Quot.sound, 0 sorryAx)
-/
import HelmCodeCert

-- ProvenanceDigestProofs (12 public theorems)
/-- info: 'HelmCodeCert.Proofs.helmDigestEq_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.Proofs.helmDigestEq_sound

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

/-- info: 'HelmCodeCert.Proofs.m01_cacheShouldLookup_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.Proofs.m01_cacheShouldLookup_sound

/-- info: 'HelmCodeCert.Proofs.m01_cacheShouldLookup_rejects_empty' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.Proofs.m01_cacheShouldLookup_rejects_empty

/-- info: 'HelmCodeCert.Proofs.m01_cacheDigestLenValid_rejects_truncated' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.Proofs.m01_cacheDigestLenValid_rejects_truncated

-- PathAndOciScopeProofs (10 public theorems)
/-- info: 'HelmCodeCert.Proofs.helmListEq_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.Proofs.helmListEq_sound

/-- info: 'HelmCodeCert.Proofs.helmListEq_refl' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.Proofs.helmListEq_refl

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

-- DependencyArchiveBudgetProofs (9 public theorems)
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

/-- info: 'HelmCodeCert.Proofs.m02_cumulativeSubchartOk_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.Proofs.m02_cumulativeSubchartOk_sound

/-- info: 'HelmCodeCert.Proofs.m02_cumulativeSubchartOk_rejects_depth2_overflow' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.Proofs.m02_cumulativeSubchartOk_rejects_depth2_overflow

-- SchemaAndHttpBoundsProofs (8 public theorems)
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

-- Compositional (6 public theorems)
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

-- BugInjection Historical (H01-H08)
/-- info: 'HelmCodeCert.BugInjection.Historical.H01.h01_clean_accepts_benign' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.BugInjection.Historical.H01.h01_clean_accepts_benign

/-- info: 'HelmCodeCert.BugInjection.Historical.H01.h01_clean_rejects_attack' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.BugInjection.Historical.H01.h01_clean_rejects_attack

/-- info: 'HelmCodeCert.BugInjection.Historical.H01.h01_clean_satisfies_spec_on_attack' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.BugInjection.Historical.H01.h01_clean_satisfies_spec_on_attack

/-- info: 'HelmCodeCert.BugInjection.Historical.H01.h01_reverted_accepts_attack' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.BugInjection.Historical.H01.h01_reverted_accepts_attack

/-- info: 'HelmCodeCert.BugInjection.Historical.H01.h01_reverted_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.BugInjection.Historical.H01.h01_reverted_violates_spec

/-- info: 'HelmCodeCert.BugInjection.Historical.H01.h01_clean_separates_reverted' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.BugInjection.Historical.H01.h01_clean_separates_reverted

/-- info: 'HelmCodeCert.BugInjection.Historical.H01.h01_reverted_violates_tier1' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.BugInjection.Historical.H01.h01_reverted_violates_tier1

/-- info: 'HelmCodeCert.BugInjection.Historical.H02.h02_clean_accepts_benign' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.BugInjection.Historical.H02.h02_clean_accepts_benign

/-- info: 'HelmCodeCert.BugInjection.Historical.H02.h02_clean_rejects_attack' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.BugInjection.Historical.H02.h02_clean_rejects_attack

/-- info: 'HelmCodeCert.BugInjection.Historical.H02.h02_clean_satisfies_spec_on_attack' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.BugInjection.Historical.H02.h02_clean_satisfies_spec_on_attack

/-- info: 'HelmCodeCert.BugInjection.Historical.H02.h02_reverted_caches_poisoned' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.BugInjection.Historical.H02.h02_reverted_caches_poisoned

/-- info: 'HelmCodeCert.BugInjection.Historical.H02.h02_reverted_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.BugInjection.Historical.H02.h02_reverted_violates_spec

/-- info: 'HelmCodeCert.BugInjection.Historical.H02.h02_clean_separates_reverted' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.BugInjection.Historical.H02.h02_clean_separates_reverted

/-- info: 'HelmCodeCert.BugInjection.Historical.H02.h02_reverted_violates_tier1' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.BugInjection.Historical.H02.h02_reverted_violates_tier1

/-- info: 'HelmCodeCert.BugInjection.Historical.H03.h03_clean_accepts_benign_chart' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.BugInjection.Historical.H03.h03_clean_accepts_benign_chart

/-- info: 'HelmCodeCert.BugInjection.Historical.H03.h03_clean_rejects_dot_chart' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.BugInjection.Historical.H03.h03_clean_rejects_dot_chart

/-- info: 'HelmCodeCert.BugInjection.Historical.H03.h03_clean_accepts_benign_plugin_ver' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.BugInjection.Historical.H03.h03_clean_accepts_benign_plugin_ver

/-- info: 'HelmCodeCert.BugInjection.Historical.H03.h03_clean_rejects_traversal_plugin_ver' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.BugInjection.Historical.H03.h03_clean_rejects_traversal_plugin_ver

/-- info: 'HelmCodeCert.BugInjection.Historical.H03.h03_clean_satisfies_spec_on_dot' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.BugInjection.Historical.H03.h03_clean_satisfies_spec_on_dot

/-- info: 'HelmCodeCert.BugInjection.Historical.H03.h03_reverted_chart_accepts_dot' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.BugInjection.Historical.H03.h03_reverted_chart_accepts_dot

/-- info: 'HelmCodeCert.BugInjection.Historical.H03.h03_reverted_plugin_accepts_traversal' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.BugInjection.Historical.H03.h03_reverted_plugin_accepts_traversal

/-- info: 'HelmCodeCert.BugInjection.Historical.H03.h03_reverted_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.BugInjection.Historical.H03.h03_reverted_violates_spec

/-- info: 'HelmCodeCert.BugInjection.Historical.H03.h03_reverted_plugin_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.BugInjection.Historical.H03.h03_reverted_plugin_violates_spec

/-- info: 'HelmCodeCert.BugInjection.Historical.H03.h03_clean_separates_reverted' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.BugInjection.Historical.H03.h03_clean_separates_reverted

/-- info: 'HelmCodeCert.BugInjection.Historical.H03.h03_reverted_violates_tier1' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.BugInjection.Historical.H03.h03_reverted_violates_tier1

/-- info: 'HelmCodeCert.BugInjection.Historical.H04.h04_clean_sends_to_scoped_host' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.BugInjection.Historical.H04.h04_clean_sends_to_scoped_host

/-- info: 'HelmCodeCert.BugInjection.Historical.H04.h04_clean_blocks_unrelated_host' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.BugInjection.Historical.H04.h04_clean_blocks_unrelated_host

/-- info: 'HelmCodeCert.BugInjection.Historical.H04.h04_clean_satisfies_spec_on_attack' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.BugInjection.Historical.H04.h04_clean_satisfies_spec_on_attack

/-- info: 'HelmCodeCert.BugInjection.Historical.H04.h04_reverted_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.BugInjection.Historical.H04.h04_reverted_violates_spec

/-- info: 'HelmCodeCert.BugInjection.Historical.H04.h04_reverted_obsSys_refutes_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.BugInjection.Historical.H04.h04_reverted_obsSys_refutes_safe

/-- info: 'HelmCodeCert.BugInjection.Historical.H04.h04_clean_separates_reverted' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.BugInjection.Historical.H04.h04_clean_separates_reverted

/-- info: 'HelmCodeCert.BugInjection.Historical.H05.h05_clean_accepts_benign' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.BugInjection.Historical.H05.h05_clean_accepts_benign

/-- info: 'HelmCodeCert.BugInjection.Historical.H05.h05_clean_rejects_attack' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.BugInjection.Historical.H05.h05_clean_rejects_attack

/-- info: 'HelmCodeCert.BugInjection.Historical.H05.h05_clean_satisfies_spec_on_attack' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.BugInjection.Historical.H05.h05_clean_satisfies_spec_on_attack

/-- info: 'HelmCodeCert.BugInjection.Historical.H05.h05_reverted_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.BugInjection.Historical.H05.h05_reverted_violates_spec

/-- info: 'HelmCodeCert.BugInjection.Historical.H05.h05_reverted_obsSys_refutes_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.BugInjection.Historical.H05.h05_reverted_obsSys_refutes_safe

/-- info: 'HelmCodeCert.BugInjection.Historical.H05.h05_clean_separates_reverted' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.BugInjection.Historical.H05.h05_clean_separates_reverted

/-- info: 'HelmCodeCert.BugInjection.Historical.H06.h06_clean_accepts_benign' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.BugInjection.Historical.H06.h06_clean_accepts_benign

/-- info: 'HelmCodeCert.BugInjection.Historical.H06.h06_clean_rejects_entry_overflow' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.BugInjection.Historical.H06.h06_clean_rejects_entry_overflow

/-- info: 'HelmCodeCert.BugInjection.Historical.H06.h06_clean_rejects_depth_overflow' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.BugInjection.Historical.H06.h06_clean_rejects_depth_overflow

/-- info: 'HelmCodeCert.BugInjection.Historical.H06.h06_clean_satisfies_spec_on_entry_attack' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.BugInjection.Historical.H06.h06_clean_satisfies_spec_on_entry_attack

/-- info: 'HelmCodeCert.BugInjection.Historical.H06.h06_reverted_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.BugInjection.Historical.H06.h06_reverted_violates_spec

/-- info: 'HelmCodeCert.BugInjection.Historical.H06.h06_reverted_violates_depth_clause' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.BugInjection.Historical.H06.h06_reverted_violates_depth_clause

/-- info: 'HelmCodeCert.BugInjection.Historical.H06.h06_reverted_obsSys_refutes_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.BugInjection.Historical.H06.h06_reverted_obsSys_refutes_safe

/-- info: 'HelmCodeCert.BugInjection.Historical.H06.h06_clean_separates_reverted' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.BugInjection.Historical.H06.h06_clean_separates_reverted

/-- info: 'HelmCodeCert.BugInjection.Historical.H07.h07_clean_accepts_benign' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.BugInjection.Historical.H07.h07_clean_accepts_benign

/-- info: 'HelmCodeCert.BugInjection.Historical.H07.h07_clean_rejects_http_ssrf' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.BugInjection.Historical.H07.h07_clean_rejects_http_ssrf

/-- info: 'HelmCodeCert.BugInjection.Historical.H07.h07_clean_zero_fetch_on_http_ssrf' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.BugInjection.Historical.H07.h07_clean_zero_fetch_on_http_ssrf

/-- info: 'HelmCodeCert.BugInjection.Historical.H07.h07_clean_satisfies_spec_on_attack' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.BugInjection.Historical.H07.h07_clean_satisfies_spec_on_attack

/-- info: 'HelmCodeCert.BugInjection.Historical.H07.h07_reverted_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.BugInjection.Historical.H07.h07_reverted_violates_spec

/-- info: 'HelmCodeCert.BugInjection.Historical.H07.h07_reverted_violates_file_clause' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.BugInjection.Historical.H07.h07_reverted_violates_file_clause

/-- info: 'HelmCodeCert.BugInjection.Historical.H07.h07_clean_separates_reverted' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.BugInjection.Historical.H07.h07_clean_separates_reverted

/-- info: 'HelmCodeCert.BugInjection.Historical.H08.h08_clean_accepts_benign' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.BugInjection.Historical.H08.h08_clean_accepts_benign

/-- info: 'HelmCodeCert.BugInjection.Historical.H08.h08_clean_rejects_attack' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.BugInjection.Historical.H08.h08_clean_rejects_attack

/-- info: 'HelmCodeCert.BugInjection.Historical.H08.h08_clean_satisfies_spec_on_attack' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.BugInjection.Historical.H08.h08_clean_satisfies_spec_on_attack

/-- info: 'HelmCodeCert.BugInjection.Historical.H08.h08_reverted_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.BugInjection.Historical.H08.h08_reverted_violates_spec

/-- info: 'HelmCodeCert.BugInjection.Historical.H08.h08_clean_separates_reverted' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.BugInjection.Historical.H08.h08_clean_separates_reverted

-- BugInjection Mutants (M01-M02)
/-- info: 'HelmCodeCert.BugInjection.Mutants.M01.m01_clean_allows_32byte_lookup' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.BugInjection.Mutants.M01.m01_clean_allows_32byte_lookup

/-- info: 'HelmCodeCert.BugInjection.Mutants.M01.m01_clean_skips_empty_lookup' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.BugInjection.Mutants.M01.m01_clean_skips_empty_lookup

/-- info: 'HelmCodeCert.BugInjection.Mutants.M01.m01_clean_satisfies_spec_on_empty' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.BugInjection.Mutants.M01.m01_clean_satisfies_spec_on_empty

/-- info: 'HelmCodeCert.BugInjection.Mutants.M01.m01_mutated_allows_empty_lookup' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.BugInjection.Mutants.M01.m01_mutated_allows_empty_lookup

/-- info: 'HelmCodeCert.BugInjection.Mutants.M01.m01_mutated_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.BugInjection.Mutants.M01.m01_mutated_violates_spec

/-- info: 'HelmCodeCert.BugInjection.Mutants.M01.m01_clean_separates_mutated' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.BugInjection.Mutants.M01.m01_clean_separates_mutated

/-- info: 'HelmCodeCert.BugInjection.Mutants.M02.m02_clean_accepts_benign' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.BugInjection.Mutants.M02.m02_clean_accepts_benign

/-- info: 'HelmCodeCert.BugInjection.Mutants.M02.m02_clean_rejects_attack' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.BugInjection.Mutants.M02.m02_clean_rejects_attack

/-- info: 'HelmCodeCert.BugInjection.Mutants.M02.m02_clean_satisfies_spec_on_attack' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.BugInjection.Mutants.M02.m02_clean_satisfies_spec_on_attack

/-- info: 'HelmCodeCert.BugInjection.Mutants.M02.m02_mutated_accepts_attack' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.BugInjection.Mutants.M02.m02_mutated_accepts_attack

/-- info: 'HelmCodeCert.BugInjection.Mutants.M02.m02_mutated_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.BugInjection.Mutants.M02.m02_mutated_violates_spec

/-- info: 'HelmCodeCert.BugInjection.Mutants.M02.m02_clean_separates_mutated' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HelmCodeCert.BugInjection.Mutants.M02.m02_clean_separates_mutated
