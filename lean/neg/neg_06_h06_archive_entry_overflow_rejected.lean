import HelmCodeCert

-- Negative control 06 (H06): chart archive loader MUST reject entry count exceeding MaxChartTarEntryCount.
theorem neg_06_h06_archive_entry_overflow_rejected :
    HelmCodeCert.Spec.helmArchiveBudgetOk 50001 50000 0 30 1024 314572800 = true := by
  decide
