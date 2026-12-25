import HelmCodeCert

-- Negative control 10 (M02): nested subchart loader MUST reject cumulative 3-level byte overflow.
theorem neg_10_m02_subchart_cumulative_overflow_rejected :
    HelmCodeCert.Spec.helmCumulativeSubchartOk 2000 2000 2000 4096 = true := by
  decide
