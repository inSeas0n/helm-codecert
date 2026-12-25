import HelmCodeCert

-- Negative control 01 (H01): clean plugin installer MUST reject missing `.prov` under `--verify`.
theorem neg_01_h01_unsigned_plugin_rejected :
    HelmCodeCert.Spec.helmPluginInstallOk true false false
      HelmCodeCert.BugInjection.Historical.H01.h01ArchiveBytes
      ConstellationCore.CryptoPrim.nistEmptyDigest = true := by
  decide
