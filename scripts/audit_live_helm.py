#!/usr/bin/env python3
"""Offline read-only verification that all 8 targeted helm/helm 2026 advisories & 2 mutant guards are patched at v4.3.3."""

from __future__ import annotations

import argparse
import json
import pathlib
import sys

_REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from scripts.trust_audit import strip_go_comments  # noqa: E402

UPSTREAM_REPO = "https://github.com/helm/helm"
UPSTREAM_TAG = "v4.3.3"
UPSTREAM_COMMIT = "cd79a8946f4c14b5c153fe988f14d0b2fe32f11c"

CHECKS = [
    ("H01_CVE-2026-35205_installer", "internal/plugin/installer/installer.go", "no provenance file (.prov) found"),
    ("H01_CVE-2026-35205_cmd", "pkg/cmd/plugin_install.go", 'cmd.Flags().BoolVar(&o.verify, "verify", true,'),
    ("H02_GHSA-7jrj-346p-74mh", "pkg/downloader/chart_downloader.go", "actualDigest32 := sha256.Sum256(data.Bytes())"),
    ("H03_CVE-2026-35204_metadata_v0", "internal/plugin/metadata.go", 'if m.Version != "" && !isValidSemver(m.Version) {'),
    ("H03_CVE-2026-35204_metadata", "internal/plugin/metadata_v1.go", "if !isValidSemver(m.Version) {"),
    ("H03_CVE-2026-35206_expand_v2", "pkg/chart/v2/util/expand.go", 'if chartName == "." || chartName == ".." {'),
    ("H03_CVE-2026-35206_expand_v3", "internal/chart/v3/util/expand.go", 'if chartName == "." || chartName == ".." {'),
    ("H04_GHSA-qjw6-785x-f32h", "pkg/registry/client.go", "if client.adHocCredentialRegistryScope != nil {"),
    ("H05_GHSA-pc4m-vgvp-h97q", "pkg/cmd/dependency_build.go", "man.Verify = downloader.VerifyAlways"),
    ("H06_GHSA-57p9-mwjh-ccg7_entries", "pkg/chart/loader/archive/budget.go", "if r.remainingEntries < 0 {"),
    ("H06_GHSA-h9jf-x595-f46h_depth", "pkg/chart/v2/loader/load.go", "if depth > archive.MaxChartDependencyDepth {"),
    ("H07_GHSA-93vf-7wpc-3qjq_file", "pkg/chart/common/util/jsonschema.go", '"file":  deniedURLLoader{},'),
    ("H07_GHSA-93vf-7wpc-3qjq_http", "pkg/chart/common/util/jsonschema.go", '"http":  deniedURLLoader{},'),
    ("H07_GHSA-93vf-7wpc-3qjq_https", "pkg/chart/common/util/jsonschema.go", '"https": deniedURLLoader{},'),
    ("H08_GHSA-2hw7-vh8c-mm54", "pkg/getter/httpgetter.go", "body = newMaxResponseBytesReader(resp.Body, opts.maxResponseSize)"),
    ("M01_empty_digest_guard", "pkg/downloader/chart_downloader.go", "if len(digest) > 0 {"),
    ("M02_subchart_shared_budget", "pkg/chart/v2/loader/load.go", "sc, err = loadArchive(bytes.NewBuffer(file.Data), depth+1, budget)"),
]


def audit_live(repo_root: pathlib.Path) -> dict:
    up = repo_root / "third_party" / "helm"
    results: dict[str, bool] = {}
    if up.is_dir():
        for name, rel, needle in CHECKS:
            p = up / rel
            if p.is_file():
                code, _ = strip_go_comments(p.read_text(encoding="utf-8", errors="replace"))
                results[name] = needle in code
            else:
                results[name] = False
    else:
        for name, _, _ in CHECKS:
            results[name] = False

    patched_ok = all(results.values())
    embargo = not patched_ok
    return {
        "schema_version": "helm-live-audit-v1",
        "ok": patched_ok,
        "upstream_repo": UPSTREAM_REPO,
        "upstream_tag": UPSTREAM_TAG,
        "upstream_commit": UPSTREAM_COMMIT,
        "status": "CLEAR_PUBLIC_PATCHED_UPSTREAM" if patched_ok else "EMBARGO_UNPATCHED_OR_MISSING",
        "auto_embargo_latched": embargo,
        "ghsa_patched_verified": patched_ok,
        "checks_passed": sum(1 for v in results.values() if v),
        "checks_total": len(results),
        "checks": results,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Offline live-source audit for helm/helm v4.3.3")
    ap.add_argument("repo_root", nargs="?", default=".")
    ap.add_argument("--write", default="", help="Optional JSON output path (default: stdout only)")
    ap.add_argument("--pretty", action="store_true")
    args = ap.parse_args(argv)

    repo_root = pathlib.Path(args.repo_root).resolve()
    rep = audit_live(repo_root)
    text = json.dumps(rep, indent=2 if args.pretty else None) + "\n"
    if args.write:
        wp = pathlib.Path(args.write)
        if not wp.is_absolute():
            wp = repo_root / wp
        wp.write_text(text, encoding="utf-8", newline="\n")
    sys.stdout.write(text)
    return 0 if rep["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
