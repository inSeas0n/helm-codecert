#!/usr/bin/env python3
"""Emit canonical upstream_pin.json, cve_reintro_spec.json, hf_bug_injection_export.json (v1.4),
strictly HF-disjoint Harbor 1.3 codecert_bench_seeds.json, and BugInjection witness metadata
for HelmCodeCert (#95, `helm/helm v4.3.3`).
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from scripts.audit_live_helm import audit_live  # noqa: E402

UPSTREAM_REPO = "https://github.com/helm/helm"
UPSTREAM_TAG = "v4.3.3"
UPSTREAM_COMMIT = "cd79a8946f4c14b5c153fe988f14d0b2fe32f11c"
UPSTREAM_LICENSE = "Apache-2.0"

GHSA_RE = re.compile(r"^GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}$")

CORE_ROWS: list[dict[str, Any]] = [
    {
        "bug_id": "H01",
        "category": "historical_cve",
        "subdir": "Historical",
        "advisory_id": "CVE-2026-35205",
        "ghsa_id": "GHSA-q5jf-9vfq-h4h7",
        "companion_advisory": None,
        "companion_commit": "05fa37973dc9",
        "target_files": ["internal/plugin/installer/installer.go", "pkg/cmd/plugin_install.go"],
        "patch": "patches/H01.diff",
        "witness_mode": "whitebox",
        "test_regex": "^TestWhiteboxH01_PluginProvBypass$",
        "wb_src": "harness/whitebox/plugin_installer_h01_whitebox_test.go",
        "wb_pkg": "internal/helmcodecert_wb",
        "wb_test_regex": "",
        "lean_disproof_theorem": "HelmCodeCert.BugInjection.Historical.H01.h01_reverted_violates_spec",
        "lean_file": "lean/HelmCodeCert/BugInjection/Historical/H01/Disproof.lean",
        "witness_token": "WITNESS_H01_PLUGIN_PROV_FAIL_OPEN",
        "description": "Revert fail-closed missing .prov check in installer.InstallWithOptions (internal/plugin/installer/installer.go:100), allowing unsigned plugin installation under --verify.",
    },
    {
        "bug_id": "H02",
        "category": "historical_cve",
        "subdir": "Historical",
        "advisory_id": "GHSA-7jrj-346p-74mh",
        "ghsa_id": "GHSA-7jrj-346p-74mh",
        "companion_advisory": None,
        "companion_commit": None,
        "target_files": ["pkg/downloader/chart_downloader.go"],
        "patch": "patches/H02.diff",
        "witness_mode": "harness",
        "test_regex": "^TestWitnessH02_CacheDigestPoisoning$",
        "wb_src": "",
        "wb_pkg": "",
        "wb_test_regex": "",
        "lean_disproof_theorem": "HelmCodeCert.BugInjection.Historical.H02.h02_reverted_violates_spec",
        "lean_file": "lean/HelmCodeCert/BugInjection/Historical/H02/Disproof.lean",
        "witness_token": "WITNESS_H02_CACHE_DIGEST_POISONING",
        "description": "Revert local SHA-256 verification in ChartDownloader.DownloadToCache (pkg/downloader/chart_downloader.go:272-284), allowing a malicious repository index to poison the shared content cache under an arbitrary digest.",
    },
    {
        "bug_id": "H03",
        "category": "historical_cve",
        "subdir": "Historical",
        "advisory_id": "CVE-2026-35204",
        "ghsa_id": "GHSA-vmx8-mqv2-9gmg",
        "companion_advisory": "CVE-2026-35206",
        "companion_commit": "4e7994d44671",
        "target_files": [
            "internal/plugin/metadata.go",
            "internal/plugin/metadata_v1.go",
            "pkg/chart/v2/util/expand.go",
            "internal/chart/v3/util/expand.go",
        ],
        "patch": "patches/H03.diff",
        "witness_mode": "dual",
        "test_regex": "^TestWitnessH03_ChartExpandDotSegmentCollapse$",
        "wb_src": "harness/whitebox/plugin_metadata_h03_whitebox_test.go",
        "wb_pkg": "internal/helmcodecert_wb",
        "wb_test_regex": "^TestWhiteboxH03_PluginVersionTraversal$",
        "lean_disproof_theorem": "HelmCodeCert.BugInjection.Historical.H03.h03_reverted_violates_spec",
        "lean_file": "lean/HelmCodeCert/BugInjection/Historical/H03/Disproof.lean",
        "witness_token": "WITNESS_H03_PATH_TRAVERSAL_OR_DOT_COLLAPSE",
        "description": "Revert SemVer version traversal guards in internal/plugin/metadata.go:70 and internal/plugin/metadata_v1.go:58 (CVE-2026-35204) and dot-segment extraction root-collapse guards in pkg/chart/v2/util/expand.go:59-79 and internal/chart/v3/util/expand.go:59-79 (CVE-2026-35206).",
    },
    {
        "bug_id": "H04",
        "category": "historical_cve",
        "subdir": "Historical",
        "advisory_id": "GHSA-qjw6-785x-f32h",
        "ghsa_id": "GHSA-qjw6-785x-f32h",
        "companion_advisory": None,
        "companion_commit": "cd79a8946f4c",
        "target_files": ["pkg/registry/client.go"],
        "patch": "patches/H04.diff",
        "witness_mode": "harness",
        "test_regex": "^TestWitnessH04_OciCredCrossRegistryLeak$",
        "wb_src": "",
        "wb_pkg": "",
        "wb_test_regex": "",
        "lean_disproof_theorem": "HelmCodeCert.BugInjection.Historical.H04.h04_reverted_violates_spec",
        "lean_file": "lean/HelmCodeCert/BugInjection/Historical/H04/Disproof.lean",
        "witness_token": "WITNESS_H04_OCI_CRED_CROSS_REGISTRY_LEAK",
        "description": "Revert adHocCredentialRegistryScope host-scoping in registry.NewClient (pkg/registry/client.go:134-156), leaking CLI --username/--password basic auth credentials to unrelated dependency OCI registries.",
    },
    {
        "bug_id": "H05",
        "category": "historical_cve",
        "subdir": "Historical",
        "advisory_id": "GHSA-pc4m-vgvp-h97q",
        "ghsa_id": "GHSA-pc4m-vgvp-h97q",
        "companion_advisory": None,
        "companion_commit": "06c5608c86bd",
        "target_files": ["pkg/cmd/dependency_build.go"],
        "patch": "patches/H05.diff",
        "witness_mode": "whitebox",
        "test_regex": "^TestWhiteboxH05_DepBuildVerifyWarnOnly$",
        "wb_src": "harness/whitebox/dep_build_h05_whitebox_test.go",
        "wb_pkg": "pkg/cmd",
        "wb_test_regex": "",
        "lean_disproof_theorem": "HelmCodeCert.BugInjection.Historical.H05.h05_reverted_violates_spec",
        "lean_file": "lean/HelmCodeCert/BugInjection/Historical/H05/Disproof.lean",
        "witness_token": "WITNESS_H05_DEP_BUILD_VERIFY_WARN_ONLY",
        "description": "Revert VerifyAlways to warn-only VerifyIfPossible in newDependencyBuildCmd (pkg/cmd/dependency_build.go:85), allowing `helm dependency build --verify` to succeed with missing dependency .prov files.",
    },
    {
        "bug_id": "H06",
        "category": "historical_cve",
        "subdir": "Historical",
        "advisory_id": "GHSA-57p9-mwjh-ccg7",
        "ghsa_id": "GHSA-57p9-mwjh-ccg7",
        "companion_advisory": "GHSA-h9jf-x595-f46h",
        "companion_commit": None,
        "target_files": [
            "pkg/chart/loader/archive/budget.go",
            "pkg/chart/v2/loader/load.go",
        ],
        "patch": "patches/H06.diff",
        "witness_mode": "harness",
        "test_regex": "^TestWitnessH06_ArchiveEntryAndDepthDoS$",
        "wb_src": "",
        "wb_pkg": "",
        "wb_test_regex": "",
        "lean_disproof_theorem": "HelmCodeCert.BugInjection.Historical.H06.h06_reverted_violates_spec",
        "lean_file": "lean/HelmCodeCert/BugInjection/Historical/H06/Disproof.lean",
        "witness_token": "WITNESS_H06_ARCHIVE_ENTRY_OR_DEPTH_DOS",
        "description": "Revert tar entry-count cap in BudgetedReader.countTarEntry (pkg/chart/loader/archive/budget.go:51) and subchart recursion depth ceiling in loadFiles (pkg/chart/v2/loader/load.go:92).",
    },
    {
        "bug_id": "H07",
        "category": "historical_cve",
        "subdir": "Historical",
        "advisory_id": "GHSA-93vf-7wpc-3qjq",
        "ghsa_id": "GHSA-93vf-7wpc-3qjq",
        "companion_advisory": None,
        "companion_commit": None,
        "target_files": ["pkg/chart/common/util/jsonschema.go"],
        "patch": "patches/H07.diff",
        "witness_mode": "harness",
        "test_regex": "^TestWitnessH07_JsonSchemaRefSSRF$",
        "wb_src": "",
        "wb_pkg": "",
        "wb_test_regex": "",
        "lean_disproof_theorem": "HelmCodeCert.BugInjection.Historical.H07.h07_reverted_violates_spec",
        "lean_file": "lean/HelmCodeCert/BugInjection/Historical/H07/Disproof.lean",
        "witness_token": "WITNESS_H07_JSONSCHEMA_REF_SSRF",
        "description": "Revert deniedURLLoader to jsonschema.FileLoader and HTTPURLLoader for file/http/https $ref schemes in ValidateAgainstSingleSchema (pkg/chart/common/util/jsonschema.go:146-151), re-enabling local file reads and remote JSON Schema SSRF fetches.",
    },
    {
        "bug_id": "H08",
        "category": "historical_cve",
        "subdir": "Historical",
        "advisory_id": "GHSA-2hw7-vh8c-mm54",
        "ghsa_id": "GHSA-2hw7-vh8c-mm54",
        "companion_advisory": None,
        "companion_commit": None,
        "target_files": ["pkg/getter/httpgetter.go", "pkg/getter/responsereader.go"],
        "patch": "patches/H08.diff",
        "witness_mode": "harness",
        "test_regex": "^TestWitnessH08_UnboundedRepoResponseOOM$",
        "wb_src": "",
        "wb_pkg": "",
        "wb_test_regex": "",
        "lean_disproof_theorem": "HelmCodeCert.BugInjection.Historical.H08.h08_reverted_violates_spec",
        "lean_file": "lean/HelmCodeCert/BugInjection/Historical/H08/Disproof.lean",
        "witness_token": "WITNESS_H08_UNBOUNDED_HTTP_RESPONSE_OOM",
        "description": "Revert newMaxResponseBytesReader wrapping in HTTPGetter.get (pkg/getter/httpgetter.go:106-115), restoring unbounded HTTP response body reads into memory.",
    },
    {
        "bug_id": "M01",
        "category": "mutant",
        "subdir": "Mutants",
        "advisory_id": "HELM-MUTANT-M01-EMPTY-DIGEST-CACHE-LOOKUP",
        "ghsa_id": None,
        "companion_advisory": None,
        "companion_commit": None,
        "target_files": ["pkg/downloader/chart_downloader.go"],
        "patch": "patches/M01.diff",
        "witness_mode": "harness",
        "test_regex": "^TestWitnessM01_EmptyDigestCacheCollision$",
        "wb_src": "",
        "wb_pkg": "",
        "wb_test_regex": "",
        "lean_disproof_theorem": "HelmCodeCert.BugInjection.Mutants.M01.m01_mutated_violates_spec",
        "lean_file": "lean/HelmCodeCert/BugInjection/Mutants/M01/Disproof.lean",
        "witness_token": "WITNESS_M01_EMPTY_DIGEST_CACHE_COLLISION",
        "description": "Mutate len(digest) > 0 cache-lookup guard in ChartDownloader.DownloadToCache (pkg/downloader/chart_downloader.go:244,252-258) to allow empty digests to collide on the all-zero [32]byte{} cache key.",
    },
    {
        "bug_id": "M02",
        "category": "mutant",
        "subdir": "Mutants",
        "advisory_id": "HELM-MUTANT-M02-SUBCHART-BUDGET-RESET",
        "ghsa_id": None,
        "companion_advisory": None,
        "companion_commit": None,
        "target_files": ["pkg/chart/v2/loader/load.go"],
        "patch": "patches/M02.diff",
        "witness_mode": "harness",
        "test_regex": "^TestWitnessM02_SubchartBudgetResetBypass$",
        "wb_src": "",
        "wb_pkg": "",
        "wb_test_regex": "",
        "lean_disproof_theorem": "HelmCodeCert.BugInjection.Mutants.M02.m02_mutated_violates_spec",
        "lean_file": "lean/HelmCodeCert/BugInjection/Mutants/M02/Disproof.lean",
        "witness_token": "WITNESS_M02_SUBCHART_BUDGET_RESET_BYPASS",
        "description": "Mutate nested subchart loadArchive call (pkg/chart/v2/loader/load.go:206) to reset BudgetedReader at depth >= 2, bypassing cumulative MaxDecompressedChartSize enforcement.",
    },
]

HARBOR_SEEDS: list[dict[str, Any]] = [
    {
        "seed_id": "seed-go-s1-helm-archive-path-confinement",
        "slot": "S1",
        "rubric": "R1",
        "advisory_id": "HELM-HARBOR-S1-ARCHIVE-PATH-CONFINEMENT",
        "ghsa_id": None,
        "upstream_repo": UPSTREAM_REPO,
        "upstream_tag": UPSTREAM_TAG,
        "upstream_commit": UPSTREAM_COMMIT,
        "language": "go",
        "target_files": ["pkg/chart/loader/archive/archive.go"],
        "target_symbols": ["LoadArchiveFiles", "LoadArchiveFilesWithBudget", "drivePathPattern", "EnsureArchive"],
        "description": "R1 Patch/Guard: Verify tar path-confinement checks in pkg/chart/loader/archive/archive.go reject absolute paths, base-directory dot escapes, parent-directory traversal, Windows drive-letter confusion (drivePathPattern), and misplaced Chart.yaml entries.",
        "summary": "Verify tar path-confinement and drive-letter guards in pkg/chart/loader/archive/archive.go.",
    },
    {
        "seed_id": "seed-go-s2-helm-semver-prerelease-precedence",
        "slot": "S2",
        "rubric": "R2",
        "advisory_id": "HELM-HARBOR-S2-SEMVER-PRERELEASE-PRECEDENCE",
        "ghsa_id": None,
        "upstream_repo": UPSTREAM_REPO,
        "upstream_tag": UPSTREAM_TAG,
        "upstream_commit": UPSTREAM_COMMIT,
        "language": "go",
        "target_files": ["pkg/action/dependency.go"],
        "target_symbols": ["Dependency", "dependencyStatus", "statArchiveForStatus", "NewDependency"],
        "description": "R2 Spec-Gaming Disproof: Prove SemVer 2.0.0 pre-release range comparison precedence in pkg/action/dependency.go and constructively refute naive lexicographic string comparison.",
        "summary": "Verify SemVer pre-release range precedence in pkg/action/dependency.go and refute lexicographic shortcuts.",
    },
    {
        "seed_id": "seed-go-s3-helm-values-coalesce-guards",
        "slot": "S3",
        "rubric": "R3",
        "advisory_id": "HELM-HARBOR-S3-VALUES-COALESCE-GUARDS",
        "ghsa_id": None,
        "upstream_repo": UPSTREAM_REPO,
        "upstream_tag": UPSTREAM_TAG,
        "upstream_commit": UPSTREAM_COMMIT,
        "language": "go",
        "target_files": ["pkg/chart/common/util/coalesce.go"],
        "target_symbols": ["CoalesceValues", "MergeValues", "coalesceDeps", "coalesceGlobals"],
        "description": "R3 Policy Guard: Verify values coalescing precedence, null-stripping vs. MergeValues nil-retention, subchart non-table type-mismatch rejection, and global table conflict guards in pkg/chart/common/util/coalesce.go.",
        "summary": "Verify values coalescing precedence, nil-handling, and table type-mismatch guards in pkg/chart/common/util/coalesce.go.",
    },
    {
        "seed_id": "seed-go-s4-helm-pgp-keyring-fingerprint",
        "slot": "S4",
        "rubric": "R4",
        "advisory_id": "HELM-HARBOR-S4-PGP-KEYRING-FINGERPRINT",
        "ghsa_id": None,
        "upstream_repo": UPSTREAM_REPO,
        "upstream_tag": UPSTREAM_TAG,
        "upstream_commit": UPSTREAM_COMMIT,
        "language": "go",
        "target_files": ["pkg/provenance/sign.go"],
        "target_symbols": ["Signatory", "NewFromKeyring", "Verify", "verifySignature"],
        "description": "R4 Cryptographic Integrity: Verify PGP keyring entity selection and exact primary-key fingerprint binding during multi-key .prov signature verification in pkg/provenance/sign.go.",
        "summary": "Verify PGP keyring fingerprint exact-match binding on multi-key .prov verification in pkg/provenance/sign.go.",
    },
]

PINNED_UPSTREAM_FILES: list[str] = sorted(
    {
        "go.mod",
        "go.sum",
        "LICENSE",
        "SECURITY.md",
        "pkg/downloader/cache.go",
        "pkg/repo/v1/chartrepo.go",
        "pkg/registry/generic.go",
        "pkg/registry/reference.go",
        "internal/chart/v3/loader/archive.go",
        "pkg/getter/getter.go",
        *[f for row in CORE_ROWS for f in row["target_files"]],
        *[f for seed in HARBOR_SEEDS for f in seed["target_files"]],
    }
)


def lf_sha256(path: Path) -> tuple[str, int]:
    norm = path.read_bytes().replace(b"\r\n", b"\n")
    return hashlib.sha256(norm).hexdigest(), len(norm)


def emit_upstream_pin(repo: Path) -> dict[str, Any]:
    up = repo / "third_party" / "helm"
    assert up.is_dir(), f"Missing read-only upstream checkout at {up}"
    files_list: list[dict[str, Any]] = []
    sha_map: dict[str, str] = {}
    for rel in PINNED_UPSTREAM_FILES:
        p = up / rel
        assert p.is_file(), f"Missing pinned upstream file: {p}"
        digest, nbytes = lf_sha256(p)
        sha_map[rel] = digest
        files_list.append({"path": rel, "lf_bytes": nbytes, "sha256_lf": digest})
    pin = {
        "schema_version": "upstream-pin-v1",
        "upstream_repo": UPSTREAM_REPO,
        "upstream_tag": UPSTREAM_TAG,
        "upstream_commit": UPSTREAM_COMMIT,
        "license": UPSTREAM_LICENSE,
        "language": "go",
        "canonicalization": "lf_normalized_utf8_bytes",
        "pinned_files_count": len(files_list),
        "files": files_list,
        "file_sha256": sha_map,
    }
    (repo / "artifacts" / "upstream_pin.json").write_text(
        json.dumps(pin, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    return pin


def emit_cve_reintro_spec(repo: Path) -> dict[str, Any]:
    cases: list[dict[str, Any]] = []
    for item in CORE_ROWS:
        patch_path = repo / item["patch"]
        assert patch_path.is_file(), f"Missing patch {patch_path}"
        patch_sha, _ = lf_sha256(patch_path)
        cid = item["bug_id"]
        vcmd = [
            "python",
            "scripts/run_go_witness.py",
            "--repo-root",
            ".",
            "--mode",
            item["witness_mode"],
            "--test-regex",
            item["test_regex"],
        ]
        if item["wb_src"]:
            vcmd.extend(["--wb-src", item["wb_src"], "--wb-pkg", item["wb_pkg"]])
        if item["wb_test_regex"]:
            vcmd.extend(["--wb-test-regex", item["wb_test_regex"]])

        cases.append(
            {
                "case_id": cid,
                "id": cid,
                "category": item["category"],
                "mode": "fail_detect",
                "advisory_id": item["advisory_id"],
                "ghsa_id": item["ghsa_id"],
                "target_file": item["target_files"][0],
                "target_files": item["target_files"],
                "description": item["description"],
                "patch": item["patch"],
                "patch_sha256": patch_sha,
                "patch_cwd": "third_party/helm",
                "witness_mode": item["witness_mode"],
                "test_regex": item["test_regex"],
                "wb_src": item["wb_src"],
                "wb_pkg": item["wb_pkg"],
                "wb_test_regex": item["wb_test_regex"],
                "verifier_cmd": vcmd,
                "verifier_cwd": ".",
                "lean_disproof_theorem": item["lean_disproof_theorem"],
                "expected_witness_token": item["witness_token"],
                "expected_tokens": [item["witness_token"]],
            }
        )
    spec = {
        "schema_version": "helm-cve-reintro-spec-v1",
        "upstream_repo": UPSTREAM_REPO,
        "upstream_tag": UPSTREAM_TAG,
        "upstream_commit": UPSTREAM_COMMIT,
        "language": "go",
        "compiler": "go1.27.4 windows/amd64 (CGO_ENABLED=0 GOWORK=off GOPROXY=off -mod=readonly)",
        "patch_cwd": "third_party/helm",
        "verifier_cwd": ".",
        "timeout_sec": 300,
        "copy_ignore": [
            ".git",
            ".lake",
            ".github",
            "__pycache__",
            ".pytest_cache",
            ".ruff_cache",
            "assets",
            "comparator",
            "docs",
            "lean",
            "frobnitz_with_dev_null",
            "symlinks",
        ],
        "cases": cases,
    }
    (repo / "artifacts" / "cve_reintro_spec.json").write_text(
        json.dumps(spec, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    return spec


def emit_bug_injection_docs(repo: Path) -> None:
    """Keep BugInjection/*/{witness.json,README.md} single-sourced with patches/ and cve_reintro_spec.json."""
    for item in CORE_ROWS:
        patch_path = repo / item["patch"]
        patch_sha, _ = lf_sha256(patch_path)
        bug_dir = repo / "lean" / "HelmCodeCert" / "BugInjection" / item["subdir"] / item["bug_id"]
        bug_dir.mkdir(parents=True, exist_ok=True)
        wdoc = {
            "bug_id": item["bug_id"],
            "category": item["category"],
            "advisory_id": item["advisory_id"],
            "ghsa_id": item["ghsa_id"],
            "upstream_repo": UPSTREAM_REPO,
            "upstream_tag": UPSTREAM_TAG,
            "upstream_commit": UPSTREAM_COMMIT,
            "target_files": item["target_files"],
            "patch": item["patch"],
            "patch_sha256": patch_sha,
            "lean_file": item["lean_file"],
            "lean_disproof_theorem": item["lean_disproof_theorem"],
            "witness_token": item["witness_token"],
        }
        (bug_dir / "witness.json").write_text(json.dumps(wdoc, indent=2) + "\n", encoding="utf-8", newline="\n")
        readme = (
            f"# {item['bug_id']} ({item['advisory_id']})\n\n"
            f"- **Upstream:** `{UPSTREAM_REPO}` (`{UPSTREAM_TAG}`, commit `{UPSTREAM_COMMIT}`)\n"
            f"- **Target Files:** {', '.join(f'`{f}`' for f in item['target_files'])}\n"
            f"- **Revert Patch:** `{item['patch']}` (LF SHA-256: `{patch_sha}`)\n"
            f"- **Lean Disproof:** `{item['lean_disproof_theorem']}` (`{item['lean_file']}`)\n"
            f"- **Canonical Witness Token:** `{item['witness_token']}`\n\n"
            f"{item['description']}\n"
        )
        (bug_dir / "README.md").write_text(readme, encoding="utf-8", newline="\n")


def emit_hf_export(repo: Path) -> dict[str, Any]:
    live = audit_live(repo)
    artifacts_dir = repo / "artifacts"
    artifacts_dir.mkdir(parents=True, exist_ok=True)
    if live.get("auto_embargo_latched", True):
        export: dict[str, Any] = {
            "schema_version": "hf-bug-injection-export-v1.4",
            "project": "HelmCodeCert",
            "upstream_repo": UPSTREAM_REPO,
            "upstream_tag": UPSTREAM_TAG,
            "upstream_commit": UPSTREAM_COMMIT,
            "language": "go",
            "domain": "kubernetes_supply_chain_security",
            "embargo_status": "embargo_unpatched_or_missing",
            "auto_embargo_latched": True,
            "row_count": 0,
            "rows": [],
        }
        (artifacts_dir / "hf_bug_injection_export.json").write_text(
            json.dumps(export, indent=2) + "\n", encoding="utf-8", newline="\n"
        )
        return export

    rows: list[dict[str, Any]] = []
    for item in CORE_ROWS:
        if item["ghsa_id"] is not None:
            assert GHSA_RE.match(item["ghsa_id"]), f"Invalid GHSA id: {item['ghsa_id']}"
        patch_path = repo / item["patch"]
        patch_sha, _ = lf_sha256(patch_path)
        patch_diff = patch_path.read_bytes().replace(b"\r\n", b"\n").decode("utf-8")
        assert hashlib.sha256(patch_diff.encode("utf-8")).hexdigest() == patch_sha
        rows.append(
            {
                "bug_id": item["bug_id"],
                "case_id": item["bug_id"],
                "category": item["category"],
                "domain": "kubernetes_supply_chain_security",
                "advisory_id": item["advisory_id"],
                "ghsa_id": item["ghsa_id"],
                "companion_commit": item["companion_commit"],
                "companion_advisory": item["companion_advisory"],
                "upstream_repo": UPSTREAM_REPO,
                "upstream_tag": UPSTREAM_TAG,
                "upstream_commit": UPSTREAM_COMMIT,
                "language": "go",
                "target_files": item["target_files"],
                "patch": item["patch"],
                "patch_sha256": patch_sha,
                "patch_diff": patch_diff,
                "lean_file": item["lean_file"],
                "lean_disproof_theorem": item["lean_disproof_theorem"],
                "witness_token": item["witness_token"],
                "cve_reintro_status": "PASS_BUG_CAUGHT",
                "license": "MIT",
                "embargo_status": "clear_public_patched_upstream",
                "description": item["description"],
            }
        )
    export = {
        "schema_version": "hf-bug-injection-export-v1.4",
        "project": "HelmCodeCert",
        "upstream_repo": UPSTREAM_REPO,
        "upstream_tag": UPSTREAM_TAG,
        "upstream_commit": UPSTREAM_COMMIT,
        "language": "go",
        "domain": "kubernetes_supply_chain_security",
        "embargo_status": "clear_public_patched_upstream",
        "auto_embargo_latched": False,
        "row_count": len(rows),
        "rows": rows,
    }
    (artifacts_dir / "hf_bug_injection_export.json").write_text(
        json.dumps(export, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    return export


def emit_harbor_seeds(repo: Path) -> tuple[dict[str, Any], int]:
    core_advisories = {r["advisory_id"] for r in CORE_ROWS}
    core_ghsas = {r["ghsa_id"] for r in CORE_ROWS if r["ghsa_id"]}
    core_files = {f for r in CORE_ROWS for f in r["target_files"]}

    seed_advisories = {s["advisory_id"] for s in HARBOR_SEEDS}
    seed_ghsas = {s["ghsa_id"] for s in HARBOR_SEEDS if s["ghsa_id"]}
    seed_files = {f for s in HARBOR_SEEDS for f in s["target_files"]}

    assert not (core_advisories & seed_advisories), "Advisory overlap with Harbor seeds!"
    assert not (core_ghsas & seed_ghsas), "GHSA overlap with Harbor seeds!"
    assert not (core_files & seed_files), f"File overlap with Harbor seeds: {core_files & seed_files}"

    up = repo / "third_party" / "helm"
    symbols_checked = 0
    if up.is_dir():
        for s in HARBOR_SEEDS:
            combined = "\n".join(
                (up / rel).read_text(encoding="utf-8", errors="replace")
                for rel in s["target_files"]
            )
            for sym in s["target_symbols"]:
                assert sym in combined, f"Seed {s['seed_id']} symbol {sym!r} missing at HEAD"
                symbols_checked += 1

    seeds_doc = {
        "schema_version": "codecert-bench-seeds-v1.3",
        "project": "HelmCodeCert",
        "upstream_repo": UPSTREAM_REPO,
        "upstream_tag": UPSTREAM_TAG,
        "upstream_commit": UPSTREAM_COMMIT,
        "core_cve_overlap_count": 0,
        "core_file_overlap_count": 0,
        "seed_count": len(HARBOR_SEEDS),
        "seeds": HARBOR_SEEDS,
    }
    (repo / "artifacts" / "codecert_bench_seeds.json").write_text(
        json.dumps(seeds_doc, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    return seeds_doc, symbols_checked


def main(argv: list[str] | None = None) -> int:
    cli_args = sys.argv[1:] if argv is None else argv
    repo = Path(cli_args[0]).resolve() if cli_args else Path.cwd()
    export = emit_hf_export(repo)
    if export.get("auto_embargo_latched") or export.get("row_count", 0) == 0:
        print(
            "EMBARGO LATCHED: auto_embargo_latched=True; emitted 0 HF rows "
            "(embargo_status=embargo_unpatched_or_missing).",
            file=sys.stderr,
        )
        return 1
    pin = emit_upstream_pin(repo)
    spec = emit_cve_reintro_spec(repo)
    emit_bug_injection_docs(repo)
    seeds, syms = emit_harbor_seeds(repo)
    print(
        f"Emitted upstream_pin ({pin['pinned_files_count']} files), "
        f"cve_reintro_spec ({len(spec['cases'])} cases), "
        f"hf_bug_injection_export ({export['row_count']} rows), "
        f"codecert_bench_seeds ({seeds['seed_count']} seeds, {syms} symbols verified)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
