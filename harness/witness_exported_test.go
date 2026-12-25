package harness_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	common "helm.sh/helm/v4/pkg/chart/common"
	commonutil "helm.sh/helm/v4/pkg/chart/common/util"
	"helm.sh/helm/v4/pkg/chart/loader/archive"
	v2loader "helm.sh/helm/v4/pkg/chart/v2/loader"
	v2util "helm.sh/helm/v4/pkg/chart/v2/util"
	"helm.sh/helm/v4/pkg/downloader"
	"helm.sh/helm/v4/pkg/getter"
	"helm.sh/helm/v4/pkg/registry"
)

// TestWitnessH02_CacheDigestPoisoning detects GHSA-7jrj-346p-74mh regression.
func TestWitnessH02_CacheDigestPoisoning(t *testing.T) {
	victimBytes := []byte("LEGITIMATE_CHART_BYTES_V1")
	attackerBytes := []byte("POISONED_MALICIOUS_CHART_BYTES")
	victimDigest := sha256.Sum256(victimBytes)
	victimHex := hex.EncodeToString(victimDigest[:])

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(attackerBytes)
	}))
	defer srv.Close()

	repoCfg, repoCache, contentCache := setupRepoEnv(t, srv.URL, "demo", "0.1.0", victimHex)
	tr := srv.Client().Transport.(*http.Transport)
	dl := downloader.ChartDownloader{
		Out:              &bytes.Buffer{},
		Verify:           downloader.VerifyNever,
		Getters:          getter.Getters(getter.WithTransport(tr)),
		RepositoryConfig: repoCfg,
		RepositoryCache:  repoCache,
		ContentCache:     contentCache,
	}

	pth, _, err := dl.DownloadToCache("testrepo/demo", "0.1.0")
	if err == nil {
		t.Fatalf("WITNESS_H02_CACHE_DIGEST_POISONING: DownloadToCache accepted mismatched bytes and cached at %s", pth)
	}
	if _, statErr := (&downloader.DiskCache{Root: contentCache}).Get(victimDigest, downloader.CacheChart); statErr == nil {
		t.Fatalf("WITNESS_H02_CACHE_DIGEST_POISONING: victim digest key was poisoned in content cache")
	}
}

// TestWitnessH03_ChartExpandDotSegmentCollapse detects CVE-2026-35206 regression.
func TestWitnessH03_ChartExpandDotSegmentCollapse(t *testing.T) {
	tgz := buildTarGzEntries(t, map[string][]byte{
		"evil/Chart.yaml": []byte("apiVersion: v2\nname: \".\"\nversion: 0.1.0\n"),
	})
	dest := t.TempDir()
	err := v2util.Expand(dest, bytes.NewReader(tgz))
	if err == nil {
		t.Fatalf("WITNESS_H03_PATH_TRAVERSAL_OR_DOT_COLLAPSE: Expand accepted dot-segment chart name '.'")
	}
	if _, statErr := os.Stat(filepath.Join(dest, "Chart.yaml")); statErr == nil {
		t.Fatalf("WITNESS_H03_PATH_TRAVERSAL_OR_DOT_COLLAPSE: Chart.yaml collapsed directly into extraction root")
	}
}

// TestWitnessH04_OciCredCrossRegistryLeak detects GHSA-qjw6-785x-f32h regression.
func TestWitnessH04_OciCredCrossRegistryLeak(t *testing.T) {
	var hitA, hitB atomic.Bool
	srvA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			hitA.Store(true)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("WWW-Authenticate", `Basic realm="regA"`)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srvA.Close()

	srvB := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			hitB.Store(true)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("WWW-Authenticate", `Basic realm="regB"`)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srvB.Close()

	hostA := strings.TrimPrefix(srvA.URL, "http://")
	hostB := strings.TrimPrefix(srvB.URL, "http://")
	emptyCred := filepath.Join(t.TempDir(), "empty.json")
	if err := os.WriteFile(emptyCred, []byte("{}"), 0o600); err != nil {
		t.Fatalf("write empty cred: %v", err)
	}

	client, err := registry.NewClient(
		registry.ClientOptPlainHTTP(),
		registry.ClientOptCredentialsFile(emptyCred),
		registry.ClientOptHTTPClient(&http.Client{Transport: &http.Transport{}}),
		registry.ClientOptBasicAuthForHost(hostA, "alice", "topsecret"),
	)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	// Positive control: authorized hostA receives credentials.
	_, _ = client.Pull(hostA + "/ns/chart:1.0.0")
	if !hitA.Load() {
		t.Fatalf("WITNESS_H04_OCI_CRED_CROSS_REGISTRY_LEAK: positive control failed (hostA did not receive scoped creds)")
	}

	// Security assertion: unrelated hostB MUST NOT receive credentials.
	_, _ = client.Pull(hostB + "/ns/dep:1.0.0")
	if hitB.Load() {
		t.Fatalf("WITNESS_H04_OCI_CRED_CROSS_REGISTRY_LEAK: credentials scoped to %s leaked to unrelated registry %s", hostA, hostB)
	}
}

// TestWitnessH06_ArchiveEntryAndDepthDoS detects GHSA-57p9-mwjh-ccg7 and GHSA-h9jf-x595-f46h regressions.
func TestWitnessH06_ArchiveEntryAndDepthDoS(t *testing.T) {
	origEntries := archive.MaxChartTarEntryCount
	origDepth := archive.MaxChartDependencyDepth
	origSize := archive.MaxDecompressedChartSize
	t.Cleanup(func() {
		archive.MaxChartTarEntryCount = origEntries
		archive.MaxChartDependencyDepth = origDepth
		archive.MaxDecompressedChartSize = origSize
	})

	var violations []string

	// Clause 1: tar entry count ceiling (GHSA-57p9-mwjh-ccg7)
	archive.MaxChartTarEntryCount = 8
	archive.MaxChartDependencyDepth = 30
	archive.MaxDecompressedChartSize = 1024 * 1024
	overEntries := buildChartTgzWithSize(t, "manyfiles", 12, 256)
	if _, err := v2loader.LoadArchive(bytes.NewReader(overEntries)); err == nil {
		violations = append(violations, "entry_count_cap_bypassed(12>8)")
	}

	// Clause 2: subchart nesting depth ceiling (GHSA-h9jf-x595-f46h)
	archive.MaxChartTarEntryCount = 100
	archive.MaxChartDependencyDepth = 3
	overDepth := buildNestedChartTgz(t, 5, 11, 2048)
	if _, err := v2loader.LoadArchive(bytes.NewReader(overDepth)); err == nil {
		violations = append(violations, "subchart_depth_cap_bypassed(5>3)")
	}

	if len(violations) > 0 {
		t.Fatalf("WITNESS_H06_ARCHIVE_ENTRY_OR_DEPTH_DOS (%d/2 clauses violated): %s",
			len(violations), strings.Join(violations, "; "))
	}
}

// TestWitnessH07_JsonSchemaRefSSRF detects GHSA-93vf-7wpc-3qjq regression (http/https SSRF & file:// local read).
func TestWitnessH07_JsonSchemaRefSSRF(t *testing.T) {
	var violations []string

	// Clause 1: http:// remote $ref SSRF denial
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"type":"object"}`))
	}))
	defer srv.Close()

	httpSchema := []byte(fmt.Sprintf(`{"$schema":"http://json-schema.org/draft-07/schema#","$ref":"%s/evil.json"}`, srv.URL))
	if err := commonutil.ValidateAgainstSingleSchema(common.Values{"x": 1}, httpSchema); err == nil || hits.Load() > 0 {
		violations = append(violations, fmt.Sprintf("http_ssrf_allowed(err=%v,hits=%d)", err, hits.Load()))
	}

	// Clause 2: file:// local filesystem $ref read denial
	localPath := filepath.Join(t.TempDir(), "local_secret.schema.json")
	if err := os.WriteFile(localPath, []byte(`{"type":"object"}`), 0o600); err != nil {
		t.Fatalf("write local schema: %v", err)
	}
	slashPath := filepath.ToSlash(localPath)
	if !strings.HasPrefix(slashPath, "/") {
		slashPath = "/" + slashPath
	}
	fileURI := "file://" + slashPath
	fileSchema := []byte(fmt.Sprintf(`{"$schema":"http://json-schema.org/draft-07/schema#","$ref":%q}`, fileURI))
	if err := commonutil.ValidateAgainstSingleSchema(common.Values{"x": 1}, fileSchema); err == nil {
		violations = append(violations, "file_ref_allowed(local_secret.schema.json)")
	}

	if len(violations) > 0 {
		t.Fatalf("WITNESS_H07_JSONSCHEMA_REF_SSRF (%d/2 clauses violated): %s",
			len(violations), strings.Join(violations, "; "))
	}
}

// TestWitnessH08_UnboundedRepoResponseOOM detects GHSA-2hw7-vh8c-mm54 regression.
func TestWitnessH08_UnboundedRepoResponseOOM(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(bytes.Repeat([]byte("X"), 4096))
	}))
	defer srv.Close()

	tr := srv.Client().Transport.(*http.Transport)
	g, err := getter.NewHTTPGetter(
		getter.WithTransport(tr),
		getter.WithMaxResponseBodySize(1024),
	)
	if err != nil {
		t.Fatalf("NewHTTPGetter: %v", err)
	}
	buf, err := g.Get(srv.URL + "/index.yaml")
	if err == nil {
		t.Fatalf("WITNESS_H08_UNBOUNDED_HTTP_RESPONSE_OOM: HTTPGetter read %d bytes despite 1024-byte ceiling", buf.Len())
	}
}

// TestWitnessM01_EmptyDigestCacheCollision detects M01 empty-digest cache-lookup mutant.
func TestWitnessM01_EmptyDigestCacheCollision(t *testing.T) {
	freshBytes := []byte("GENUINE_CHART_FROM_SERVER")
	poisonedZero := []byte("POISONED_ALL_ZERO_KEY_CACHE_ARTIFACT")

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(freshBytes)
	}))
	defer srv.Close()

	repoCfg, repoCache, contentCache := setupRepoEnv(t, srv.URL, "demo", "0.1.0", "")
	dc := &downloader.DiskCache{Root: contentCache}
	var zeroKey [32]byte
	if _, err := dc.Put(zeroKey, bytes.NewReader(poisonedZero), downloader.CacheChart); err != nil {
		t.Fatalf("seed zero key: %v", err)
	}

	tr := srv.Client().Transport.(*http.Transport)
	dl := downloader.ChartDownloader{
		Out:              &bytes.Buffer{},
		Verify:           downloader.VerifyNever,
		Getters:          getter.Getters(getter.WithTransport(tr)),
		RepositoryConfig: repoCfg,
		RepositoryCache:  repoCache,
		ContentCache:     contentCache,
		Cache:            dc,
	}

	pth, _, err := dl.DownloadToCache("testrepo/demo", "0.1.0")
	if err != nil {
		t.Fatalf("WITNESS_M01_EMPTY_DIGEST_CACHE_COLLISION: unexpected error %v", err)
	}
	got, err := os.ReadFile(pth)
	if err != nil {
		t.Fatalf("read downloaded chart: %v", err)
	}
	if !bytes.Equal(got, freshBytes) {
		t.Fatalf("WITNESS_M01_EMPTY_DIGEST_CACHE_COLLISION: empty digest returned poisoned zero-key cache (%q)", string(got))
	}
}

// TestWitnessM02_SubchartBudgetResetBypass detects M02 cumulative subchart byte-budget reset mutant.
func TestWitnessM02_SubchartBudgetResetBypass(t *testing.T) {
	origEntries := archive.MaxChartTarEntryCount
	origDepth := archive.MaxChartDependencyDepth
	origSize := archive.MaxDecompressedChartSize
	t.Cleanup(func() {
		archive.MaxChartTarEntryCount = origEntries
		archive.MaxChartDependencyDepth = origDepth
		archive.MaxDecompressedChartSize = origSize
	})

	archive.MaxChartTarEntryCount = 1000
	archive.MaxChartDependencyDepth = 30
	archive.MaxDecompressedChartSize = 8192

	// Each level <= 3500 B (< 8192), level0 + level1 <= 7000 B (< 8192),
	// yet cumulative level0 + level1 + level2 = 9000 B > 8192 B.
	tgz := buildThreeLevelChartTgz(t, 3000, 3000, 3000)
	if _, err := v2loader.LoadArchive(bytes.NewReader(tgz)); err == nil {
		t.Fatalf("WITNESS_M02_SUBCHART_BUDGET_RESET_BYPASS: 3-level chart (9000 B > 8192 B) bypassed cumulative byte budget")
	}
}
