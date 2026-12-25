package harness_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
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

type goldenVector struct {
	ID         string          `json:"id"`
	BugID      string          `json:"bug_id"`
	Layer      string          `json:"layer"`
	ExpectedOK bool            `json:"expected_ok"`
	Params     json.RawMessage `json:"params"`
}

type goldenFile struct {
	TotalVectors int            `json:"total_vectors"`
	Vectors      []goldenVector `json:"vectors"`
}

type parityRow struct {
	ID      string `json:"id"`
	BugID   string `json:"bug_id"`
	Layer   string `json:"layer"`
	LeanBit int    `json:"lean_bit"`
	GoBit   int    `json:"go_bit"`
	Agreed  bool   `json:"agreed"`
}

type parityReport1A struct {
	TotalLayer1A int         `json:"total_layer_1a"`
	Agreed       int         `json:"agreed"`
	Rows         []parityRow `json:"rows"`
}

func boolBit(b bool) int {
	if b {
		return 1
	}
	return 0
}

func loadGoldenVectors(t *testing.T) goldenFile {
	t.Helper()
	p := os.Getenv("HELM_CODECERT_GOLDEN_JSON")
	if p == "" {
		p = filepath.Join("..", "artifacts", "golden_vectors.json")
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read golden vectors %s: %v", p, err)
	}
	var gf goldenFile
	if err := json.Unmarshal(raw, &gf); err != nil {
		t.Fatalf("parse golden vectors: %v", err)
	}
	return gf
}

func buildTarGzEntries(t *testing.T, entries map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	for name, data := range entries {
		hdr := &tar.Header{
			Name: name,
			Mode: 0o644,
			Size: int64(len(data)),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("tar write header %s: %v", name, err)
		}
		if _, err := tw.Write(data); err != nil {
			t.Fatalf("tar write body %s: %v", name, err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("tar close: %v", err)
	}
	if err := gw.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	return buf.Bytes()
}

func buildChartTgzWithSize(t *testing.T, chartName string, numEntries int, totalBytes int) []byte {
	t.Helper()
	chartYAML := []byte(fmt.Sprintf("apiVersion: v2\nname: %q\nversion: 0.1.0\n", chartName))
	if numEntries < 1 {
		numEntries = 1
	}
	entries := make(map[string][]byte, numEntries)
	entries[chartName+"/Chart.yaml"] = chartYAML
	rem := totalBytes - len(chartYAML)
	if rem < 0 {
		rem = 0
	}
	for i := 1; i < numEntries; i++ {
		sz := 0
		if i == numEntries-1 {
			sz = rem
		}
		entries[fmt.Sprintf("%s/file_%03d.bin", chartName, i)] = make([]byte, sz)
	}
	if numEntries == 1 && rem > 0 {
		pad := append(chartYAML, []byte("# ")...)
		if rem > 2 {
			pad = append(pad, bytes.Repeat([]byte("a"), rem-2)...)
		}
		entries[chartName+"/Chart.yaml"] = pad
	}
	return buildTarGzEntries(t, entries)
}

func buildNestedChartTgz(t *testing.T, depth int, totalEntries int, totalBytes int) []byte {
	t.Helper()
	leafBytes := 44
	if totalBytes > leafBytes {
		leafBytes = totalBytes
	}
	cur := buildChartTgzWithSize(t, "leaf", 1, leafBytes)
	usedEntries := 1
	for lvl := depth - 1; lvl >= 0; lvl-- {
		name := fmt.Sprintf("lvl%d", lvl)
		entries := map[string][]byte{
			name + "/Chart.yaml":     []byte(fmt.Sprintf("apiVersion: v2\nname: %s\nversion: 0.1.0\n", name)),
			name + "/charts/sub.tgz": cur,
		}
		usedEntries += 2
		if lvl == 0 {
			for extra := 0; usedEntries < totalEntries; extra++ {
				entries[fmt.Sprintf("%s/pad_%03d.txt", name, extra)] = []byte("x")
				usedEntries++
			}
		}
		cur = buildTarGzEntries(t, entries)
	}
	return cur
}

func buildThreeLevelChartTgz(t *testing.T, parentBytes, sub1Bytes, sub2Bytes int) []byte {
	t.Helper()
	sub2 := buildChartTgzWithSize(t, "sub2", 2, sub2Bytes)
	sub1YAML := []byte("apiVersion: v2\nname: sub1\nversion: 0.1.0\n")
	sub1Pad := sub1Bytes - len(sub1YAML)
	if sub1Pad < 0 {
		sub1Pad = 0
	}
	sub1 := buildTarGzEntries(t, map[string][]byte{
		"sub1/Chart.yaml":      sub1YAML,
		"sub1/data.bin":        make([]byte, sub1Pad),
		"sub1/charts/sub2.tgz": sub2,
	})
	rootYAML := []byte("apiVersion: v2\nname: root\nversion: 0.1.0\n")
	rootPad := parentBytes - len(rootYAML)
	if rootPad < 0 {
		rootPad = 0
	}
	return buildTarGzEntries(t, map[string][]byte{
		"root/Chart.yaml":      rootYAML,
		"root/data.bin":        make([]byte, rootPad),
		"root/charts/sub1.tgz": sub1,
	})
}

func setupRepoEnv(t *testing.T, baseURL, chartName, version, digestHex string) (string, string, string) {
	t.Helper()
	dir := t.TempDir()
	repoCfg := filepath.Join(dir, "repositories.yaml")
	repoCache := filepath.Join(dir, "repocache")
	contentCache := filepath.Join(dir, "contentcache")
	if err := os.MkdirAll(repoCache, 0o755); err != nil {
		t.Fatalf("mkdir repocache: %v", err)
	}
	if err := os.MkdirAll(contentCache, 0o755); err != nil {
		t.Fatalf("mkdir contentcache: %v", err)
	}
	reposYAML := fmt.Sprintf("apiVersion: \"\"\ngenerated: \"2026-12-25T00:00:00Z\"\nrepositories:\n- name: testrepo\n  url: %s\n", baseURL)
	if err := os.WriteFile(repoCfg, []byte(reposYAML), 0o644); err != nil {
		t.Fatalf("write repositories.yaml: %v", err)
	}
	digestLine := ""
	if digestHex != "" {
		digestLine = fmt.Sprintf("    digest: %q\n", digestHex)
	}
	idxYAML := fmt.Sprintf(
		"apiVersion: v1\nentries:\n  %s:\n  - name: %s\n    version: %s\n%s    urls:\n    - %s/%s-%s.tgz\ngenerated: \"2026-12-25T00:00:00Z\"\n",
		chartName, chartName, version, digestLine, baseURL, chartName, version,
	)
	if err := os.WriteFile(filepath.Join(repoCache, "testrepo-index.yaml"), []byte(idxYAML), 0o644); err != nil {
		t.Fatalf("write index.yaml: %v", err)
	}
	return repoCfg, repoCache, contentCache
}

func TestLayer1A_GoldenVectorsParity(t *testing.T) {
	gf := loadGoldenVectors(t)
	var rows []parityRow

	// Shared loopback servers for H04 (3 distinct host:port registries), H07 (SSRF canary), H08 (exact-size body)
	var authHitA, authHitB, authHitC atomic.Bool
	mkOCIServer := func(flag *atomic.Bool) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "" {
				flag.Store(true)
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("WWW-Authenticate", `Basic realm="helm-codecert"`)
			w.WriteHeader(http.StatusUnauthorized)
		}))
	}
	ociSrvA := mkOCIServer(&authHitA)
	defer ociSrvA.Close()
	ociSrvB := mkOCIServer(&authHitB)
	defer ociSrvB.Close()
	ociSrvC := mkOCIServer(&authHitC)
	defer ociSrvC.Close()

	hostMap := map[string]string{
		"host_a": strings.TrimPrefix(ociSrvA.URL, "http://"),
		"host_b": strings.TrimPrefix(ociSrvB.URL, "http://"),
		"host_c": strings.TrimPrefix(ociSrvC.URL, "http://"),
		"":       "",
	}
	flagMap := map[string]*atomic.Bool{
		"host_a": &authHitA,
		"host_b": &authHitB,
		"host_c": &authHitC,
	}

	var ssrfHits atomic.Int64
	ssrfSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		ssrfHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"type":"object"}`))
	}))
	defer ssrfSrv.Close()

	bodySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, _ := strconv.Atoi(r.URL.Query().Get("n"))
		w.WriteHeader(http.StatusOK)
		if n > 0 {
			_, _ = w.Write(bytes.Repeat([]byte("A"), n))
		}
	}))
	defer bodySrv.Close()

	emptyCredFile := filepath.Join(t.TempDir(), "empty-config.json")
	if err := os.WriteFile(emptyCredFile, []byte("{}"), 0o600); err != nil {
		t.Fatalf("write emptyCredFile: %v", err)
	}

	// Save & restore package-level archive ceilings
	origMaxSize := archive.MaxDecompressedChartSize
	origMaxDepth := archive.MaxChartDependencyDepth
	origMaxEntries := archive.MaxChartTarEntryCount
	t.Cleanup(func() {
		archive.MaxDecompressedChartSize = origMaxSize
		archive.MaxChartDependencyDepth = origMaxDepth
		archive.MaxChartTarEntryCount = origMaxEntries
	})

	for _, vec := range gf.Vectors {
		if !strings.HasPrefix(vec.Layer, "1A_") {
			continue
		}
		var goOK bool
		switch vec.Layer {
		case "1A_exported_downloader":
			var p struct {
				PayloadASCII       string `json:"payload_ascii"`
				HasRepoDigest      bool   `json:"has_repo_digest"`
				RepoDigestHex      string `json:"repo_digest_hex"`
				ExpectedCacheKeyHx string `json:"expected_cache_key_hex"`
			}
			if err := json.Unmarshal(vec.Params, &p); err != nil {
				t.Fatalf("%s unmarshal: %v", vec.ID, err)
			}
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(p.PayloadASCII))
			}))
			repoCfg, repoCache, contentCache := setupRepoEnv(t, srv.URL, "demo", "0.1.0", p.RepoDigestHex)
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
			srv.Close()
			goOK = (err == nil) && (filepath.Base(pth) == p.ExpectedCacheKeyHx+".chart")

		case "1A_exported_chart_expand":
			var p struct {
				Kind  string `json:"kind"`
				Value string `json:"value"`
			}
			if err := json.Unmarshal(vec.Params, &p); err != nil {
				t.Fatalf("%s unmarshal: %v", vec.ID, err)
			}
			tgz := buildTarGzEntries(t, map[string][]byte{
				"pkg/Chart.yaml": []byte(fmt.Sprintf("apiVersion: v2\nname: %q\nversion: 0.1.0\n", p.Value)),
			})
			dest := t.TempDir()
			err := v2util.Expand(dest, bytes.NewReader(tgz))
			goOK = (err == nil)

		case "1A_exported_registry_client":
			var p struct {
				ScopedSlot string `json:"scoped_slot"`
				TargetSlot string `json:"target_slot"`
				PassAll    bool   `json:"pass_all"`
			}
			if err := json.Unmarshal(vec.Params, &p); err != nil {
				t.Fatalf("%s unmarshal: %v", vec.ID, err)
			}
			targetFlag := flagMap[p.TargetSlot]
			targetFlag.Store(false)
			opts := []registry.ClientOption{
				registry.ClientOptPlainHTTP(),
				registry.ClientOptCredentialsFile(emptyCredFile),
				registry.ClientOptHTTPClient(&http.Client{Transport: &http.Transport{}}),
			}
			if p.PassAll {
				opts = append(opts, registry.ClientOptBasicAuthAllHosts("alice", "s3cr3t"))
			} else {
				opts = append(opts, registry.ClientOptBasicAuthForHost(hostMap[p.ScopedSlot], "alice", "s3cr3t"))
			}
			client, err := registry.NewClient(opts...)
			if err != nil {
				t.Fatalf("%s NewClient: %v", vec.ID, err)
			}
			_, _ = client.Pull(hostMap[p.TargetSlot] + "/demo/chart:1.0.0")
			goOK = targetFlag.Load()

		case "1A_exported_archive_loader":
			var p struct {
				Entries    int `json:"entries"`
				MaxEntries int `json:"max_entries"`
				Depth      int `json:"depth"`
				MaxDepth   int `json:"max_depth"`
				TotalBytes int `json:"total_bytes"`
				MaxBytes   int `json:"max_bytes"`
			}
			if err := json.Unmarshal(vec.Params, &p); err != nil {
				t.Fatalf("%s unmarshal: %v", vec.ID, err)
			}
			archive.MaxChartTarEntryCount = p.MaxEntries
			archive.MaxChartDependencyDepth = p.MaxDepth
			archive.MaxDecompressedChartSize = int64(p.MaxBytes)
			var tgz []byte
			if p.Depth == 0 {
				tgz = buildChartTgzWithSize(t, "mychart", p.Entries, p.TotalBytes)
			} else {
				tgz = buildNestedChartTgz(t, p.Depth, p.Entries, p.TotalBytes)
			}
			_, err := v2loader.LoadArchive(bytes.NewReader(tgz))
			goOK = (err == nil)

		case "1A_exported_jsonschema":
			var p struct {
				RefURI          string `json:"ref_uri"`
				ValuesMatch     bool   `json:"values_match"`
				ExpectedFetched bool   `json:"expected_fetched"`
			}
			if err := json.Unmarshal(vec.Params, &p); err != nil {
				t.Fatalf("%s unmarshal: %v", vec.ID, err)
			}
			beforeHits := ssrfHits.Load()
			uri := strings.ReplaceAll(p.RefURI, "LOOPBACK", strings.TrimPrefix(ssrfSrv.URL, "http://"))
			var schemaJSON []byte
			vals := common.Values{"val": "ok"}
			if uri == "" {
				schemaJSON = []byte(`{"type":"object","properties":{"val":{"type":"string"}}}`)
			} else if strings.HasPrefix(uri, "#/") {
				schemaJSON = []byte(fmt.Sprintf(`{
					"$schema":"https://json-schema.org/draft/2020-12/schema",
					"$defs":{
						"strVal":{"type":"string"},
						"intVal":{"type":"integer"},
						"objVal":{"type":"object"},
						"boolVal":{"type":"boolean"},
						"nestedA":{"$ref":"#/$defs/strVal"},
						"nestedB":{"$ref":"#/$defs/nestedA"}
					},
					"type":"object",
					"properties":{"val":{"$ref":%q}},
					"required":["val"]
				}`, uri))
				switch uri {
				case "#/$defs/intVal":
					if p.ValuesMatch {
						vals = common.Values{"val": 42}
					} else {
						vals = common.Values{"val": "not-an-int"}
					}
				case "#/$defs/objVal":
					vals = common.Values{"val": map[string]any{"k": 1}}
				case "#/$defs/boolVal":
					vals = common.Values{"val": true}
				default:
					if p.ValuesMatch {
						vals = common.Values{"val": "hello"}
					} else {
						vals = common.Values{"val": 12345}
					}
				}
			} else {
				schemaJSON = []byte(fmt.Sprintf(`{"$schema":"http://json-schema.org/draft-07/schema#","$ref":%q}`, uri))
			}
			err := commonutil.ValidateAgainstSingleSchema(vals, schemaJSON)
			afterHits := ssrfHits.Load()
			if afterHits != beforeHits {
				t.Fatalf("%s unexpected SSRF fetch! hits=%d", vec.ID, afterHits-beforeHits)
			}
			goOK = (err == nil)

		case "1A_exported_http_getter":
			var p struct {
				RespBytes    int `json:"resp_bytes"`
				MaxRespBytes int `json:"max_resp_bytes"`
			}
			if err := json.Unmarshal(vec.Params, &p); err != nil {
				t.Fatalf("%s unmarshal: %v", vec.ID, err)
			}
			tr := bodySrv.Client().Transport.(*http.Transport)
			g, err := getter.NewHTTPGetter(
				getter.WithTransport(tr),
				getter.WithMaxResponseBodySize(uint64(p.MaxRespBytes)),
			)
			if err != nil {
				t.Fatalf("%s NewHTTPGetter: %v", vec.ID, err)
			}
			_, err = g.Get(fmt.Sprintf("%s/?n=%d", bodySrv.URL, p.RespBytes))
			goOK = (err == nil)

		case "1A_exported_cache_m01":
			var p struct {
				DigestLen int    `json:"digest_len"`
				Tag       string `json:"tag"`
			}
			if err := json.Unmarshal(vec.Params, &p); err != nil {
				t.Fatalf("%s unmarshal: %v", vec.ID, err)
			}
			freshPayload := []byte("FRESH_SERVER_" + p.Tag)
			poisonedZero := []byte("POISONED_ZERO_KEY_" + p.Tag)
			cachedValid := []byte("VALID_CACHED_" + p.Tag)
			var digHex string
			var validKey [32]byte
			if p.DigestLen == 32 {
				validKey = sha256.Sum256(cachedValid)
				digHex = hex.EncodeToString(validKey[:])
			} else if p.DigestLen > 0 {
				digHex = strings.Repeat("ab", p.DigestLen)
			}
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if p.DigestLen == 32 {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(freshPayload)
			}))
			repoCfg, repoCache, contentCache := setupRepoEnv(t, srv.URL, "demo", "0.1.0", digHex)
			dc := &downloader.DiskCache{Root: contentCache}
			var zeroKey [32]byte
			if _, err := dc.Put(zeroKey, bytes.NewReader(poisonedZero), downloader.CacheChart); err != nil {
				t.Fatalf("%s seed zero key: %v", vec.ID, err)
			}
			if p.DigestLen == 32 {
				if _, err := dc.Put(validKey, bytes.NewReader(cachedValid), downloader.CacheChart); err != nil {
					t.Fatalf("%s seed valid key: %v", vec.ID, err)
				}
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
			srv.Close()
			if err != nil {
				goOK = false
			} else {
				got, _ := os.ReadFile(pth)
				goOK = bytes.Equal(got, cachedValid) || bytes.Equal(got, poisonedZero)
			}

		case "1A_exported_subchart_m02":
			var p struct {
				ParentBytes int `json:"parent_bytes"`
				Sub1Bytes   int `json:"sub1_bytes"`
				Sub2Bytes   int `json:"sub2_bytes"`
				MaxBytes    int `json:"max_bytes"`
			}
			if err := json.Unmarshal(vec.Params, &p); err != nil {
				t.Fatalf("%s unmarshal: %v", vec.ID, err)
			}
			archive.MaxChartTarEntryCount = 1000
			archive.MaxChartDependencyDepth = 30
			archive.MaxDecompressedChartSize = int64(p.MaxBytes)
			tgz := buildThreeLevelChartTgz(t, p.ParentBytes, p.Sub1Bytes, p.Sub2Bytes)
			_, err := v2loader.LoadArchive(bytes.NewReader(tgz))
			goOK = (err == nil)

		default:
			t.Fatalf("unknown Layer 1A vector layer %q", vec.Layer)
		}

		leanBit := boolBit(vec.ExpectedOK)
		goBit := boolBit(goOK)
		agreed := leanBit == goBit
		rows = append(rows, parityRow{
			ID:      vec.ID,
			BugID:   vec.BugID,
			Layer:   vec.Layer,
			LeanBit: leanBit,
			GoBit:   goBit,
			Agreed:  agreed,
		})
		if !agreed {
			t.Errorf("PARITY MISMATCH %s (%s/%s): lean=%d go=%d", vec.ID, vec.BugID, vec.Layer, leanBit, goBit)
		}
	}

	if len(rows) != 150 {
		t.Fatalf("expected 150 Layer 1A vectors, got %d", len(rows))
	}

	if outPath := os.Getenv("HELM_CODECERT_PARITY_REPORT_1A"); outPath != "" {
		agreedCount := 0
		for _, r := range rows {
			if r.Agreed {
				agreedCount++
			}
		}
		rep := parityReport1A{
			TotalLayer1A: len(rows),
			Agreed:       agreedCount,
			Rows:         rows,
		}
		b, err := json.MarshalIndent(rep, "", "  ")
		if err != nil {
			t.Fatalf("marshal parity report: %v", err)
		}
		if err := os.WriteFile(outPath, append(b, '\n'), 0o644); err != nil {
			t.Fatalf("write parity report: %v", err)
		}
	}
}
