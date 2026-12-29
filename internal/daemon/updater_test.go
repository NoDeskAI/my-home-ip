package daemon

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"my-home-ip/internal/model"
)

func TestParseGHDeviceFlowLineAndEnvFilter(t *testing.T) {
	code1, url1 := parseGHDeviceFlowLine("! First copy your one-time code: ABCD-1234")
	if code1 != "ABCD-1234" || url1 != "" {
		t.Fatalf("expected code ABCD-1234, got code=%q url=%q", code1, url1)
	}

	code2, url2 := parseGHDeviceFlowLine("\x1b[33m!\x1b[0m One-time code (\x1b[1mWXYZ-5678\x1b[0m) copied to clipboard")
	if code2 != "WXYZ-5678" || url2 != "" {
		t.Fatalf("expected ANSI-stripped code WXYZ-5678, got code=%q url=%q", code2, url2)
	}

	code3, url3 := parseGHDeviceFlowLine("Open this URL to continue in your web browser: https://github.com/login/device")
	if code3 != "" || url3 != "https://github.com/login/device" {
		t.Fatalf("expected verification URL, got code=%q url=%q", code3, url3)
	}

	filtered := filterAndMergeGHEnv(
		[]string{
			"PATH=/usr/bin",
			"GH_TOKEN=old_env_tok",
			"GITHUB_TOKEN=old_gh_tok",
			"HTTPS_PROXY=http://127.0.0.1:1",
		},
		"/tmp/mock-home",
		[]string{"HTTPS_PROXY=http://127.0.0.1:21902"},
		true,
	)
	joined := strings.Join(filtered, "\n")
	if strings.Contains(joined, "GH_TOKEN=") || strings.Contains(joined, "GITHUB_TOKEN=") {
		t.Fatalf("expected GH_TOKEN and GITHUB_TOKEN stripped for gh auth login, got:\n%s", joined)
	}
	if strings.Contains(joined, "127.0.0.1:1") || !strings.Contains(joined, "HTTPS_PROXY=http://127.0.0.1:21902") {
		t.Fatalf("expected explicit proxy to replace dead loopback proxy, got:\n%s", joined)
	}
	if !strings.Contains(joined, "GH_PROMPT_DISABLED=1") || !strings.Contains(joined, "NO_COLOR=1") {
		t.Fatalf("expected GH_PROMPT_DISABLED=1 and NO_COLOR=1 in env, got:\n%s", joined)
	}
}

func TestGHLoginDeviceFlowAndAutoCheck(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell mock gh binary test runs on darwin/linux")
	}

	tmpDir := t.TempDir()
	tokenFile := filepath.Join(tmpDir, "gh_token_state")
	gateFile := filepath.Join(tmpDir, "browser_authorized_gate")
	mockGH := filepath.Join(tmpDir, "gh")

	script := `#!/bin/sh
if [ "$1" = "auth" ] && [ "$2" = "token" ]; then
  if [ -f "` + tokenFile + `" ]; then
    cat "` + tokenFile + `"
    exit 0
  fi
  exit 1
fi
if [ "$1" = "auth" ] && [ "$2" = "login" ]; then
  if [ -n "$GH_TOKEN" ] || [ -n "$GITHUB_TOKEN" ]; then
    echo "GH_TOKEN env blocks login" >&2
    exit 1
  fi
  echo "! First copy your one-time code: 9F2A-7C4E" >&2
  echo "Open this URL to continue in your web browser: https://github.com/login/device" >&2
  i=0
  while [ $i -lt 80 ]; do
    if [ -f "` + gateFile + `" ]; then
      printf "gho_mock_device_flow_token" > "` + tokenFile + `"
      echo "✓ Authentication complete." >&2
      exit 0
    fi
    sleep 0.05
    i=$((i + 1))
  done
  exit 1
fi
exit 1
`
	if err := os.WriteFile(mockGH, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	ghAPISrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer gho_mock_device_flow_token" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"message":"Bad credentials"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[{
			"tag_name": "v9.9.1",
			"name": "v9.9.1",
			"body": "Mock release via gh login",
			"draft": false,
			"prerelease": false,
			"published_at": "2026-12-07T08:00:00Z",
			"html_url": "https://github.com/NoDeskAI/my-home-ip/releases/tag/v9.9.1",
			"assets": [
				{"id": 1, "name": "MyHomeIP-v9.9.1-macos-arm64.zip", "url": "http://127.0.0.1/a.zip", "size": 1024},
				{"id": 2, "name": "MyHomeIP-v9.9.1-windows-amd64.zip", "url": "http://127.0.0.1/b.zip", "size": 1024}
			]
		}]`))
	}))
	defer ghAPISrv.Close()

	store, err := model.NewStore(filepath.Join(tmpDir, "cfg"))
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(store, "", tmpDir)
	defer srv.Shutdown()
	srv.Updater().ConfigureForTest(ghAPISrv.URL, filepath.Join(tmpDir, "MyHomeIP.app"))
	srv.Updater().SetGHBinaryForTest(mockGH)

	apiSrv := httptest.NewServer(srv.Handler())
	defer apiSrv.Close()

	call := func(method, path string) (int, UpdateStatus) {
		t.Helper()
		req, _ := http.NewRequest(method, apiSrv.URL+path, nil)
		req.Header.Set("X-MyHomeIP-Token", store.Token())
		resp, reqErr := http.DefaultClient.Do(req)
		if reqErr != nil {
			t.Fatal(reqErr)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		var st UpdateStatus
		_ = json.Unmarshal(b, &st)
		return resp.StatusCode, st
	}

	// Initially gh is installed, not logged in
	_, initSt := call(http.MethodGet, "/api/update")
	if !initSt.GHInstalled || initSt.AuthSource != "none" {
		t.Fatalf("expected gh_installed=true auth_source=none, got %+v", initSt)
	}

	// Start gh login -> should surface device code 9F2A-7C4E and verification URL
	t.Setenv("GH_TOKEN", "should_be_stripped_during_login")
	code, loginSt := call(http.MethodPost, "/api/update/gh-login")
	if code != http.StatusOK {
		t.Fatalf("expected 200 from /api/update/gh-login, got %d", code)
	}
	if loginSt.GHUserCode != "9F2A-7C4E" || loginSt.GHLoginPhase != "waiting_browser" || loginSt.GHVerificationURL != "https://github.com/login/device" {
		t.Fatalf("expected waiting_browser with 9F2A-7C4E, got %+v", loginSt)
	}

	// Test cancel endpoint cleanly resets to idle
	_, cancelSt := call(http.MethodPost, "/api/update/gh-login/cancel")
	if cancelSt.GHLoginPhase != "idle" || cancelSt.GHUserCode != "" {
		t.Fatalf("expected idle after cancel, got %+v", cancelSt)
	}

	// Restart login and simulate user completing browser authorization
	_, loginSt2 := call(http.MethodPost, "/api/update/gh-login")
	if loginSt2.GHUserCode != "9F2A-7C4E" {
		t.Fatalf("expected device code on second login start, got %+v", loginSt2)
	}
	t.Setenv("GH_TOKEN", "")
	if err := os.WriteFile(gateFile, []byte("ok"), 0o600); err != nil {
		t.Fatal(err)
	}

	deadline := time.Now().Add(4 * time.Second)
	var finalSt UpdateStatus
	for time.Now().Before(deadline) {
		_, finalSt = call(http.MethodGet, "/api/update")
		if finalSt.GHLoginPhase == "succeeded" && finalSt.AuthSource == "gh_cli" && finalSt.HasUpdate && finalSt.LatestVersion == "9.9.1" {
			break
		}
		time.Sleep(80 * time.Millisecond)
	}
	if finalSt.GHLoginPhase != "succeeded" || finalSt.AuthSource != "gh_cli" || !finalSt.HasUpdate || finalSt.LatestVersion != "9.9.1" {
		t.Fatalf("expected automatic post-login update check to find v9.9.1 via gh_cli, got %+v", finalSt)
	}
}

func TestSanitizeUpdateErrorAndDigestFallback(t *testing.T) {
	rawErr := errors.New(`下载 SHA256 校验文件失败: Get "https://release-assets.githubusercontent.com/github-production-release-asset/123/456?sp=r&sig=secret&jwt=eyJ0eXAiOiJKV1Q": context deadline exceeded`)
	cleaned := sanitizeUpdateError(rawErr)
	if strings.Contains(cleaned, "jwt=") || strings.Contains(cleaned, "sig=") {
		t.Fatalf("expected signed query params stripped from error, got %q", cleaned)
	}
	if !strings.Contains(cleaned, "https://release-assets.githubusercontent.com/github-production-release-asset/123/456") ||
		!strings.Contains(cleaned, "context deadline exceeded") {
		t.Fatalf("expected host/path and error cause preserved, got %q", cleaned)
	}

	wantDigest := "0d8dba40fd592848f9b3e1880889a8f382b7342c92a5353b218be23bb3fffb19"
	got := parseExpectedSHA256("", "MyHomeIP-v2.2.17-windows-amd64.zip", "sha256:"+wantDigest)
	if got != wantDigest {
		t.Fatalf("expected fallback to GitHub API sha256 digest %q, got %q", wantDigest, got)
	}
}

func TestSelectMatchingZipAssetDualPlatformRelease(t *testing.T) {
	assets := []ghReleaseAsset{
		{ID: 1, Name: "MyHomeIP-v2.2.14-macos-arm64.dmg", Size: 100},
		{ID: 2, Name: "MyHomeIP-v2.2.14-macos-arm64.zip", Size: 200},
		{ID: 3, Name: "MyHomeIP-v2.2.14-windows-amd64.zip", Size: 300},
		{ID: 4, Name: "MyHomeIP-v2.2.14-windows-amd64-setup.exe", Size: 400},
		{ID: 5, Name: "SHA256SUMS.txt", Size: 50},
	}

	macArm, sums, ok := SelectMatchingZipAssetForOS(assets, "darwin", "arm64")
	if !ok || sums == nil || macArm.Name != "MyHomeIP-v2.2.14-macos-arm64.zip" {
		t.Fatalf("darwin/arm64 mismatch: ok=%v asset=%q sums=%v", ok, macArm.Name, sums)
	}

	// Even on an Intel Mac (darwin/amd64), it must NEVER accidentally select windows-amd64.zip!
	macIntel, _, ok := SelectMatchingZipAssetForOS(assets, "darwin", "amd64")
	if !ok || macIntel.Name != "MyHomeIP-v2.2.14-macos-arm64.zip" {
		t.Fatalf("darwin/amd64 should fall back to macOS zip (never windows zip), got ok=%v asset=%q", ok, macIntel.Name)
	}

	winAmd, sumsWin, ok := SelectMatchingZipAssetForOS(assets, "windows", "amd64")
	if !ok || sumsWin == nil || winAmd.Name != "MyHomeIP-v2.2.14-windows-amd64.zip" {
		t.Fatalf("windows/amd64 mismatch: ok=%v asset=%q sums=%v", ok, winAmd.Name, sumsWin)
	}

	// Windows client checking an older macOS-only release must report ok=false instead of downloading macOS .app!
	macOnly := []ghReleaseAsset{
		{ID: 10, Name: "MyHomeIP-v2.2.13-macos-arm64.zip", Size: 200},
	}
	if _, _, winOnMacOnly := SelectMatchingZipAssetForOS(macOnly, "windows", "amd64"); winOnMacOnly {
		t.Fatalf("windows/amd64 must reject macOS-only release zip")
	}
}

func TestSystemCacheMeasureAndClearPreservesConfig(t *testing.T) {
	tmpHome := t.TempDir()
	cfgDir := filepath.Join(tmpHome, "cfg")
	store, err := model.NewStore(cfgDir)
	if err != nil {
		t.Fatal(err)
	}
	logFile := filepath.Join(cfgDir, "sing-box.log")
	cacheDB := filepath.Join(cfgDir, "cache.db")
	if err := os.WriteFile(logFile, []byte(strings.Repeat("x", 4096)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cacheDB, []byte(strings.Repeat("y", 2048)), 0o600); err != nil {
		t.Fatal(err)
	}

	srv := NewServer(store, "", tmpHome)
	defer srv.Shutdown()
	apiSrv := httptest.NewServer(srv.Handler())
	defer apiSrv.Close()

	reqGet, _ := http.NewRequest(http.MethodGet, apiSrv.URL+"/api/system/cache", nil)
	reqGet.Header.Set("X-MyHomeIP-Token", store.Token())
	respGet, err := http.DefaultClient.Do(reqGet)
	if err != nil {
		t.Fatal(err)
	}
	defer respGet.Body.Close()
	var before struct {
		CacheBytes int64  `json:"cache_bytes"`
		ConfigDir  string `json:"config_dir"`
	}
	_ = json.NewDecoder(respGet.Body).Decode(&before)
	if before.CacheBytes < 6144 || before.ConfigDir != cfgDir {
		t.Fatalf("expected cache_bytes >= 6144 and config_dir=%q, got %+v", cfgDir, before)
	}

	reqPost, _ := http.NewRequest(http.MethodPost, apiSrv.URL+"/api/system/cache", nil)
	reqPost.Header.Set("X-MyHomeIP-Token", store.Token())
	respPost, err := http.DefaultClient.Do(reqPost)
	if err != nil {
		t.Fatal(err)
	}
	defer respPost.Body.Close()
	var after struct {
		FreedBytes int64 `json:"freed_bytes"`
	}
	_ = json.NewDecoder(respPost.Body).Decode(&after)
	if after.FreedBytes < 6144 {
		t.Fatalf("expected freed_bytes >= 6144, got %d", after.FreedBytes)
	}
	if st, sErr := os.Stat(logFile); sErr != nil || st.Size() != 0 {
		t.Fatalf("expected sing-box.log truncated to 0 bytes, err=%v st=%v", sErr, st)
	}
	if _, sErr := os.Stat(cacheDB); !errors.Is(sErr, os.ErrNotExist) {
		t.Fatalf("expected cache.db removed, got err=%v", sErr)
	}
	// Crucial safety check: config.json and api.token must remain intact
	if _, sErr := os.Stat(filepath.Join(cfgDir, "config.json")); sErr != nil {
		t.Fatalf("config.json must never be touched by clear-cache: %v", sErr)
	}
	if _, sErr := os.Stat(filepath.Join(cfgDir, "api.token")); sErr != nil {
		t.Fatalf("api.token must never be touched by clear-cache: %v", sErr)
	}
}

func buildTestAppZip(t *testing.T, daemonPayload string) ([]byte, string) {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	addFile := func(name, body string) {
		fw, err := zw.CreateHeader(&zip.FileHeader{
			Name:   name,
			Method: zip.Deflate,
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fw.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if runtime.GOOS == "windows" {
		addFile("MyHomeIP/myhomeipd.exe", daemonPayload)
		addFile("MyHomeIP/MyHomeIP.exe", "ui-"+daemonPayload)
	} else {
		addFile("MyHomeIP.app/Contents/MacOS/myhomeipd", daemonPayload)
		addFile("MyHomeIP.app/Contents/MacOS/MyHomeIP", "ui-"+daemonPayload)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	raw := buf.Bytes()
	sum := sha256.Sum256(raw)
	return raw, hex.EncodeToString(sum[:])
}

func TestMultiVersionDeltaAndTargetVersionInstall(t *testing.T) {
	tmpDir := t.TempDir()
	targetApp := filepath.Join(tmpDir, "MyHomeIP.app")
	if runtime.GOOS == "windows" {
		targetApp = filepath.Join(tmpDir, "MyHomeIP")
		if err := os.MkdirAll(targetApp, 0o755); err != nil {
			t.Fatal(err)
		}
		_ = os.WriteFile(filepath.Join(targetApp, "myhomeipd.exe"), []byte("ver-1.0.1"), 0o755)
		_ = os.WriteFile(filepath.Join(targetApp, "MyHomeIP.exe"), []byte("ui-ver-1.0.1"), 0o755)
	} else {
		if err := os.MkdirAll(filepath.Join(targetApp, "Contents/MacOS"), 0o755); err != nil {
			t.Fatal(err)
		}
		_ = os.WriteFile(filepath.Join(targetApp, "Contents/MacOS/myhomeipd"), []byte("ver-1.0.1"), 0o755)
		_ = os.WriteFile(filepath.Join(targetApp, "Contents/MacOS/MyHomeIP"), []byte("ui-ver-1.0.1"), 0o755)
	}

	zips := map[string][]byte{}
	shas := map[string]string{}
	for _, v := range []string{"1.0.0", "1.0.1", "1.0.2", "1.0.3", "1.0.4"} {
		raw, sha := buildTestAppZip(t, "daemon-v"+v)
		zips[v] = raw
		shas[v] = sha
	}

	assetNameFor := func(v string) string {
		if runtime.GOOS == "windows" {
			return "MyHomeIP-v" + v + "-windows-amd64.zip"
		}
		return "MyHomeIP-v" + v + "-macos-arm64.zip"
	}

	var srvURL string
	ghSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/repos/") {
			var rels []ghReleaseItem
			for _, v := range []string{"1.0.4", "1.0.3", "1.0.2", "1.0.1", "1.0.0"} {
				an := assetNameFor(v)
				rels = append(rels, ghReleaseItem{
					TagName:     "v" + v,
					Name:        "v" + v,
					Body:        "Changelog for version " + v,
					PublishedAt: "2026-12-07T08:00:00Z",
					Assets: []ghReleaseAsset{
						{
							ID:     1,
							Name:   an,
							URL:    srvURL + "/asset/" + v,
							Size:   int64(len(zips[v])),
							Digest: "sha256:" + shas[v],
						},
					},
				})
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(rels)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/asset/") {
			v := strings.TrimPrefix(r.URL.Path, "/asset/")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(zips[v])
			return
		}
		http.NotFound(w, r)
	}))
	defer ghSrv.Close()
	srvURL = ghSrv.URL

	store, err := model.NewStore(filepath.Join(tmpDir, "cfg"))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = store.Update(func(c *model.AppConfig) error {
		c.Update.GitHubToken = "ghp_test_token"
		return nil
	})
	srv := NewServer(store, "", tmpDir)
	defer srv.Shutdown()
	srv.Updater().ConfigureForTest(ghSrv.URL, targetApp)
	srv.Updater().SetCurrentVersionForTest("1.0.1")

	apiSrv := httptest.NewServer(srv.Handler())
	defer apiSrv.Close()

	call := func(method, path, body string) (int, []byte) {
		t.Helper()
		var rdr io.Reader
		if body != "" {
			rdr = strings.NewReader(body)
		}
		req, _ := http.NewRequest(method, apiSrv.URL+path, rdr)
		req.Header.Set("X-MyHomeIP-Token", store.Token())
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, reqErr := http.DefaultClient.Do(req)
		if reqErr != nil {
			t.Fatal(reqErr)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, b
	}

	// 1. Check updates from v1.0.1 -> behind_count must be 3 (1.0.4, 1.0.3, 1.0.2), none lost!
	code, raw := call(http.MethodPost, "/api/update/check", `{}`)
	if code != http.StatusOK {
		t.Fatalf("check failed: %d %s", code, string(raw))
	}
	var st UpdateStatus
	_ = json.Unmarshal(raw, &st)
	if st.BehindCount != 3 || st.LatestVersion != "1.0.4" || len(st.Releases) != 5 {
		t.Fatalf("expected behind_count=3 latest=1.0.4 len(releases)=5, got %+v", st)
	}
	for _, mustHave := range []string{"Changelog for version 1.0.4", "Changelog for version 1.0.3", "Changelog for version 1.0.2"} {
		if !strings.Contains(st.ReleaseNotes, mustHave) {
			t.Fatalf("expected aggregated release_notes to contain %q, got:\n%s", mustHave, st.ReleaseNotes)
		}
	}
	if st.Releases[0].Relation != "newer" || !st.Releases[0].IsLatest || st.Releases[3].Relation != "current" || st.Releases[4].Relation != "older" {
		t.Fatalf("unexpected release relations: %+v", st.Releases)
	}

	// 2. Installing current version 1.0.1 must be rejected cleanly
	codeCur, _ := call(http.MethodPost, "/api/update/apply", `{"target_version":"1.0.1"}`)
	if codeCur != http.StatusBadRequest {
		t.Fatalf("expected 400 when target_version == current_version, got %d", codeCur)
	}

	// 3. Install specified intermediate version v1.0.3 (instead of latest v1.0.4)
	codeMid, rawMid := call(http.MethodPost, "/api/update/apply", `{"target_version":"1.0.3"}`)
	if codeMid != http.StatusOK {
		t.Fatalf("expected 200 installing target_version 1.0.3, got %d: %s", codeMid, string(rawMid))
	}
	daemonFile := filepath.Join(targetApp, "Contents/MacOS/myhomeipd")
	if runtime.GOOS == "windows" {
		daemonFile = filepath.Join(targetApp, "myhomeipd.exe")
	}
	installedBytes, err := os.ReadFile(daemonFile)
	if err != nil || string(installedBytes) != "daemon-v1.0.3" {
		t.Fatalf("expected daemon-v1.0.3 installed, got %q (err=%v)", string(installedBytes), err)
	}

	// 4. Roll back to specified older version v1.0.0
	codeOld, rawOld := call(http.MethodPost, "/api/update/apply", `{"target_version":"1.0.0"}`)
	if codeOld != http.StatusOK {
		t.Fatalf("expected 200 switching to older target_version 1.0.0, got %d: %s", codeOld, string(rawOld))
	}
	installedOld, err := os.ReadFile(daemonFile)
	if err != nil || string(installedOld) != "daemon-v1.0.0" {
		t.Fatalf("expected daemon-v1.0.0 installed after rollback, got %q (err=%v)", string(installedOld), err)
	}

	// 5. When local current_version (1.0.5) is ahead of all published GitHub Releases (max 1.0.4):
	//    - LatestVersion must stay 1.0.5 (never 1.0.4)
	//    - Older release 1.0.4 must NOT be badged IsLatest=true
	//    - Default /api/update/apply without explicit target_version must reject rather than downgrade
	srv.Updater().SetCurrentVersionForTest("1.0.5")
	codeAhead, rawAhead := call(http.MethodPost, "/api/update/check", `{}`)
	if codeAhead != http.StatusOK {
		t.Fatalf("ahead check failed: %d %s", codeAhead, string(rawAhead))
	}
	var stAhead UpdateStatus
	_ = json.Unmarshal(rawAhead, &stAhead)
	if stAhead.HasUpdate || stAhead.BehindCount != 0 || stAhead.LatestVersion != "1.0.5" {
		t.Fatalf("expected has_update=false behind_count=0 latest=1.0.5 when local is ahead, got %+v", stAhead)
	}
	if stAhead.LastCheckedUnix <= 0 {
		t.Fatalf("expected positive last_checked_unix, got %d", stAhead.LastCheckedUnix)
	}
	if stAhead.ReleaseNotes != "" || stAhead.AssetName != "" {
		t.Fatalf("expected empty top-level release_notes/asset_name when local is ahead, got notes=%q asset=%q", stAhead.ReleaseNotes, stAhead.AssetName)
	}
	for _, rel := range stAhead.Releases {
		if rel.Relation != "older" || rel.IsLatest {
			t.Fatalf("expected all remote releases to be relation=older and is_latest=false when local=1.0.5, got %+v", rel)
		}
	}
	codeDefApply, _ := call(http.MethodPost, "/api/update/apply", `{}`)
	if codeDefApply != http.StatusBadRequest {
		t.Fatalf("expected 400 when applying default update while local is ahead, got %d", codeDefApply)
	}
}

func TestUpdaterSingleFlightSnapshotZeroSubprocessDuringDownloadAndActiveCheckGuard(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell mock gh binary test runs on darwin/linux")
	}

	tmpDir := t.TempDir()
	targetApp := filepath.Join(tmpDir, "MyHomeIP.app")
	if err := os.MkdirAll(filepath.Join(targetApp, "Contents/MacOS"), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(targetApp, "Contents/MacOS/myhomeipd"), []byte("ver-2.3.0"), 0o755)
	_ = os.WriteFile(filepath.Join(targetApp, "Contents/MacOS/MyHomeIP"), []byte("ui-ver-2.3.0"), 0o755)

	// Slow mock `gh` binary simulating an expired macOS Keychain token (250ms per invocation, exit 1).
	ghCallsLog := filepath.Join(tmpDir, "gh_calls.log")
	mockGH := filepath.Join(tmpDir, "gh")
	ghScript := "#!/bin/sh\nif [ \"$1\" = \"auth\" ] && [ \"$2\" = \"token\" ]; then\n  echo call >> \"" + ghCallsLog + "\"\n  sleep 0.25\n  exit 1\nfi\nexit 1\n"
	if err := os.WriteFile(mockGH, []byte(ghScript), 0o755); err != nil {
		t.Fatal(err)
	}
	countGHCalls := func() int {
		b, err := os.ReadFile(ghCallsLog)
		if err != nil || len(b) == 0 {
			return 0
		}
		return len(strings.Split(strings.TrimSpace(string(b)), "\n"))
	}

	// Build a multi-chunk (~600 KB) valid .app zip so download progress advances through intermediate percentages.
	bigPayload := "daemon-v3.0.10-" + strings.Repeat("Z", 600*1024)
	zipRaw, zipSHA := buildTestAppZip(t, bigPayload)

	halfSentCh := make(chan struct{})
	resumeDownloadCh := make(chan struct{})
	var closeResumeOnce sync.Once
	defer closeResumeOnce.Do(func() { close(resumeDownloadCh) })
	var halfOnce sync.Once
	var checkEnteredCh = make(chan struct{}, 4)
	var releaseCheckCh = make(chan struct{})
	var closeReleaseOnce sync.Once
	defer closeReleaseOnce.Do(func() { close(releaseCheckCh) })
	var gateCheck atomic.Bool
	var forceCheck500 atomic.Bool

	var srvURL string
	ghSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/repos/") {
			if gateCheck.Load() {
				select {
				case checkEnteredCh <- struct{}{}:
				default:
				}
				<-releaseCheckCh
			}
			if forceCheck500.Load() {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(`{"message":"temporary error"}`))
				return
			}
			rels := []ghReleaseItem{
				{
					TagName:     "v3.0.10",
					Name:        "v3.0.10",
					Body:        "Smooth monotonic progress",
					PublishedAt: "2026-12-29T07:00:00Z",
					Assets: []ghReleaseAsset{
						{
							ID:                 1,
							Name:               "MyHomeIP-v3.0.10-macos-arm64.zip",
							URL:                srvURL + "/download/v3.0.10.zip",
							BrowserDownloadURL: srvURL + "/download/v3.0.10.zip",
							Size:               int64(len(zipRaw)),
							Digest:             "sha256:" + zipSHA,
						},
					},
				},
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(rels)
			return
		}
		if r.URL.Path == "/download/v3.0.10.zip" {
			w.Header().Set("Content-Length", jsonNumberString(len(zipRaw)))
			w.WriteHeader(http.StatusOK)
			flusher, _ := w.(http.Flusher)
			mid := len(zipRaw) / 2
			_, _ = w.Write(zipRaw[:mid])
			if flusher != nil {
				flusher.Flush()
			}
			halfOnce.Do(func() { close(halfSentCh) })
			<-resumeDownloadCh
			_, _ = w.Write(zipRaw[mid:])
			if flusher != nil {
				flusher.Flush()
			}
			return
		}
		http.NotFound(w, r)
	}))
	defer ghSrv.Close()
	srvURL = ghSrv.URL

	store, err := model.NewStore(filepath.Join(tmpDir, "cfg"))
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(store, "", tmpDir)
	defer srv.Shutdown()
	srv.Updater().ConfigureForTest(ghSrv.URL, targetApp)
	srv.Updater().SetGHBinaryForTest(mockGH)
	srv.Updater().SetCurrentVersionForTest("2.3.0")

	apiSrv := httptest.NewServer(srv.Handler())
	defer apiSrv.Close()

	getUpdate := func() (UpdateStatus, string) {
		req, _ := http.NewRequest(http.MethodGet, apiSrv.URL+"/api/update", nil)
		req.Header.Set("X-MyHomeIP-Token", store.Token())
		resp, reqErr := http.DefaultClient.Do(req)
		if reqErr != nil {
			t.Fatal(reqErr)
		}
		defer resp.Body.Close()
		cc := resp.Header.Get("Cache-Control")
		var st UpdateStatus
		_ = json.NewDecoder(resp.Body).Decode(&st)
		return st, cc
	}

	// 1. Cold-cache idle stampede test: 16 concurrent GET /api/update polls must invoke `gh auth token` ONLY ONCE
	//    and return Cache-Control: no-store.
	var wg sync.WaitGroup
	var gotNoStore atomic.Bool
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, cc := getUpdate()
			if strings.Contains(cc, "no-store") {
				gotNoStore.Store(true)
			}
		}()
	}
	wg.Wait()
	if !gotNoStore.Load() {
		t.Fatal("expected Cache-Control: no-store header on /api/update")
	}
	if calls := countGHCalls(); calls != 1 {
		t.Fatalf("expected single-flight ghTokenMu to invoke gh auth token exactly 1 time across 16 concurrent polls, got %d", calls)
	}

	// Seed release metadata, then start an in-flight background CheckForUpdates BEFORE kicking off download
	// so we verify a late CheckForUpdates completion never clobbers an active "downloading" pipeline.
	if _, cErr := srv.Updater().CheckForUpdates(context.Background()); cErr != nil {
		t.Fatalf("initial CheckForUpdates failed: %v", cErr)
	}

	gateCheck.Store(true)
	bgCheckDone := make(chan error, 1)
	go func() {
		_, cErr := srv.Updater().CheckForUpdates(context.Background())
		bgCheckDone <- cErr
	}()
	<-checkEnteredCh

	// Start download pipeline (ConfigureForTest sets skipRestart=true, so run it in a goroutine while gated mid-stream).
	applyDone := make(chan error, 1)
	go func() {
		applyDone <- srv.Updater().StartApplyUpdateVersion("3.0.10")
	}()
	<-halfSentCh

	// Wait until the first half chunk has updated progress_pct > 20
	deadline := time.Now().Add(2 * time.Second)
	var midSt UpdateStatus
	for time.Now().Before(deadline) {
		midSt, _ = getUpdate()
		if midSt.Phase == "downloading" && midSt.ProgressPct >= 20 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if midSt.Phase != "downloading" || midSt.ProgressPct < 20 || midSt.PipelineRunID == 0 || midSt.StateSeq == 0 {
		t.Fatalf("expected active downloading snapshot with progress>=20 and non-zero seq/runID, got %+v", midSt)
	}

	// 2. Active-download zero-subprocess test: invalidate gh cache while downloading and fire 16 concurrent polls.
	//    Zero `gh auth token` subprocesses may spawn while Phase == "downloading"!
	srv.Updater().InvalidateGHCache()
	callsBeforeActivePolls := countGHCalls()
	pollStart := time.Now()
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			st, _ := getUpdate()
			if st.Phase != "downloading" || st.ProgressPct < midSt.ProgressPct {
				t.Errorf("unexpected regressed snapshot during active download: %+v (want pct>=%d)", st, midSt.ProgressPct)
			}
		}()
	}
	wg.Wait()
	if elapsed := time.Since(pollStart); elapsed > 200*time.Millisecond {
		t.Fatalf("expected 16 pure-memory active-download snapshots under 200ms (mock gh sleeps 250ms), took %v", elapsed)
	}
	if callsAfter := countGHCalls(); callsAfter != callsBeforeActivePolls {
		t.Fatalf("expected 0 gh auth token subprocesses during active download, before=%d after=%d", callsBeforeActivePolls, callsAfter)
	}

	// 3. Release the in-flight CheckForUpdates (HTTP 200) -> MUST NOT clobber Phase="downloading" back to "idle"!
	gateCheck.Store(false)
	closeReleaseOnce.Do(func() { close(releaseCheckCh) })
	if bgErr := <-bgCheckDone; bgErr != nil {
		t.Fatalf("background CheckForUpdates failed: %v", bgErr)
	}
	afterCheckSt, _ := getUpdate()
	if afterCheckSt.Phase != "downloading" || afterCheckSt.ProgressPct < midSt.ProgressPct || afterCheckSt.Error != "" {
		t.Fatalf("late CheckForUpdates clobbered active download state: %+v", afterCheckSt)
	}

	// 4. New CheckForUpdates triggered mid-download short-circuits immediately without hitting GitHub or altering state!
	forceCheck500.Store(true)
	midCheckSt, midCheckErr := srv.Updater().CheckForUpdates(context.Background())
	forceCheck500.Store(false)
	if midCheckErr != nil || midCheckSt.Phase != "downloading" || midCheckSt.ProgressPct < midSt.ProgressPct || midCheckSt.Error != "" {
		t.Fatalf("mid-download CheckForUpdates should short-circuit cleanly without clobbering state: st=%+v err=%v", midCheckSt, midCheckErr)
	}

	// Finish streaming the remaining half of the zip and verify clean completion into temp targetApp.
	closeResumeOnce.Do(func() { close(resumeDownloadCh) })
	if aErr := <-applyDone; aErr != nil {
		t.Fatalf("StartApplyUpdateVersion failed: %v", aErr)
	}
	doneSt, _ := getUpdate()
	if doneSt.Phase != "done" || doneSt.ProgressPct != 100 || doneSt.StateSeq <= afterCheckSt.StateSeq {
		t.Fatalf("expected monotonic completion phase=done pct=100 seq>%d, got %+v", afterCheckSt.StateSeq, doneSt)
	}
}

func jsonNumberString(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}
