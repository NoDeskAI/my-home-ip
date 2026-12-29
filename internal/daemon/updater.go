package daemon

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"my-home-ip/internal/model"
	"my-home-ip/internal/netenv"
)

var (
	strictSemVerRe   = regexp.MustCompile(`^v?(\d+)\.(\d+)\.(\d+)$`)
	errURLQueryRe    = regexp.MustCompile(`https?://[^\s"']+`)
	ansiEscapeRe     = regexp.MustCompile(`\x1b\[[0-9;]*[a-zA-Z]`)
	ghCodeLineRe     = regexp.MustCompile(`(?i)code[^A-Z0-9]*([A-Z0-9]{4}-[A-Z0-9]{4})\b`)
	ghBareCodeRe     = regexp.MustCompile(`\b([A-Z0-9]{4}-[A-Z0-9]{4})\b`)
	httpsURLInLineRe = regexp.MustCompile(`https://[^\s"']+`)
	htmlTagStripRe   = regexp.MustCompile(`<[^>]+>`)
)

// sanitizeUpdateError strips long signed query strings (such as S3 JWTs) from URLs inside Go HTTP errors.
func sanitizeUpdateError(err error) string {
	if err == nil {
		return ""
	}
	return errURLQueryRe.ReplaceAllStringFunc(err.Error(), func(raw string) string {
		if qIdx := strings.IndexByte(raw, '?'); qIdx > 0 {
			return raw[:qIdx]
		}
		return raw
	})
}

// ParseStrictSemVer parses a strict "vX.Y.Z" or "X.Y.Z" release tag (rejecting pre-release/build suffixes).
func ParseStrictSemVer(tag string) ([3]int, bool) {
	m := strictSemVerRe.FindStringSubmatch(strings.TrimSpace(tag))
	if len(m) != 4 {
		return [3]int{}, false
	}
	maj, err1 := strconv.Atoi(m[1])
	min, err2 := strconv.Atoi(m[2])
	pat, err3 := strconv.Atoi(m[3])
	if err1 != nil || err2 != nil || err3 != nil {
		return [3]int{}, false
	}
	return [3]int{maj, min, pat}, true
}

// CompareSemVer returns 1 if a > b, -1 if a < b, 0 if equal.
func CompareSemVer(a, b [3]int) int {
	for i := 0; i < 3; i++ {
		if a[i] > b[i] {
			return 1
		}
		if a[i] < b[i] {
			return -1
		}
	}
	return 0
}

type ghReleaseAsset struct {
	ID                 int64  `json:"id"`
	Name               string `json:"name"`
	URL                string `json:"url"`
	BrowserDownloadURL string `json:"browser_download_url"`
	Size               int64  `json:"size"`
	Digest             string `json:"digest"`
}

type ghReleaseItem struct {
	TagName     string           `json:"tag_name"`
	Name        string           `json:"name"`
	Body        string           `json:"body"`
	Draft       bool             `json:"draft"`
	Prerelease  bool             `json:"prerelease"`
	PublishedAt string           `json:"published_at"`
	HTMLURL     string           `json:"html_url"`
	Assets      []ghReleaseAsset `json:"assets"`
}

type ReleaseVersionInfo struct {
	Version      string `json:"version"`
	TagName      string `json:"tag_name"`
	Relation     string `json:"relation"` // "newer" | "current" | "older"
	IsLatest     bool   `json:"is_latest"`
	PublishedAt  string `json:"published_at,omitempty"`
	ReleaseURL   string `json:"release_url,omitempty"`
	ReleaseNotes string `json:"release_notes,omitempty"`
	AssetName    string `json:"asset_name,omitempty"`
	AssetSize    int64  `json:"asset_size,omitempty"`
}

type cachedReleaseEntry struct {
	info      ReleaseVersionInfo
	semVer    [3]int
	zipAsset  ghReleaseAsset
	sumsAsset *ghReleaseAsset
}

type UpdateStatus struct {
	CurrentVersion    string               `json:"current_version"`
	LatestVersion     string               `json:"latest_version,omitempty"`
	TargetVersion     string               `json:"target_version,omitempty"`
	HasUpdate         bool                 `json:"has_update"`
	BehindCount       int                  `json:"behind_count"`
	Releases          []ReleaseVersionInfo `json:"releases,omitempty"`
	ReleaseNotes      string               `json:"release_notes,omitempty"`
	PublishedAt       string               `json:"published_at,omitempty"`
	ReleaseURL        string               `json:"release_url,omitempty"`
	AssetName         string               `json:"asset_name,omitempty"`
	AssetSize         int64                `json:"asset_size,omitempty"`
	Repo              string               `json:"repo"`
	AuthSource        string               `json:"auth_source"` // "custom_token" | "gh_cli" | "none"
	HasCustomToken    bool                 `json:"has_custom_token"`
	GHInstalled       bool                 `json:"gh_installed"`
	GHLoginPhase      string               `json:"gh_login_phase,omitempty"` // "idle" | "starting" | "waiting_browser" | "succeeded" | "error"
	GHUserCode        string               `json:"gh_user_code,omitempty"`
	GHVerificationURL string               `json:"gh_verification_url,omitempty"`
	GHLoginError      string               `json:"gh_login_error,omitempty"`
	Phase             string               `json:"phase"` // "idle" | "checking" | "downloading" | "verifying" | "installing" | "restarting" | "done" | "error"
	StateSeq          uint64               `json:"state_seq"`
	PipelineRunID     uint64               `json:"pipeline_run_id,omitempty"`
	ProgressPct       int                  `json:"progress_pct"`
	DownloadedBytes   int64                `json:"downloaded_bytes"`
	TotalBytes        int64                `json:"total_bytes"`
	Message           string               `json:"message,omitempty"`
	LastCheckedAt     string               `json:"last_checked_at,omitempty"`
	LastCheckedUnix   int64                `json:"last_checked_unix,omitempty"`
	Error             string               `json:"error,omitempty"`
}

type Updater struct {
	mu                 sync.Mutex
	checkMu            sync.Mutex
	ghTokenMu          sync.Mutex
	srv                *Server
	apiBaseURL         string
	targetAppPath      string
	currentVerOverride string
	skipRestart        bool
	disableGHCLI       bool
	ghBinOverride      string
	ghBinCache         string
	ghBinCachedAt      time.Time
	ghTokenCache       string
	ghTokenCachedAt    time.Time
	ghLoginPhase       string
	ghUserCode         string
	ghVerifyURL        string
	ghLoginError       string
	ghLoginCancel      context.CancelFunc
	ghLoginSeq         uint64
	stateSeq           uint64
	pipelineRunID      uint64
	releases           []cachedReleaseEntry
	zipAsset           ghReleaseAsset
	sumsAsset          *ghReleaseAsset
	status             UpdateStatus
}

func isUpdatePipelineActivePhase(phase string) bool {
	return phase == "downloading" || phase == "verifying" || phase == "installing" || phase == "restarting"
}

func (u *Updater) bumpStateSeqLocked() {
	u.stateSeq++
	u.status.StateSeq = u.stateSeq
}

func newUpdater(srv *Server) *Updater {
	return &Updater{
		srv:          srv,
		apiBaseURL:   "https://api.github.com",
		ghLoginPhase: "idle",
		stateSeq:     1,
		status: UpdateStatus{
			CurrentVersion: DaemonVersion,
			Repo:           model.DefaultUpdateRepo,
			AuthSource:     "none",
			Phase:          "idle",
			StateSeq:       1,
		},
	}
}

// ConfigureForTest overrides endpoints and target app bundle path for isolated unit/e2e tests.
func (u *Updater) ConfigureForTest(apiBaseURL, targetAppPath string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.apiBaseURL = strings.TrimRight(apiBaseURL, "/")
	u.targetAppPath = targetAppPath
	u.skipRestart = true
	u.disableGHCLI = true
}

// SetGHBinaryForTest enables gh CLI resolution against a specific mock binary path in unit tests.
func (u *Updater) SetGHBinaryForTest(ghPath string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.ghBinOverride = ghPath
	u.disableGHCLI = ghPath == ""
	u.ghBinCache = ""
	u.ghBinCachedAt = time.Time{}
	u.ghTokenCache = ""
	u.ghTokenCachedAt = time.Time{}
}

// SetCurrentVersionForTest overrides CurrentVersion in unit tests to simulate multi-version upgrade or rollback scenarios.
func (u *Updater) SetCurrentVersionForTest(ver string) {
	u.mu.Lock()
	u.currentVerOverride = strings.TrimSpace(ver)
	u.mu.Unlock()
}

func (u *Updater) effectiveCurrentVersionLocked() string {
	if u.currentVerOverride != "" {
		return u.currentVerOverride
	}
	return DaemonVersion
}

// InvalidateGHCache clears cached gh CLI binary and token state so the next lookup probes fresh credentials.
func (u *Updater) InvalidateGHCache() {
	u.mu.Lock()
	u.ghBinCache = ""
	u.ghBinCachedAt = time.Time{}
	u.ghTokenCache = ""
	u.ghTokenCachedAt = time.Time{}
	u.mu.Unlock()
}

func effectiveUpdateRepo(cfg model.AppConfig) string {
	repo := strings.TrimSpace(cfg.Update.Repo)
	if repo == "" || !strings.HasPrefix(strings.ToLower(repo), "nodeskai/") {
		return model.DefaultUpdateRepo
	}
	return repo
}

func selectAssetDownloadTarget(a ghReleaseAsset, fallbackToken string) (urlStr, tok, accept string) {
	if bURL := strings.TrimSpace(a.BrowserDownloadURL); bURL != "" {
		return bURL, "", ""
	}
	return strings.TrimSpace(a.URL), fallbackToken, "application/octet-stream"
}

func atomHTMLToMarkdown(rawHTML string) string {
	s := strings.TrimSpace(rawHTML)
	if s == "" {
		return ""
	}
	replacer := strings.NewReplacer(
		"<h3>", "\n### ", "</h3>", "\n",
		"<h2>", "\n## ", "</h2>", "\n",
		"<h1>", "\n# ", "</h1>", "\n",
		"<li>", "\n- ", "</li>", "",
		"<ul>", "\n", "</ul>", "\n",
		"<ol>", "\n", "</ol>", "\n",
		"<p>", "\n", "</p>", "\n",
		"<br>", "\n", "<br/>", "\n", "<br />", "\n",
		"<strong>", "**", "</strong>", "**",
		"<b>", "**", "</b>", "**",
		"<code>", "`", "</code>", "`",
	)
	s = replacer.Replace(s)
	s = htmlTagStripRe.ReplaceAllString(s, "")
	s = html.UnescapeString(s)
	var cleanLines []string
	blankRun := 0
	for _, ln := range strings.Split(s, "\n") {
		trimmed := strings.TrimRight(ln, " \t\r")
		if strings.TrimSpace(trimmed) == "" {
			blankRun++
			if blankRun <= 1 && len(cleanLines) > 0 {
				cleanLines = append(cleanLines, "")
			}
			continue
		}
		blankRun = 0
		cleanLines = append(cleanLines, strings.TrimSpace(trimmed))
	}
	return strings.TrimSpace(strings.Join(cleanLines, "\n"))
}

func (u *Updater) fetchPublicReleasesViaAtomFeed(ctx context.Context, cfg model.AppConfig, baseURL, repo string) ([]ghReleaseItem, error) {
	webBase := strings.TrimRight(baseURL, "/")
	if strings.EqualFold(webBase, "https://api.github.com") {
		webBase = "https://github.com"
	}
	atomURL := fmt.Sprintf("%s/%s/releases.atom", webBase, repo)
	resp, err := u.doGitHubRequest(ctx, cfg, http.MethodGet, atomURL, "", "application/atom+xml")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("atom feed HTTP %d", resp.StatusCode)
	}
	var feed struct {
		Entries []struct {
			ID      string `xml:"id"`
			Updated string `xml:"updated"`
			Title   string `xml:"title"`
			Content string `xml:"content"`
			Link    struct {
				Href string `xml:"href,attr"`
			} `xml:"link"`
		} `xml:"entry"`
	}
	if err := xml.NewDecoder(io.LimitReader(resp.Body, 4*1024*1024)).Decode(&feed); err != nil {
		return nil, err
	}
	var items []ghReleaseItem
	for _, e := range feed.Entries {
		href := strings.TrimSpace(e.Link.Href)
		var tag string
		if idx := strings.Index(href, "/releases/tag/"); idx >= 0 {
			tag = strings.TrimSpace(href[idx+len("/releases/tag/"):])
		} else if slash := strings.LastIndexByte(e.ID, '/'); slash >= 0 {
			tag = strings.TrimSpace(e.ID[slash+1:])
		}
		ver, ok := ParseStrictSemVer(tag)
		if !ok {
			continue
		}
		cleanVer := fmt.Sprintf("%d.%d.%d", ver[0], ver[1], ver[2])
		dlBase := fmt.Sprintf("%s/%s/releases/download/%s", webBase, repo, url.PathEscape(tag))
		macName := fmt.Sprintf("MyHomeIP-v%s-macos-arm64.zip", cleanVer)
		winName := fmt.Sprintf("MyHomeIP-v%s-windows-amd64.zip", cleanVer)
		htmlURL := href
		if htmlURL == "" {
			htmlURL = fmt.Sprintf("%s/%s/releases/tag/%s", webBase, repo, url.PathEscape(tag))
		}
		items = append(items, ghReleaseItem{
			TagName:     tag,
			Name:        strings.TrimSpace(e.Title),
			Body:        atomHTMLToMarkdown(e.Content),
			PublishedAt: strings.TrimSpace(e.Updated),
			HTMLURL:     htmlURL,
			Assets: []ghReleaseAsset{
				{
					Name:               macName,
					BrowserDownloadURL: dlBase + "/" + macName,
				},
				{
					Name:               winName,
					BrowserDownloadURL: dlBase + "/" + winName,
				},
				{
					Name:               "SHA256SUMS.txt",
					BrowserDownloadURL: dlBase + "/SHA256SUMS.txt",
				},
			},
		})
	}
	if len(items) == 0 {
		return nil, errors.New("empty atom feed")
	}
	return items, nil
}

func (u *Updater) buildSnapshotLocked(cfg model.AppConfig, repo, authSrc string, ghInstalled bool) UpdateStatus {
	if u.stateSeq == 0 {
		u.stateSeq = 1
	}
	u.status.StateSeq = u.stateSeq
	st := u.status
	st.CurrentVersion = u.effectiveCurrentVersionLocked()
	st.Repo = repo
	st.AuthSource = authSrc
	st.HasCustomToken = strings.TrimSpace(cfg.Update.GitHubToken) != ""
	st.GHInstalled = ghInstalled
	st.GHLoginPhase = u.ghLoginPhase
	st.GHUserCode = u.ghUserCode
	st.GHVerificationURL = u.ghVerifyURL
	st.GHLoginError = u.ghLoginError
	if len(u.status.Releases) > 0 {
		st.Releases = append([]ReleaseVersionInfo(nil), u.status.Releases...)
	}
	return st
}

func (u *Updater) Snapshot() UpdateStatus {
	cfg := u.srv.store.Snapshot()
	repo := effectiveUpdateRepo(cfg)

	// Fast pure-memory path during active check/download/verify/install/restart phases:
	// never spawn `gh auth token` subprocesses or touch the filesystem on high-frequency progress polls.
	u.mu.Lock()
	if isUpdatePipelineActivePhase(u.status.Phase) || u.status.Phase == "checking" {
		src := "none"
		if strings.TrimSpace(cfg.Update.GitHubToken) != "" {
			src = "custom_token"
		} else if u.ghTokenCache != "" {
			src = "gh_cli"
		} else if u.status.AuthSource != "" && u.status.AuthSource != "public" && u.status.AuthSource != "public_atom" {
			src = u.status.AuthSource
		}
		ghInstalled := !u.disableGHCLI && (u.ghBinOverride != "" || u.ghBinCache != "" || u.status.GHInstalled)
		st := u.buildSnapshotLocked(cfg, repo, src, ghInstalled)
		u.mu.Unlock()
		return st
	}
	u.mu.Unlock()

	_, src := u.resolveAuthToken(cfg)
	ghInstalled := u.resolveGHBinary(false) != ""

	u.mu.Lock()
	defer u.mu.Unlock()
	return u.buildSnapshotLocked(cfg, repo, src, ghInstalled)
}

func (u *Updater) effectiveUserHome() string {
	if u.srv != nil && u.srv.userHome != "" {
		return u.srv.userHome
	}
	if h, err := os.UserHomeDir(); err == nil {
		return h
	}
	return ""
}

func findGHBinary(userHome string) string {
	if runtime.GOOS == "windows" {
		var candidates []string
		for _, envKey := range []string{"ProgramFiles", "ProgramFiles(x86)"} {
			if base := os.Getenv(envKey); base != "" {
				candidates = append(candidates, filepath.Join(base, "GitHub CLI", "gh.exe"))
			}
		}
		if localAppData := os.Getenv("LOCALAPPDATA"); localAppData != "" {
			candidates = append(candidates,
				filepath.Join(localAppData, "Programs", "GitHub CLI", "gh.exe"),
				filepath.Join(localAppData, "Microsoft", "WinGet", "Links", "gh.exe"),
			)
		}
		if userHome != "" {
			candidates = append(candidates,
				filepath.Join(userHome, "AppData", "Local", "Programs", "GitHub CLI", "gh.exe"),
				filepath.Join(userHome, "AppData", "Local", "Microsoft", "WinGet", "Links", "gh.exe"),
				filepath.Join(userHome, "scoop", "shims", "gh.exe"),
				filepath.Join(userHome, "scoop", "apps", "gh", "current", "bin", "gh.exe"),
			)
		}
		if progData := os.Getenv("ProgramData"); progData != "" {
			candidates = append(candidates, filepath.Join(progData, "chocolatey", "bin", "gh.exe"))
		}
		for _, p := range candidates {
			if st, err := os.Stat(p); err == nil && !st.IsDir() {
				return p
			}
		}
		if p, err := exec.LookPath("gh.exe"); err == nil {
			return p
		}
		if p, err := exec.LookPath("gh"); err == nil {
			return p
		}
		return ""
	}
	candidates := []string{"/opt/homebrew/bin/gh", "/usr/local/bin/gh", "/usr/bin/gh"}
	if userHome != "" {
		candidates = append(candidates, filepath.Join(userHome, ".local", "bin", "gh"))
	}
	for _, p := range candidates {
		if st, err := os.Stat(p); err == nil && !st.IsDir() && (st.Mode()&0o111) != 0 {
			return p
		}
	}
	if p, err := exec.LookPath("gh"); err == nil {
		return p
	}
	return ""
}

func (u *Updater) resolveGHBinary(forceRefresh bool) string {
	u.mu.Lock()
	if u.disableGHCLI {
		u.mu.Unlock()
		return ""
	}
	if u.ghBinOverride != "" {
		override := u.ghBinOverride
		u.mu.Unlock()
		if st, err := os.Stat(override); err == nil && !st.IsDir() {
			return override
		}
		return ""
	}
	if !forceRefresh && !u.ghBinCachedAt.IsZero() {
		ttl := 60 * time.Second
		if u.ghBinCache == "" {
			ttl = 10 * time.Second
		}
		if time.Since(u.ghBinCachedAt) < ttl {
			cached := u.ghBinCache
			u.mu.Unlock()
			return cached
		}
	}
	u.mu.Unlock()

	found := findGHBinary(u.effectiveUserHome())
	u.mu.Lock()
	u.ghBinCache = found
	u.ghBinCachedAt = time.Now()
	u.mu.Unlock()
	return found
}

func isLocalPortOpen(port int) bool {
	if port <= 0 || port > 65535 {
		return false
	}
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 300*time.Millisecond)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func filterAndMergeGHEnv(base []string, userHome string, extraEnv []string, stripAuthEnv bool) []string {
	out := make([]string, 0, len(base)+len(extraEnv)+4)
	hasHome := false
	hasAppData := false
	hasUserProfile := false
	hasExplicitProxy := len(extraEnv) > 0

	for _, kv := range base {
		eq := strings.IndexByte(kv, '=')
		if eq <= 0 {
			continue
		}
		key := kv[:eq]
		val := kv[eq+1:]
		upperKey := strings.ToUpper(key)

		if upperKey == "NO_COLOR" || upperKey == "GH_PROMPT_DISABLED" {
			continue
		}
		if stripAuthEnv {
			switch upperKey {
			case "GH_TOKEN", "GITHUB_TOKEN", "GH_ENTERPRISE_TOKEN", "GITHUB_ENTERPRISE_TOKEN":
				continue
			case "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY":
				if hasExplicitProxy {
					continue
				}
				// Drop dead loopback proxy env vars so stale shell proxy settings do not block gh auth login
				if parsed, err := url.Parse(strings.TrimSpace(val)); err == nil {
					host := parsed.Hostname()
					if host == "127.0.0.1" || host == "localhost" {
						if p, pErr := strconv.Atoi(parsed.Port()); pErr == nil && !isLocalPortOpen(p) {
							continue
						}
					}
				}
			}
		}
		switch upperKey {
		case "HOME":
			if runtime.GOOS != "windows" && userHome != "" {
				out = append(out, "HOME="+userHome)
				hasHome = true
				continue
			}
			hasHome = true
		case "APPDATA":
			if strings.TrimSpace(val) != "" {
				hasAppData = true
			}
		case "USERPROFILE":
			if strings.TrimSpace(val) != "" {
				hasUserProfile = true
			}
		}
		out = append(out, kv)
	}

	if runtime.GOOS == "windows" {
		if userHome != "" {
			if !hasUserProfile {
				out = append(out, "USERPROFILE="+userHome)
			}
			if !hasAppData {
				out = append(out, "APPDATA="+filepath.Join(userHome, "AppData", "Roaming"))
			}
		}
	} else if userHome != "" && !hasHome {
		out = append(out, "HOME="+userHome)
	}

	out = append(out, "NO_COLOR=1", "GH_PROMPT_DISABLED=1")
	out = append(out, extraEnv...)
	return out
}

func readGHHostsYMLToken(userHome string) string {
	var candidates []string
	if runtime.GOOS == "windows" {
		if appData := os.Getenv("APPDATA"); appData != "" {
			candidates = append(candidates, filepath.Join(appData, "GitHub CLI", "hosts.yml"))
		}
		if userHome != "" {
			candidates = append(candidates, filepath.Join(userHome, "AppData", "Roaming", "GitHub CLI", "hosts.yml"))
		}
	}
	if userHome != "" {
		candidates = append(candidates, filepath.Join(userHome, ".config", "gh", "hosts.yml"))
	}
	for _, p := range candidates {
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		for _, raw := range strings.Split(string(b), "\n") {
			line := strings.TrimSpace(raw)
			if strings.HasPrefix(line, "oauth_token:") {
				tok := strings.Trim(strings.TrimSpace(strings.TrimPrefix(line, "oauth_token:")), `"'`)
				if tok != "" {
					return tok
				}
			}
		}
	}
	return ""
}

// resolveAuthToken returns (token, source) where source is "custom_token", "gh_cli", or "none".
// Protected by single-flight u.ghTokenMu and a 60s negative/positive cache TTL so concurrent status polls
// never stampede `gh auth token` subprocesses or reorder HTTP responses.
func (u *Updater) resolveAuthToken(cfg model.AppConfig) (string, string) {
	if custom := strings.TrimSpace(cfg.Update.GitHubToken); custom != "" {
		return custom, "custom_token"
	}
	const ghTokenCacheTTL = 60 * time.Second

	u.mu.Lock()
	if u.disableGHCLI {
		u.mu.Unlock()
		return "", "none"
	}
	if !u.ghTokenCachedAt.IsZero() && time.Since(u.ghTokenCachedAt) < ghTokenCacheTTL {
		tok := u.ghTokenCache
		u.mu.Unlock()
		if tok != "" {
			return tok, "gh_cli"
		}
		return "", "none"
	}
	u.mu.Unlock()

	u.ghTokenMu.Lock()
	defer u.ghTokenMu.Unlock()

	u.mu.Lock()
	if u.disableGHCLI {
		u.mu.Unlock()
		return "", "none"
	}
	if !u.ghTokenCachedAt.IsZero() && time.Since(u.ghTokenCachedAt) < ghTokenCacheTTL {
		tok := u.ghTokenCache
		u.mu.Unlock()
		if tok != "" {
			return tok, "gh_cli"
		}
		return "", "none"
	}
	u.mu.Unlock()

	userHome := u.effectiveUserHome()
	var resolved string
	if ghBin := u.resolveGHBinary(false); ghBin != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 2500*time.Millisecond)
		uid := 0
		if u.srv != nil && u.srv.store != nil {
			uid, _ = u.srv.store.Owner()
		}
		resolved = runGHAuthToken(ctx, ghBin, userHome, uid)
		cancel()
	}
	if resolved == "" {
		resolved = readGHHostsYMLToken(userHome)
	}

	u.mu.Lock()
	u.ghTokenCache = resolved
	u.ghTokenCachedAt = time.Now()
	u.mu.Unlock()

	if resolved != "" {
		return resolved, "gh_cli"
	}
	return "", "none"
}

func (u *Updater) doGitHubRequest(ctx context.Context, cfg model.AppConfig, method, targetURL, token, accept string) (*http.Response, error) {
	doWithTransport := func(tr *http.Transport) (*http.Response, error) {
		client := &http.Client{
			Transport: tr,
			Timeout:   180 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 10 {
					return errors.New("重定向次数过多")
				}
				// Strip GitHub API Bearer token when redirected to signed S3 / objects.githubusercontent.com URLs
				if len(via) > 0 && !strings.EqualFold(req.URL.Host, via[0].URL.Host) {
					req.Header.Del("Authorization")
					req.Header.Del("Accept")
				}
				return nil
			},
		}
		req, err := http.NewRequestWithContext(ctx, method, targetURL, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", "MyHomeIP-Updater/"+DaemonVersion)
		if accept != "" {
			req.Header.Set("Accept", accept)
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		return client.Do(req)
	}

	tryWithProxy := func(proxyFunc func(*http.Request) (*url.URL, error), dialTimeout, hdrTimeout time.Duration) (*http.Response, error) {
		tr := &http.Transport{
			Proxy:                 proxyFunc,
			DialContext:           (&net.Dialer{Timeout: dialTimeout}).DialContext,
			TLSHandshakeTimeout:   hdrTimeout,
			ResponseHeaderTimeout: hdrTimeout,
		}
		return doWithTransport(tr)
	}

	// For local test servers (127.0.0.1 / localhost), always dial directly
	if parsedU, err := url.Parse(targetURL); err == nil {
		h := parsedU.Hostname()
		if h == "127.0.0.1" || h == "localhost" {
			return tryWithProxy(nil, 5*time.Second, 10*time.Second)
		}
	}

	// Prefer active local Clash proxy port when the proxy kernel is genuinely running; keep per-proxy connect/header
	// timeouts bounded (4s/5.5s) so a dead or looping proxy never starves the direct & physical-NIC fallbacks.
	kernelAlive := u.srv == nil || u.srv.sb == nil || u.srv.sb.Running()
	var proxyCandidates []*url.URL
	if kernelAlive && cfg.Clash.Enabled && len(cfg.Clash.Nodes) > 0 && cfg.Clash.ListenPort > 0 {
		if pURL, err := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", cfg.Clash.ListenPort)); err == nil {
			proxyCandidates = append(proxyCandidates, pURL)
		}
	}
	if cfg.Enabled && cfg.DispatcherPort > 0 && (kernelAlive || len(proxyCandidates) == 0) {
		if pURL, err := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", cfg.DispatcherPort)); err == nil {
			proxyCandidates = append(proxyCandidates, pURL)
		}
	}

	var firstProxyErr error
	for _, pURL := range proxyCandidates {
		resp, reqErr := tryWithProxy(http.ProxyURL(pURL), 4*time.Second, 5500*time.Millisecond)
		if reqErr == nil {
			return resp, nil
		}
		if firstProxyErr == nil {
			firstProxyErr = reqErr
		}
		if ctx.Err() != nil {
			return nil, reqErr
		}
	}

	// Fallback 1: Standard direct connection without HTTP proxy
	resp, directErr := tryWithProxy(nil, 5*time.Second, 6500*time.Millisecond)
	if directErr == nil {
		return resp, nil
	}

	// Fallback 2: Physical-NIC-bound direct connection + physical-NIC-bound public DNS resolver,
	// bypassing any wedged WinTun / TUN virtual adapter routes or unresponsive synthetic TUN DNS.
	if ctx.Err() == nil && u.srv != nil {
		env := netenv.Detect(21899, 21999, u.effectiveUserHome())
		physNIC := strings.TrimSpace(env.PhysicalInterface)
		if physNIC == "" {
			u.srv.mu.Lock()
			physNIC = strings.TrimSpace(u.srv.lastPhysicalNIC)
			u.srv.mu.Unlock()
		}
		if physNIC != "" {
			physDialer := netenv.NewPhysicalInterfaceDialer(physNIC, 5500*time.Millisecond, env.PhysicalDNS)
			physTr := &http.Transport{
				Proxy:                 nil,
				DialContext:           physDialer.DialContext,
				TLSHandshakeTimeout:   6500 * time.Millisecond,
				ResponseHeaderTimeout: 7500 * time.Millisecond,
			}
			if physResp, physErr := doWithTransport(physTr); physErr == nil {
				return physResp, nil
			}
		}
	}

	if firstProxyErr != nil {
		return nil, firstProxyErr
	}
	return nil, directErr
}

func selectMatchingZipAsset(assets []ghReleaseAsset) (zipAsset ghReleaseAsset, sumsAsset *ghReleaseAsset, ok bool) {
	return SelectMatchingZipAssetForOS(assets, runtime.GOOS, runtime.GOARCH)
}

// SelectMatchingZipAssetForOS picks the matching platform .zip release asset and SHA256SUMS.txt.
func SelectMatchingZipAssetForOS(assets []ghReleaseAsset, goos, goarch string) (zipAsset ghReleaseAsset, sumsAsset *ghReleaseAsset, ok bool) {
	archToken := "arm64"
	if goarch == "amd64" {
		archToken = "amd64"
	}
	wantWindows := goos == "windows"
	var fallbackZip *ghReleaseAsset
	for i := range assets {
		a := assets[i]
		lower := strings.ToLower(strings.TrimSpace(a.Name))
		if lower == "sha256sums.txt" {
			cp := a
			sumsAsset = &cp
			continue
		}
		if !strings.HasSuffix(lower, ".zip") {
			continue
		}
		isWinAsset := strings.Contains(lower, "windows")
		isLinuxAsset := strings.Contains(lower, "linux")
		if wantWindows {
			if !isWinAsset {
				continue
			}
			if strings.Contains(lower, archToken) {
				zipAsset = a
				ok = true
			} else if fallbackZip == nil {
				cp := a
				fallbackZip = &cp
			}
			continue
		}
		if isWinAsset || isLinuxAsset {
			continue
		}
		if strings.Contains(lower, archToken) {
			zipAsset = a
			ok = true
		} else if fallbackZip == nil {
			cp := a
			fallbackZip = &cp
		}
	}
	if !ok && fallbackZip != nil {
		zipAsset = *fallbackZip
		ok = true
	}
	return zipAsset, sumsAsset, ok
}

// CheckForUpdates queries GitHub Releases and evaluates strict SemVer + asset eligibility rules.
func (u *Updater) CheckForUpdates(ctx context.Context) (UpdateStatus, error) {
	u.checkMu.Lock()
	defer u.checkMu.Unlock()

	u.mu.Lock()
	if isUpdatePipelineActivePhase(u.status.Phase) {
		u.mu.Unlock()
		return u.Snapshot(), nil
	}
	u.status.Phase = "checking"
	u.status.Error = ""
	u.status.Message = "正在检查 GitHub Release 新版本..."
	u.bumpStateSeqLocked()
	u.mu.Unlock()

	cfg := u.srv.store.Snapshot()
	repo := effectiveUpdateRepo(cfg)

	u.mu.Lock()
	baseURL := u.apiBaseURL
	curVerStr := u.effectiveCurrentVersionLocked()
	u.mu.Unlock()

	// Public repository check: default to anonymous unauthenticated request so no user needs a GitHub
	// account, gh CLI, or token (and stale tokens never trigger HTTP 401). Silently fall back to any
	// available local credential only if the shared network egress hits GitHub's anonymous rate limit.
	apiURL := fmt.Sprintf("%s/repos/%s/releases?per_page=30", baseURL, repo)
	authSrc := "public"
	resp, err := u.doGitHubRequest(ctx, cfg, http.MethodGet, apiURL, "", "application/vnd.github+json")
	if err != nil {
		now := time.Now()
		u.mu.Lock()
		if !isUpdatePipelineActivePhase(u.status.Phase) {
			u.status.Phase = "idle"
			u.status.Error = fmt.Sprintf("请求 GitHub Release 失败: %s", sanitizeUpdateError(err))
			u.status.Message = ""
		}
		u.status.LastCheckedAt = now.Format("15:04:05")
		u.status.LastCheckedUnix = now.Unix()
		u.bumpStateSeqLocked()
		u.mu.Unlock()
		return u.Snapshot(), err
	}
	if resp.StatusCode == http.StatusUnauthorized ||
		resp.StatusCode == http.StatusForbidden ||
		resp.StatusCode == http.StatusTooManyRequests ||
		resp.StatusCode == http.StatusNotFound {
		if fbTok, fbSrc := u.resolveAuthToken(cfg); fbTok != "" {
			if retryResp, retryErr := u.doGitHubRequest(ctx, cfg, http.MethodGet, apiURL, fbTok, "application/vnd.github+json"); retryErr == nil {
				_ = resp.Body.Close()
				resp = retryResp
				authSrc = fbSrc
			}
		}
	}
	defer resp.Body.Close()

	var releases []ghReleaseItem
	if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusTooManyRequests {
		// Shared proxy egress IP hit api.github.com's 60 req/hr anonymous quota and no local gh token is present:
		// fall back to github.com/<repo>/releases.atom + direct CDN download links (zero REST API quota limit!).
		if atomItems, atomErr := u.fetchPublicReleasesViaAtomFeed(ctx, cfg, baseURL, repo); atomErr == nil && len(atomItems) > 0 {
			releases = atomItems
			authSrc = "public_atom"
		}
	}

	if releases == nil {
		if resp.StatusCode == http.StatusUnauthorized ||
			resp.StatusCode == http.StatusForbidden ||
			resp.StatusCode == http.StatusTooManyRequests ||
			resp.StatusCode == http.StatusNotFound {
			if authSrc == "gh_cli" {
				u.InvalidateGHCache()
			}
			var apiErr error
			if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusTooManyRequests {
				apiErr = errors.New("GitHub 公开接口请求过于频繁（当前网络出口触发匿名限流），请稍后再试")
			} else {
				apiErr = fmt.Errorf("获取 GitHub Release 版本列表失败 (HTTP %d)，请稍后重试", resp.StatusCode)
			}
			now := time.Now()
			u.mu.Lock()
			if !isUpdatePipelineActivePhase(u.status.Phase) {
				u.status.Phase = "idle"
				u.status.AuthSource = authSrc
				u.status.Error = apiErr.Error()
				u.status.Message = ""
			}
			u.status.LastCheckedAt = now.Format("15:04:05")
			u.status.LastCheckedUnix = now.Unix()
			u.bumpStateSeqLocked()
			u.mu.Unlock()
			return u.Snapshot(), apiErr
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			apiErr := fmt.Errorf("GitHub API 返回 HTTP %d", resp.StatusCode)
			now := time.Now()
			u.mu.Lock()
			if !isUpdatePipelineActivePhase(u.status.Phase) {
				u.status.Phase = "idle"
				u.status.Error = apiErr.Error()
				u.status.Message = ""
			}
			u.status.LastCheckedAt = now.Format("15:04:05")
			u.status.LastCheckedUnix = now.Unix()
			u.bumpStateSeqLocked()
			u.mu.Unlock()
			return u.Snapshot(), apiErr
		}

		if err := json.NewDecoder(io.LimitReader(resp.Body, 4*1024*1024)).Decode(&releases); err != nil {
			now := time.Now()
			u.mu.Lock()
			if !isUpdatePipelineActivePhase(u.status.Phase) {
				u.status.Phase = "idle"
				u.status.Error = fmt.Sprintf("解析 Release 响应失败: %v", err)
				u.status.Message = ""
			}
			u.status.LastCheckedAt = now.Format("15:04:05")
			u.status.LastCheckedUnix = now.Unix()
			u.bumpStateSeqLocked()
			u.mu.Unlock()
			return u.Snapshot(), err
		}
	}

	curVer, curOK := ParseStrictSemVer(curVerStr)
	if !curOK {
		curVer = [3]int{0, 0, 0}
	}

	seenVersions := map[string]bool{}
	var entries []cachedReleaseEntry

	for i := range releases {
		rel := releases[i]
		if rel.Draft || rel.Prerelease {
			continue
		}
		ver, ok := ParseStrictSemVer(rel.TagName)
		if !ok {
			continue
		}
		zipA, sumsA, hasZip := selectMatchingZipAsset(rel.Assets)
		if !hasZip {
			continue
		}
		cleanVer := fmt.Sprintf("%d.%d.%d", ver[0], ver[1], ver[2])
		if seenVersions[cleanVer] {
			continue
		}
		seenVersions[cleanVer] = true

		pubAt := rel.PublishedAt
		if t, pErr := time.Parse(time.RFC3339, rel.PublishedAt); pErr == nil {
			pubAt = t.Local().Format("2006-01-02 15:04")
		}
		cmp := CompareSemVer(ver, curVer)
		relation := "current"
		if cmp > 0 {
			relation = "newer"
		} else if cmp < 0 {
			relation = "older"
		}
		entries = append(entries, cachedReleaseEntry{
			info: ReleaseVersionInfo{
				Version:      cleanVer,
				TagName:      rel.TagName,
				Relation:     relation,
				PublishedAt:  pubAt,
				ReleaseURL:   rel.HTMLURL,
				ReleaseNotes: strings.TrimSpace(rel.Body),
				AssetName:    zipA.Name,
				AssetSize:    zipA.Size,
			},
			semVer:    ver,
			zipAsset:  zipA,
			sumsAsset: sumsA,
		})
	}

	sort.Slice(entries, func(i, j int) bool {
		return CompareSemVer(entries[i].semVer, entries[j].semVer) > 0
	})

	infos := make([]ReleaseVersionInfo, 0, len(entries))
	behindCount := 0
	var newerNoteParts []string
	for i := range entries {
		if i == 0 && CompareSemVer(entries[i].semVer, curVer) >= 0 {
			entries[i].info.IsLatest = true
		}
		if entries[i].info.Relation == "newer" {
			behindCount++
			if entries[i].info.ReleaseNotes != "" {
				header := fmt.Sprintf("### v%s", entries[i].info.Version)
				if entries[i].info.PublishedAt != "" {
					header += fmt.Sprintf(" (%s)", entries[i].info.PublishedAt)
				}
				newerNoteParts = append(newerNoteParts, header+"\n\n"+entries[i].info.ReleaseNotes)
			}
		}
		infos = append(infos, entries[i].info)
	}

	now := time.Now()
	nowStr := now.Format("15:04:05")
	u.mu.Lock()
	if !isUpdatePipelineActivePhase(u.status.Phase) {
		u.status.Phase = "idle"
		u.status.Error = ""
		u.status.Message = ""
	}
	u.status.LastCheckedAt = nowStr
	u.status.LastCheckedUnix = now.Unix()
	u.releases = entries
	u.status.Releases = infos
	u.status.BehindCount = behindCount
	if len(entries) > 0 {
		best := entries[0]
		if CompareSemVer(best.semVer, curVer) < 0 {
			// Local build is ahead of all published GitHub Releases: never advertise an older release as latest.
			u.status.LatestVersion = curVerStr
			u.status.HasUpdate = false
			u.status.ReleaseNotes = ""
			u.status.PublishedAt = ""
			u.status.ReleaseURL = ""
			u.status.AssetName = ""
			u.status.AssetSize = 0
			u.zipAsset = ghReleaseAsset{}
			u.sumsAsset = nil
		} else {
			u.status.LatestVersion = best.info.Version
			u.status.HasUpdate = behindCount > 0
			if behindCount > 1 && len(newerNoteParts) > 0 {
				u.status.ReleaseNotes = strings.Join(newerNoteParts, "\n\n---\n\n")
			} else {
				u.status.ReleaseNotes = best.info.ReleaseNotes
			}
			u.status.PublishedAt = best.info.PublishedAt
			u.status.ReleaseURL = best.info.ReleaseURL
			u.status.AssetName = best.info.AssetName
			u.status.AssetSize = best.info.AssetSize
			u.zipAsset = best.zipAsset
			u.sumsAsset = best.sumsAsset
		}
	} else {
		u.status.LatestVersion = curVerStr
		u.status.HasUpdate = false
		u.status.BehindCount = 0
		u.status.Releases = nil
		u.status.ReleaseNotes = ""
		u.status.AssetName = ""
		u.status.AssetSize = 0
		u.zipAsset = ghReleaseAsset{}
		u.sumsAsset = nil
	}
	u.bumpStateSeqLocked()
	u.mu.Unlock()
	return u.Snapshot(), nil
}

func parseExpectedSHA256(sumsContent, assetName, assetDigest string) string {
	for _, rawLine := range strings.Split(sumsContent, "\n") {
		fields := strings.Fields(strings.TrimSpace(rawLine))
		if len(fields) >= 2 {
			fname := strings.TrimPrefix(fields[len(fields)-1], "*")
			if filepath.Base(fname) == assetName && len(fields[0]) == 64 {
				return strings.ToLower(fields[0])
			}
		}
	}
	d := strings.TrimSpace(assetDigest)
	if strings.HasPrefix(strings.ToLower(d), "sha256:") && len(d) == 71 {
		return strings.ToLower(d[7:])
	}
	return ""
}

func (u *Updater) resolveTargetAppBundlePath() string {
	u.mu.Lock()
	explicit := u.targetAppPath
	u.mu.Unlock()
	if explicit != "" {
		return explicit
	}
	if exe, err := os.Executable(); err == nil {
		if resolved, rErr := filepath.EvalSymlinks(exe); rErr == nil {
			exe = resolved
		}
		// Expected layout: /Applications/MyHomeIP.app/Contents/MacOS/myhomeipd
		if strings.HasSuffix(exe, "/Contents/MacOS/myhomeipd") {
			bundle := filepath.Dir(filepath.Dir(filepath.Dir(exe)))
			if strings.HasSuffix(strings.ToLower(bundle), ".app") && !strings.Contains(bundle, "/dist/") {
				return bundle
			}
		}
	}
	return "/Applications/MyHomeIP.app"
}

// StartApplyUpdate launches the asynchronous download -> SHA256 check -> atomic swap -> restart workflow for the latest version.
func (u *Updater) StartApplyUpdate() error {
	return u.StartApplyUpdateVersion("")
}

// StartApplyUpdateVersion installs a specific formal SemVer release (or the latest release when targetVersion is empty).
func (u *Updater) StartApplyUpdateVersion(targetVersion string) error {
	targetVersion = strings.TrimSpace(targetVersion)

	u.mu.Lock()
	if u.status.Phase == "downloading" || u.status.Phase == "verifying" || u.status.Phase == "installing" || u.status.Phase == "restarting" {
		u.mu.Unlock()
		return errors.New("更新任务正在进行中")
	}
	needCheck := len(u.releases) == 0 || (targetVersion == "" && (!u.status.HasUpdate || u.zipAsset.URL == ""))
	u.mu.Unlock()

	if needCheck {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		_, err := u.CheckForUpdates(ctx)
		cancel()
		if err != nil {
			return err
		}
	}

	u.mu.Lock()
	if u.status.Phase == "downloading" || u.status.Phase == "verifying" || u.status.Phase == "installing" || u.status.Phase == "restarting" {
		u.mu.Unlock()
		return errors.New("更新任务正在进行中")
	}
	curVerStr := u.effectiveCurrentVersionLocked()
	curVer, curOK := ParseStrictSemVer(curVerStr)
	if !curOK {
		curVer = [3]int{0, 0, 0}
	}

	var chosenZip ghReleaseAsset
	var chosenSums *ghReleaseAsset
	var chosenVerStr string

	if targetVersion == "" {
		if !u.status.HasUpdate || u.zipAsset.URL == "" {
			u.mu.Unlock()
			return errors.New("当前已是最新版本，无需更新")
		}
		chosenZip = u.zipAsset
		chosenSums = u.sumsAsset
		chosenVerStr = u.status.LatestVersion
	} else {
		wantVer, ok := ParseStrictSemVer(targetVersion)
		if !ok {
			u.mu.Unlock()
			return errors.New("指定的目标版本号格式无效")
		}
		cleanWant := fmt.Sprintf("%d.%d.%d", wantVer[0], wantVer[1], wantVer[2])
		if CompareSemVer(wantVer, curVer) == 0 {
			u.mu.Unlock()
			return fmt.Errorf("当前已是 v%s，无需重复安装", cleanWant)
		}
		found := false
		for i := range u.releases {
			if CompareSemVer(u.releases[i].semVer, wantVer) == 0 {
				chosenZip = u.releases[i].zipAsset
				chosenSums = u.releases[i].sumsAsset
				chosenVerStr = u.releases[i].info.Version
				found = true
				break
			}
		}
		if !found || chosenZip.URL == "" {
			u.mu.Unlock()
			return fmt.Errorf("未找到适用于当前系统的 v%s 正式版安装包", cleanWant)
		}
	}

	u.pipelineRunID++
	u.status.PipelineRunID = u.pipelineRunID
	u.status.TargetVersion = chosenVerStr
	u.status.Phase = "downloading"
	u.status.ProgressPct = 2
	u.status.DownloadedBytes = 0
	u.status.TotalBytes = chosenZip.Size
	u.status.Error = ""
	u.status.Message = fmt.Sprintf("准备下载 v%s 安装包...", chosenVerStr)
	u.bumpStateSeqLocked()
	skipRestart := u.skipRestart
	u.mu.Unlock()

	if skipRestart {
		// Synchronous execution in unit tests for deterministic assertions
		return u.runApplyPipeline(chosenZip, chosenSums, chosenVerStr)
	}

	go func() {
		_ = u.runApplyPipeline(chosenZip, chosenSums, chosenVerStr)
	}()
	return nil
}

func (u *Updater) setPipelineError(err error) error {
	u.mu.Lock()
	u.status.Phase = "error"
	u.status.Error = sanitizeUpdateError(err)
	u.status.Message = ""
	u.bumpStateSeqLocked()
	u.mu.Unlock()
	return err
}

func (u *Updater) runApplyPipeline(zipAsset ghReleaseAsset, sumsAsset *ghReleaseAsset, targetVerStr string) error {
	cfg := u.srv.store.Snapshot()
	needAPIToken := strings.TrimSpace(zipAsset.BrowserDownloadURL) == "" ||
		(sumsAsset != nil && strings.TrimSpace(sumsAsset.BrowserDownloadURL) == "" && strings.TrimSpace(sumsAsset.URL) != "")
	var token string
	if needAPIToken {
		token, _ = u.resolveAuthToken(cfg)
	}

	u.mu.Lock()
	skipRestart := u.skipRestart
	u.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	// Step 1: Fetch SHA256SUMS.txt via public browser_download_url direct CDN link when available
	// (avoids GitHub REST API rate limits); fall back to asset API URL or verified asset digest if needed.
	var sumsText string
	var sumsFetchErr error
	if sumsAsset != nil && (sumsAsset.BrowserDownloadURL != "" || sumsAsset.URL != "") {
		sumsURL, sumsTok, sumsAccept := selectAssetDownloadTarget(*sumsAsset, token)
		resp, err := u.doGitHubRequest(ctx, cfg, http.MethodGet, sumsURL, sumsTok, sumsAccept)
		if err != nil {
			sumsFetchErr = fmt.Errorf("下载 SHA256 校验文件失败: %w", err)
		} else {
			b, readErr := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
			_ = resp.Body.Close()
			if readErr != nil || resp.StatusCode < 200 || resp.StatusCode >= 300 {
				sumsFetchErr = fmt.Errorf("读取 SHA256 校验文件失败 (HTTP %d)", resp.StatusCode)
			} else {
				sumsText = string(b)
			}
		}
	}
	expectedSHA := parseExpectedSHA256(sumsText, zipAsset.Name, zipAsset.Digest)
	if expectedSHA == "" {
		if sumsFetchErr != nil {
			return u.setPipelineError(sumsFetchErr)
		}
		return u.setPipelineError(errors.New("该 Release 缺少有效的 SHA256 校验摘要，出于安全考虑已中止自动更新"))
	}

	tmpDir, err := os.MkdirTemp("", "myhomeip-autoupdate-*")
	if err != nil {
		return u.setPipelineError(fmt.Errorf("创建临时更新目录失败: %w", err))
	}
	defer os.RemoveAll(tmpDir)

	// Step 2: Stream .zip asset (preferring public browser_download_url CDN direct link) while computing SHA256 & updating progress
	zipURL, zipTok, zipAccept := selectAssetDownloadTarget(zipAsset, token)
	resp, err := u.doGitHubRequest(ctx, cfg, http.MethodGet, zipURL, zipTok, zipAccept)
	if err != nil {
		return u.setPipelineError(fmt.Errorf("下载更新包失败: %w", err))
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return u.setPipelineError(fmt.Errorf("下载更新包返回 HTTP %d", resp.StatusCode))
	}

	totalSize := zipAsset.Size
	if resp.ContentLength > 0 {
		totalSize = resp.ContentLength
	}
	zipPath := filepath.Join(tmpDir, zipAsset.Name)
	outFile, err := os.OpenFile(zipPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return u.setPipelineError(fmt.Errorf("写入临时更新包失败: %w", err))
	}

	hasher := sha256.New()
	buf := make([]byte, 64*1024)
	var downloaded int64
	for {
		n, rErr := resp.Body.Read(buf)
		if n > 0 {
			if _, wErr := outFile.Write(buf[:n]); wErr != nil {
				_ = outFile.Close()
				return u.setPipelineError(wErr)
			}
			_, _ = hasher.Write(buf[:n])
			downloaded += int64(n)
			pct := 5
			if totalSize > 0 {
				pct = 5 + int(downloaded*75/totalSize)
				if pct > 82 {
					pct = 82
				}
			}
			u.mu.Lock()
			if downloaded < u.status.DownloadedBytes {
				downloaded = u.status.DownloadedBytes
			}
			if pct < u.status.ProgressPct {
				pct = u.status.ProgressPct
			}
			u.status.DownloadedBytes = downloaded
			u.status.TotalBytes = totalSize
			u.status.ProgressPct = pct
			if targetVerStr != "" {
				u.status.Message = fmt.Sprintf("正在下载 v%s 安装包 (%s / %s)...", targetVerStr, model.FormatByteSize(downloaded), model.FormatByteSize(totalSize))
			} else {
				u.status.Message = fmt.Sprintf("正在下载更新包 (%s / %s)...", model.FormatByteSize(downloaded), model.FormatByteSize(totalSize))
			}
			u.bumpStateSeqLocked()
			u.mu.Unlock()
		}
		if rErr == io.EOF {
			break
		}
		if rErr != nil {
			_ = outFile.Close()
			return u.setPipelineError(fmt.Errorf("下载流中断: %w", rErr))
		}
	}
	if err := outFile.Close(); err != nil {
		return u.setPipelineError(err)
	}

	// Step 3: Verify SHA256 & extract bundle
	u.mu.Lock()
	u.status.Phase = "verifying"
	if u.status.ProgressPct < 86 {
		u.status.ProgressPct = 86
	}
	u.status.Message = "正在校验 SHA256 签名与包完整性..."
	u.bumpStateSeqLocked()
	u.mu.Unlock()

	actualSHA := hex.EncodeToString(hasher.Sum(nil))
	if !strings.EqualFold(actualSHA, expectedSHA) {
		return u.setPipelineError(fmt.Errorf("安装包 SHA256 校验不一致（期望 %s...，实际 %s...），已安全中止", expectedSHA[:12], actualSHA[:12]))
	}

	return u.installVerifiedZip(ctx, tmpDir, zipPath, skipRestart)
}

func (s *Server) updateAutoCheckLoop() {
	select {
	case <-s.stopCh:
		return
	case <-time.After(10 * time.Second):
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	_, _ = s.updater.CheckForUpdates(ctx)
	cancel()

	lastUnix := time.Now().Unix()
	ticker := time.NewTicker(10 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-s.stopCh:
			return
		case <-ticker.C:
			if time.Now().Unix()-lastUnix >= 2*3600 {
				cctx, ccancel := context.WithTimeout(context.Background(), 15*time.Second)
				_, _ = s.updater.CheckForUpdates(cctx)
				ccancel()
				lastUnix = time.Now().Unix()
			}
		}
	}
}

func (s *Server) handleUpdateStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, http.StatusOK, s.updater.Snapshot())
}

func (s *Server) handleUpdateCheck(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		GitHubToken *string `json:"github_token"`
		ClearToken  bool    `json:"clear_token"`
		Repo        *string `json:"repo"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)

	if req.ClearToken || req.GitHubToken != nil || req.Repo != nil {
		_, err := s.store.Update(func(cfg *model.AppConfig) error {
			if req.ClearToken {
				cfg.Update.GitHubToken = ""
			} else if req.GitHubToken != nil {
				tok := strings.TrimSpace(*req.GitHubToken)
				if tok != "••••••••" {
					cfg.Update.GitHubToken = tok
				}
			}
			if req.Repo != nil {
				cfg.Update.Repo = strings.TrimSpace(*req.Repo)
			}
			return nil
		})
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
	}

	s.updater.InvalidateGHCache()
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	st, err := s.updater.CheckForUpdates(ctx)
	if err != nil {
		writeJSON(w, http.StatusOK, st)
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func scanLinesOrCR(data []byte, atEOF bool) (advance int, token []byte, err error) {
	if atEOF && len(data) == 0 {
		return 0, nil, nil
	}
	for i, b := range data {
		if b == '\n' || b == '\r' {
			return i + 1, data[:i], nil
		}
	}
	if atEOF {
		return len(data), data, nil
	}
	return 0, nil, nil
}

func parseGHDeviceFlowLine(rawLine string) (code string, verifyURL string) {
	clean := strings.TrimSpace(ansiEscapeRe.ReplaceAllString(rawLine, ""))
	if clean == "" {
		return "", ""
	}
	if m := ghCodeLineRe.FindStringSubmatch(clean); len(m) == 2 {
		code = m[1]
	} else if m := ghBareCodeRe.FindStringSubmatch(clean); len(m) == 2 && strings.Contains(strings.ToLower(clean), "copy") {
		code = m[1]
	}
	lower := strings.ToLower(clean)
	if strings.Contains(lower, "open this url") || strings.Contains(lower, "/login/device") || strings.Contains(lower, "/login/oauth/") {
		if u := httpsURLInLineRe.FindString(clean); u != "" {
			verifyURL = strings.TrimRight(u, ".,;)")
		}
	}
	return code, verifyURL
}

func (u *Updater) activeLocalProxyEnv(cfg model.AppConfig) []string {
	u.mu.Lock()
	baseURL := u.apiBaseURL
	u.mu.Unlock()
	if parsed, err := url.Parse(baseURL); err == nil {
		h := parsed.Hostname()
		if h == "127.0.0.1" || h == "localhost" {
			return nil
		}
	}
	if cfg.Clash.Enabled && len(cfg.Clash.Nodes) > 0 && cfg.Clash.ListenPort > 0 && isLocalPortOpen(cfg.Clash.ListenPort) {
		p := fmt.Sprintf("http://127.0.0.1:%d", cfg.Clash.ListenPort)
		return []string{"HTTPS_PROXY=" + p, "HTTP_PROXY=" + p}
	}
	if cfg.Enabled && cfg.DispatcherPort > 0 && isLocalPortOpen(cfg.DispatcherPort) {
		p := fmt.Sprintf("http://127.0.0.1:%d", cfg.DispatcherPort)
		return []string{"HTTPS_PROXY=" + p, "HTTP_PROXY=" + p}
	}
	return nil
}

// CancelGHLogin aborts any in-progress gh auth login subprocess cleanly.
func (u *Updater) CancelGHLogin() {
	u.mu.Lock()
	cancel := u.ghLoginCancel
	u.ghLoginCancel = nil
	u.ghLoginSeq++
	if u.ghLoginPhase == "starting" || u.ghLoginPhase == "waiting_browser" {
		u.ghLoginPhase = "idle"
	}
	u.ghUserCode = ""
	u.ghLoginError = ""
	u.bumpStateSeqLocked()
	u.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// StartGHLogin starts an asynchronous non-interactive `gh auth login --web` device flow session.
func (u *Updater) StartGHLogin() (UpdateStatus, error) {
	ghBin := u.resolveGHBinary(true)
	if ghBin == "" {
		return u.Snapshot(), errors.New("未在本机检测到 GitHub CLI (gh)，请先安装 GitHub CLI 或在下方填入只读 Token")
	}

	u.mu.Lock()
	if u.ghLoginPhase == "starting" || u.ghLoginPhase == "waiting_browser" {
		u.mu.Unlock()
		return u.Snapshot(), nil
	}
	prevCancel := u.ghLoginCancel
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	u.ghLoginSeq++
	seq := u.ghLoginSeq
	u.ghLoginCancel = cancel
	u.ghLoginPhase = "starting"
	u.ghUserCode = ""
	u.ghVerifyURL = "https://github.com/login/device"
	u.ghLoginError = ""
	if !isUpdatePipelineActivePhase(u.status.Phase) {
		u.status.Error = ""
	}
	u.bumpStateSeqLocked()
	u.mu.Unlock()

	if prevCancel != nil {
		prevCancel()
	}

	cfg := u.srv.store.Snapshot()
	userHome := u.effectiveUserHome()
	uid := 0
	if u.srv != nil && u.srv.store != nil {
		uid, _ = u.srv.store.Owner()
	}
	extraEnv := u.activeLocalProxyEnv(cfg)

	cmd := buildGHCommand(
		ctx,
		ghBin,
		userHome,
		uid,
		extraEnv,
		true,
		"auth",
		"login",
		"--hostname",
		"github.com",
		"--git-protocol",
		"https",
		"--web",
	)
	pr, pw := io.Pipe()
	cmd.Stdout = pw
	cmd.Stderr = pw

	if err := cmd.Start(); err != nil {
		_ = pw.Close()
		_ = pr.Close()
		cancel()
		u.mu.Lock()
		if u.ghLoginSeq == seq {
			u.ghLoginCancel = nil
			u.ghLoginPhase = "error"
			u.ghLoginError = fmt.Sprintf("启动 GitHub CLI 登录失败: %v", err)
			u.bumpStateSeqLocked()
		}
		u.mu.Unlock()
		return u.Snapshot(), err
	}

	go func() {
		var tailLines []string
		var tailMu sync.Mutex
		readerDone := make(chan struct{})
		go func() {
			defer close(readerDone)
			scanner := bufio.NewScanner(pr)
			scanner.Split(scanLinesOrCR)
			for scanner.Scan() {
				raw := scanner.Text()
				clean := strings.TrimSpace(ansiEscapeRe.ReplaceAllString(raw, ""))
				if clean == "" {
					continue
				}
				tailMu.Lock()
				tailLines = append(tailLines, clean)
				if len(tailLines) > 6 {
					tailLines = tailLines[len(tailLines)-6:]
				}
				tailMu.Unlock()

				code, vURL := parseGHDeviceFlowLine(clean)
				if code != "" || vURL != "" {
					u.mu.Lock()
					if u.ghLoginSeq == seq {
						if code != "" {
							u.ghUserCode = code
						}
						if vURL != "" {
							u.ghVerifyURL = vURL
						}
						u.ghLoginPhase = "waiting_browser"
						u.ghLoginError = ""
						u.bumpStateSeqLocked()
					}
					u.mu.Unlock()
				}
			}
		}()

		waitErr := cmd.Wait()
		ctxErr := ctx.Err()
		_ = pw.Close()
		<-readerDone
		_ = pr.Close()
		cancel()

		if errors.Is(ctxErr, context.Canceled) {
			u.mu.Lock()
			if u.ghLoginSeq == seq {
				u.ghLoginCancel = nil
				u.ghLoginPhase = "idle"
				u.ghUserCode = ""
				u.ghLoginError = ""
				u.bumpStateSeqLocked()
			}
			u.mu.Unlock()
			return
		}

		if waitErr != nil {
			tailMu.Lock()
			detail := strings.Join(tailLines, " / ")
			tailMu.Unlock()
			msg := "GitHub CLI 登录未完成"
			if errors.Is(ctxErr, context.DeadlineExceeded) {
				msg = "等待浏览器授权超时，请重新点击登录"
			} else if detail != "" {
				msg = fmt.Sprintf("GitHub CLI 登录失败: %s", sanitizeUpdateError(errors.New(detail)))
			} else {
				msg = fmt.Sprintf("GitHub CLI 登录失败: %v", waitErr)
			}
			u.mu.Lock()
			if u.ghLoginSeq == seq {
				u.ghLoginCancel = nil
				u.ghLoginPhase = "error"
				u.ghUserCode = ""
				u.ghLoginError = msg
				u.bumpStateSeqLocked()
			}
			u.mu.Unlock()
			return
		}

		u.InvalidateGHCache()
		u.mu.Lock()
		stillCurrent := u.ghLoginSeq == seq
		if stillCurrent {
			u.ghLoginCancel = nil
			u.ghLoginPhase = "succeeded"
			u.ghUserCode = ""
			u.ghLoginError = ""
			if !isUpdatePipelineActivePhase(u.status.Phase) {
				u.status.Error = ""
			}
			u.bumpStateSeqLocked()
		}
		u.mu.Unlock()

		if stillCurrent {
			checkCtx, checkCancel := context.WithTimeout(context.Background(), 20*time.Second)
			_, _ = u.CheckForUpdates(checkCtx)
			checkCancel()
		}
	}()

	// Wait briefly (up to 1.2s) so if gh emits the device code immediately, the initial HTTP response already carries it!
	deadline := time.Now().Add(1200 * time.Millisecond)
	for time.Now().Before(deadline) {
		u.mu.Lock()
		phase := u.ghLoginPhase
		code := u.ghUserCode
		sameSeq := u.ghLoginSeq == seq
		u.mu.Unlock()
		if !sameSeq || phase == "error" || phase == "succeeded" || code != "" {
			break
		}
		time.Sleep(60 * time.Millisecond)
	}
	return u.Snapshot(), nil
}

func (s *Server) handleUpdateGHLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	st, err := s.updater.StartGHLogin()
	if err != nil && st.GHLoginPhase != "error" {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleUpdateGHLoginCancel(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.updater.CancelGHLogin()
	writeJSON(w, http.StatusOK, s.updater.Snapshot())
}

func (s *Server) handleUpdateApply(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		TargetVersion string `json:"target_version"`
	}
	if r.Body != nil {
		_ = json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req)
	}
	if err := s.updater.StartApplyUpdateVersion(req.TargetVersion); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, s.updater.Snapshot())
}
