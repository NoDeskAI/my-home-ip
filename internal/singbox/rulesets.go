package singbox

import (
	"bytes"
	"context"
	"embed"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"my-home-ip/internal/model"
	"my-home-ip/internal/netenv"
)

//go:embed rulesets/geosite-cn.srs rulesets/geosite-noncn.srs rulesets/geoip-cn.srs
var embeddedRuleSetFS embed.FS

// EmbeddedRuleSetPaths holds on-disk paths to materialized local sing-box binary rule-sets (.srs).
type EmbeddedRuleSetPaths struct {
	GeositeCN    string
	GeositeNonCN string
	GeoipCN      string
}

var (
	ruleSetMu           sync.Mutex
	verifiedRuleSetDirs = map[string]EmbeddedRuleSetPaths{}
)

// EnsureEmbeddedRuleSets materializes the embedded official sing-geosite / sing-geoip binary rule-sets (.srs)
// into baseDir/rulesets (or os.TempDir()/myhomeip-rulesets-v2 when baseDir is empty) offline with zero network calls.
func EnsureEmbeddedRuleSets(baseDir string) (EmbeddedRuleSetPaths, error) {
	targetDir := filepath.Join(os.TempDir(), "myhomeip-rulesets-v2")
	if baseDir != "" {
		targetDir = filepath.Join(baseDir, "rulesets")
	}

	ruleSetMu.Lock()
	defer ruleSetMu.Unlock()

	if cached, ok := verifiedRuleSetDirs[targetDir]; ok {
		if fileExistsNonEmpty(cached.GeositeCN) &&
			fileExistsNonEmpty(cached.GeositeNonCN) &&
			fileExistsNonEmpty(cached.GeoipCN) {
			return cached, nil
		}
	}

	if err := os.MkdirAll(targetDir, 0o755); err != nil {
		return EmbeddedRuleSetPaths{}, fmt.Errorf("创建离线规则集目录失败: %w", err)
	}

	items := []struct {
		embedPath string
		fileName  string
		dest      *string
	}{
		{"rulesets/geosite-cn.srs", "geosite-cn.srs", nil},
		{"rulesets/geosite-noncn.srs", "geosite-noncn.srs", nil},
		{"rulesets/geoip-cn.srs", "geoip-cn.srs", nil},
	}

	var out EmbeddedRuleSetPaths
	items[0].dest = &out.GeositeCN
	items[1].dest = &out.GeositeNonCN
	items[2].dest = &out.GeoipCN

	for _, it := range items {
		raw, err := embeddedRuleSetFS.ReadFile(it.embedPath)
		if err != nil || len(raw) == 0 {
			return EmbeddedRuleSetPaths{}, fmt.Errorf("读取内嵌规则集 %s 失败: %w", it.embedPath, err)
		}
		dstPath := filepath.Join(targetDir, it.fileName)
		if existing, rErr := os.ReadFile(dstPath); rErr == nil && bytes.Equal(existing, raw) {
			*it.dest = dstPath
			continue
		}
		tmpFile, tErr := os.CreateTemp(targetDir, it.fileName+".tmp.*")
		if tErr != nil {
			return EmbeddedRuleSetPaths{}, fmt.Errorf("写入离线规则集临时文件失败: %w", tErr)
		}
		tmpName := tmpFile.Name()
		_, wErr := tmpFile.Write(raw)
		cErr := tmpFile.Close()
		if wErr != nil || cErr != nil {
			_ = os.Remove(tmpName)
			return EmbeddedRuleSetPaths{}, fmt.Errorf("写入离线规则集 %s 失败", it.fileName)
		}
		_ = os.Chmod(tmpName, 0o644)
		if rErr := os.Rename(tmpName, dstPath); rErr != nil {
			_ = os.Remove(tmpName)
			// Fallback direct write on Windows if destination was briefly locked by an active reader
			if dErr := os.WriteFile(dstPath, raw, 0o644); dErr != nil {
				return EmbeddedRuleSetPaths{}, fmt.Errorf("落盘离线规则集 %s 失败: %w", it.fileName, rErr)
			}
		}
		*it.dest = dstPath
	}

	verifiedRuleSetDirs[targetDir] = out
	return out, nil
}

func fileExistsNonEmpty(p string) bool {
	if p == "" {
		return false
	}
	st, err := os.Stat(p)
	return err == nil && !st.IsDir() && st.Size() > 0
}

type compiledGeositeMatcher struct {
	domains  map[string]struct{}
	suffixes map[string]struct{}
	keywords []string
	regexes  []*regexp.Regexp
}

func (m *compiledGeositeMatcher) match(host string) (bool, string) {
	if m == nil {
		return false, ""
	}
	h := model.CanonicalHostFast(strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), ".")))
	if h == "" {
		return false, ""
	}
	if _, ok := m.domains[h]; ok {
		return true, "DOMAIN," + h
	}
	if _, ok := m.suffixes[h]; ok {
		return true, "DOMAIN-SUFFIX," + h
	}
	cur := h
	for {
		dot := strings.IndexByte(cur, '.')
		if dot < 0 || dot+1 >= len(cur) {
			break
		}
		cur = cur[dot+1:]
		if _, ok := m.suffixes[cur]; ok {
			return true, "DOMAIN-SUFFIX," + cur
		}
		if _, ok := m.suffixes["."+cur]; ok {
			return true, "DOMAIN-SUFFIX," + cur
		}
	}
	for _, kw := range m.keywords {
		if kw != "" && strings.Contains(h, kw) {
			return true, "DOMAIN-KEYWORD," + kw
		}
	}
	for _, rx := range m.regexes {
		if rx.MatchString(h) {
			return true, "DOMAIN-REGEX," + rx.String()
		}
	}
	return false, ""
}

var (
	geositeCacheMu     sync.Mutex
	geositeCNCache     *compiledGeositeMatcher
	geositeNonCNCache  *compiledGeositeMatcher
	geositeCacheLoaded bool
)

func decompileSRSMatcher(binPath, srsPath string) *compiledGeositeMatcher {
	if binPath == "" || srsPath == "" {
		return nil
	}
	tmpOut, err := os.CreateTemp("", "myhomeip-srs-dec-*.json")
	if err != nil {
		return nil
	}
	outPath := tmpOut.Name()
	_ = tmpOut.Close()
	defer os.Remove(outPath)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binPath, "rule-set", "decompile", srsPath, "-o", outPath)
	netenv.HideSubprocessWindow(cmd)
	if err := cmd.Run(); err != nil {
		return nil
	}
	raw, err := os.ReadFile(outPath)
	if err != nil || len(raw) == 0 {
		return nil
	}
	var parsed struct {
		Rules []struct {
			Domain        json.RawMessage `json:"domain"`
			DomainSuffix  json.RawMessage `json:"domain_suffix"`
			DomainKeyword json.RawMessage `json:"domain_keyword"`
			DomainRegex   json.RawMessage `json:"domain_regex"`
		} `json:"rules"`
	}
	if json.Unmarshal(raw, &parsed) != nil {
		return nil
	}
	parseStrOrSlice := func(rm json.RawMessage) []string {
		if len(rm) == 0 {
			return nil
		}
		var arr []string
		if json.Unmarshal(rm, &arr) == nil {
			return arr
		}
		var single string
		if json.Unmarshal(rm, &single) == nil && single != "" {
			return []string{single}
		}
		return nil
	}
	out := &compiledGeositeMatcher{
		domains:  map[string]struct{}{},
		suffixes: map[string]struct{}{},
	}
	for _, r := range parsed.Rules {
		for _, d := range parseStrOrSlice(r.Domain) {
			if cd := model.CanonicalHostFast(strings.ToLower(strings.TrimSpace(d))); cd != "" {
				out.domains[cd] = struct{}{}
			}
		}
		for _, s := range parseStrOrSlice(r.DomainSuffix) {
			cs := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(s)), ".")
			if cs = model.CanonicalHostFast(cs); cs != "" {
				out.suffixes[cs] = struct{}{}
			}
		}
		for _, kw := range parseStrOrSlice(r.DomainKeyword) {
			if ckw := strings.ToLower(strings.TrimSpace(kw)); ckw != "" {
				out.keywords = append(out.keywords, ckw)
			}
		}
		for _, rxStr := range parseStrOrSlice(r.DomainRegex) {
			if rx, cErr := regexp.Compile(rxStr); cErr == nil {
				out.regexes = append(out.regexes, rx)
			}
		}
	}
	return out
}

// MatchEmbeddedGeosite checks whether host matches the embedded "geosite-cn" or "geosite-noncn" binary rule-set.
func MatchEmbeddedGeosite(binPath, tag, host string) (bool, string) {
	geositeCacheMu.Lock()
	if !geositeCacheLoaded && binPath != "" {
		if paths, err := EnsureEmbeddedRuleSets(""); err == nil {
			cn := decompileSRSMatcher(binPath, paths.GeositeCN)
			noncn := decompileSRSMatcher(binPath, paths.GeositeNonCN)
			if cn != nil || noncn != nil {
				geositeCNCache = cn
				geositeNonCNCache = noncn
				geositeCacheLoaded = true
			}
		}
	}
	cnMatcher := geositeCNCache
	nonCNMatcher := geositeNonCNCache
	geositeCacheMu.Unlock()

	switch tag {
	case "geosite-cn":
		return cnMatcher.match(host)
	case "geosite-noncn":
		return nonCNMatcher.match(host)
	default:
		return false, ""
	}
}
