package singbox

import (
	"bytes"
	"embed"
	"fmt"
	"os"
	"path/filepath"
	"sync"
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
