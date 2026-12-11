//go:build !windows

package daemon

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"my-home-ip/internal/model"
)

const macLaunchAgentLabel = "local.myhomeip.app"

var xmlEscaper = strings.NewReplacer(
	"&", "&amp;",
	"<", "&lt;",
	">", "&gt;",
	`"`, "&quot;",
	"'", "&apos;",
)

func (s *Server) launchAgentPlistPath() string {
	home := strings.TrimSpace(s.userHome)
	if home == "" {
		return ""
	}
	return filepath.Join(home, "Library", "LaunchAgents", macLaunchAgentLabel+".plist")
}

func (s *Server) isAutoStartEnabled() bool {
	plist := s.launchAgentPlistPath()
	if plist == "" {
		return s.store.Snapshot().AutoStart
	}
	st, err := os.Stat(plist)
	return err == nil && !st.IsDir()
}

func (s *Server) setAutoStartEnabled(enable bool) error {
	plist := s.launchAgentPlistPath()
	if plist == "" {
		return nil
	}
	if !enable {
		if err := os.Remove(plist); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("移除开机启动项失败: %w", err)
		}
		return nil
	}

	agentsDir := filepath.Dir(plist)
	if err := os.MkdirAll(agentsDir, 0o755); err != nil {
		return fmt.Errorf("创建 LaunchAgents 目录失败: %w", err)
	}
	uid, gid := s.store.Owner()
	if os.Geteuid() == 0 && uid > 0 {
		if gid <= 0 {
			gid = 20
		}
		_ = os.Chown(agentsDir, uid, gid)
	}

	targetApp := "/Applications/MyHomeIP.app"
	if s.updater != nil {
		if resolved := strings.TrimSpace(s.updater.resolveTargetAppBundlePath()); resolved != "" {
			targetApp = resolved
		}
	}

	content := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>%s</string>
	<key>ProgramArguments</key>
	<array>
		<string>/usr/bin/open</string>
		<string>-g</string>
		<string>-a</string>
		<string>%s</string>
		<string>--args</string>
		<string>--silent</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>ProcessType</key>
	<string>Interactive</string>
</dict>
</plist>
`, macLaunchAgentLabel, xmlEscaper.Replace(targetApp))

	if err := os.WriteFile(plist, []byte(content), 0o644); err != nil {
		return fmt.Errorf("写入开机启动配置失败: %w", err)
	}
	if os.Geteuid() == 0 && uid > 0 {
		if gid <= 0 {
			gid = 20
		}
		_ = os.Chown(plist, uid, gid)
	}
	return nil
}

func (s *Server) reloadSelfProcess() {
	s.Shutdown()
	os.Exit(0)
}

func (s *Server) handleAppIcon(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handlePickApp(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var reqBody struct {
		Title string `json:"title"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&reqBody)
	dlgTitle := strings.TrimSpace(reqBody.Title)
	if dlgTitle == "" {
		dlgTitle = "选择应用程序或可执行文件"
	}
	dlgTitle = strings.ReplaceAll(strings.ReplaceAll(dlgTitle, `\`, `\\`), `"`, `\"`)
	script := fmt.Sprintf(`POSIX path of (choose file with prompt "%s" default location (POSIX file "/Applications"))`, dlgTitle)

	uid, _ := s.store.Owner()
	var cmd *exec.Cmd
	if os.Geteuid() == 0 && uid > 0 {
		cmd = exec.CommandContext(r.Context(), "/bin/launchctl", "asuser", strconv.Itoa(uid), "/usr/bin/osascript", "-e", script)
	} else {
		cmd = exec.CommandContext(r.Context(), "/usr/bin/osascript", "-e", script)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.ToLower(string(out))
		if strings.Contains(msg, "-128") || strings.Contains(msg, "cancel") {
			writeJSON(w, http.StatusOK, map[string]any{"ok": false, "cancelled": true})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "unsupported": true})
		return
	}
	selected := strings.TrimRight(strings.TrimSpace(string(out)), "/")
	if selected == "" {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "cancelled": true})
		return
	}
	name := model.CrossPlatformAppName(selected)
	if name == "" {
		name = filepath.Base(selected)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":   true,
		"name": name,
		"path": selected,
	})
}

func (s *Server) handlePrivilege(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          false,
		"unsupported": true,
	})
}

func (s *Server) openConfigDirectoryNative(dir string) (bool, error) {
	uid, _ := s.store.Owner()
	var cmd *exec.Cmd
	if os.Geteuid() == 0 && uid > 0 {
		cmd = exec.Command("/bin/launchctl", "asuser", strconv.Itoa(uid), "/usr/bin/open", dir)
	} else {
		cmd = exec.Command("/usr/bin/open", dir)
	}
	if err := cmd.Run(); err != nil {
		return false, err
	}
	return true, nil
}

func (s *Server) platformCacheDirs() ([]string, []string) {
	var dirs []string
	home := strings.TrimSpace(s.userHome)
	if home == "" {
		if h, err := os.UserHomeDir(); err == nil {
			home = h
		}
	}
	if home != "" {
		dirs = append(dirs, filepath.Join(home, "Library", "Caches", macLaunchAgentLabel))
	}
	return dirs, []string{"/var/log/myhomeip-daemon.log"}
}

func (s *Server) clearPlatformCaches() int64 {
	var freed int64
	dirs, logs := s.platformCacheDirs()
	for _, d := range dirs {
		freed += removeUnlockedFilesInDir(d)
	}
	for _, lp := range logs {
		freed += truncateFileBytes(lp)
	}
	return freed
}
