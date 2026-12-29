//go:build windows

package main

import (
	"archive/zip"
	"bytes"
	"embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"my-home-ip/internal/netenv"
	"my-home-ip/internal/singbox"
)

var setupVersion = "3.0.10"

//go:embed payload/*
var embeddedPayloadFS embed.FS

var (
	setupUser32     = syscall.NewLazyDLL("user32.dll")
	procMessageBoxW = setupUser32.NewProc("MessageBoxW")
)

const (
	mbOK           = 0x00000000
	mbOKCancel     = 0x00000001
	mbIconError    = 0x00000010
	mbIconInfo     = 0x00000040
	idOK           = 1
)

func showMsgBox(title, body string, flags uintptr) int {
	tPtr, _ := syscall.UTF16PtrFromString(title)
	bPtr, _ := syscall.UTF16PtrFromString(body)
	ret, _, _ := procMessageBoxW.Call(0, uintptr(unsafe.Pointer(bPtr)), uintptr(unsafe.Pointer(tPtr)), flags)
	return int(ret)
}

func readEmbeddedZip() ([]byte, error) {
	entries, err := fs.ReadDir(embeddedPayloadFS, "payload")
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(strings.ToLower(e.Name()), ".zip") {
			return embeddedPayloadFS.ReadFile("payload/" + e.Name())
		}
	}
	return nil, errors.New("安装包内未找到 payload zip 数据")
}

func isTCPAddrListening(addr string) bool {
	conn, err := net.DialTimeout("tcp4", addr, 150*time.Millisecond)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func stopRunningProcesses(installDir string) {
	// Stop tray shell first so its supervisor does not respawn myhomeipd.exe during upgrade extraction
	killTray := exec.Command("taskkill.exe", "/IM", "MyHomeIP.exe", "/F")
	netenv.HideSubprocessWindow(killTray)
	_ = killTray.Run()

	userHome, _ := os.UserHomeDir()
	cfgDir := netenv.DefaultConfigDir(userHome)
	listenAddr := "127.0.0.1:21899"
	if b, err := os.ReadFile(filepath.Join(cfgDir, "config.json")); err == nil {
		var c struct {
			ListenAddr string `json:"listen_addr"`
		}
		if json.Unmarshal(b, &c) == nil && strings.TrimSpace(c.ListenAddr) != "" {
			listenAddr = strings.TrimSpace(c.ListenAddr)
		}
	}
	sentShutdown := false
	if b, err := os.ReadFile(filepath.Join(cfgDir, "api.token")); err == nil {
		tok := strings.TrimSpace(string(b))
		if tok != "" {
			req, rErr := http.NewRequest(http.MethodPost, "http://"+listenAddr+"/api/daemon/shutdown", nil)
			if rErr == nil {
				req.Header.Set("X-MyHomeIP-Token", tok)
				cl := &http.Client{Timeout: 1200 * time.Millisecond}
				if resp, dErr := cl.Do(req); dErr == nil {
					_ = resp.Body.Close()
					sentShutdown = true
				}
			}
		}
	}
	if sentShutdown || isTCPAddrListening(listenAddr) {
		// Wait for elevated myhomeipd.exe to cleanly terminate its elevated sing-box.exe child
		// and restore Windows system proxy before unprivileged taskkill or file extraction runs.
		deadline := time.Now().Add(3500 * time.Millisecond)
		for time.Now().Before(deadline) {
			if !isTCPAddrListening(listenAddr) {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		time.Sleep(200 * time.Millisecond)
	}
	for _, img := range []string{"MyHomeIP.exe", "myhomeipd.exe", "sing-box.exe", "traffic-box.exe"} {
		cmd := exec.Command("taskkill.exe", "/IM", img, "/F")
		netenv.HideSubprocessWindow(cmd)
		_ = cmd.Run()
	}
	if installDir != "" {
		sbTarget := filepath.Join(installDir, "sing-box.exe")
		singbox.ReapOrphanedSingBox(sbTarget, 0)
		for _, kName := range []string{"sing-box.exe", "traffic-box.exe"} {
			kTarget := filepath.Join(installDir, kName)
			if _, sErr := os.Stat(kTarget); sErr == nil {
				unlockDeadline := time.Now().Add(1200 * time.Millisecond)
				for time.Now().Before(unlockDeadline) {
					f, oErr := os.OpenFile(kTarget, os.O_WRONLY, 0)
					if oErr == nil {
						_ = f.Close()
						break
					}
					time.Sleep(100 * time.Millisecond)
				}
			}
		}
	} else {
		time.Sleep(250 * time.Millisecond)
	}
}

func extractPayloadToDir(zipBytes []byte, destDir string) error {
	zr, err := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
	if err != nil {
		return err
	}
	if err := os.MkdirAll(destDir, 0o755); err != nil {
		return err
	}
	cleanDest := filepath.Clean(destDir)
	for _, f := range zr.File {
		rel := filepath.Clean(filepath.FromSlash(f.Name))
		if strings.HasPrefix(rel, "..") || filepath.IsAbs(rel) {
			continue
		}
		parts := strings.Split(rel, string(filepath.Separator))
		if len(parts) > 1 && strings.EqualFold(parts[0], "MyHomeIP") {
			rel = filepath.Join(parts[1:]...)
		}
		if rel == "." || rel == "" {
			continue
		}
		target := filepath.Join(cleanDest, rel)
		if !strings.HasPrefix(target, cleanDest+string(filepath.Separator)) {
			continue
		}
		if f.FileInfo().IsDir() {
			if err := os.MkdirAll(target, 0o755); err != nil {
				return err
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		oldBak := target + ".old"
		_ = os.Remove(oldBak)
		if _, sErr := os.Stat(target); sErr == nil {
			if os.Remove(target) != nil {
				_ = os.Rename(target, oldBak)
			}
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		wf, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
		if err != nil {
			_ = rc.Close()
			return err
		}
		_, cErr := io.Copy(wf, rc)
		_ = rc.Close()
		wErr := wf.Close()
		if cErr != nil {
			return cErr
		}
		if wErr != nil {
			return wErr
		}
		_ = os.Remove(oldBak)
	}
	return nil
}

func createShortcutsAndUninstallEntry(installDir string) {
	targetExe := filepath.Join(installDir, "MyHomeIP.exe")
	icoPath := filepath.Join(installDir, "AppIcon.ico")

	// 1. Create Desktop and Start Menu .lnk shortcuts via WScript.Shell COM
	psScript := fmt.Sprintf(`
$ws = New-Object -ComObject WScript.Shell
$desktop = [Environment]::GetFolderPath('Desktop')
$programs = [Environment]::GetFolderPath('Programs')
foreach ($dir in @($desktop, $programs)) {
  if ($dir -and (Test-Path $dir)) {
    $lnk = $ws.CreateShortcut((Join-Path $dir 'MyHomeIP.lnk'))
    $lnk.TargetPath = %q
    $lnk.WorkingDirectory = %q
    $lnk.IconLocation = %q
    $lnk.Description = 'MyHomeIP 住宅 IP 与智能分流客户端'
    $lnk.Save()
  }
}
`, targetExe, installDir, icoPath+",0")

	psCmd := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", psScript)
	netenv.HideSubprocessWindow(psCmd)
	_ = psCmd.Run()

	// 2. Register HKCU Uninstall entry for Windows Installed Apps
	uninstKey := `HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\MyHomeIP`
	regEntries := [][3]string{
		{"DisplayName", "REG_SZ", "MyHomeIP"},
		{"DisplayVersion", "REG_SZ", setupVersion},
		{"Publisher", "REG_SZ", "MyHomeIP"},
		{"DisplayIcon", "REG_SZ", targetExe},
		{"InstallLocation", "REG_SZ", installDir},
		{"UninstallString", "REG_SZ", fmt.Sprintf(`"%s" --uninstall`, targetExe)},
		{"NoModify", "REG_DWORD", "1"},
		{"NoRepair", "REG_DWORD", "1"},
	}
	for _, item := range regEntries {
		rc := exec.Command("reg.exe", "add", uninstKey, "/v", item[0], "/t", item[1], "/d", item[2], "/f")
		netenv.HideSubprocessWindow(rc)
		_ = rc.Run()
	}
}

func main() {
	silent := flag.Bool("silent", false, "Silent unattended installation")
	customDir := flag.String("dir", "", "Custom target installation directory")
	flag.Parse()

	installDir := strings.TrimSpace(*customDir)
	if installDir == "" {
		localAppData := os.Getenv("LOCALAPPDATA")
		if localAppData == "" {
			if h, err := os.UserHomeDir(); err == nil {
				localAppData = filepath.Join(h, "AppData", "Local")
			}
		}
		installDir = filepath.Join(localAppData, "Programs", "MyHomeIP")
	}

	if !*silent {
		prompt := fmt.Sprintf(
			"即将安装或升级 MyHomeIP v%s 至：\n%s\n\n将自动创建桌面与开始菜单快捷方式，并在安装完成后启动 MyHomeIP。",
			setupVersion,
			installDir,
		)
		if showMsgBox("安装 MyHomeIP", prompt, mbOKCancel|mbIconInfo) != idOK {
			return
		}
	}

	zipBytes, err := readEmbeddedZip()
	if err != nil {
		if !*silent {
			showMsgBox("安装失败", err.Error(), mbOK|mbIconError)
		}
		os.Exit(1)
	}

	stopRunningProcesses(installDir)

	if err := extractPayloadToDir(zipBytes, installDir); err != nil {
		if !*silent {
			showMsgBox("安装失败", fmt.Sprintf("释放程序文件失败：\n%v", err), mbOK|mbIconError)
		}
		os.Exit(1)
	}

	time.Sleep(180 * time.Millisecond)
	if _, sErr := os.Stat(filepath.Join(installDir, "myhomeipd.exe")); sErr != nil {
		if !*silent {
			showMsgBox(
				"安全软件拦截提示",
				fmt.Sprintf("安装目录中的后台服务文件 myhomeipd.exe 被本机安全软件拦截隔离：\n%s\n\n请先将该目录加入安全软件「信任区」并从隔离区恢复，或加入信任区后重新运行本安装包。", installDir),
				mbOK|mbIconError,
			)
		}
		os.Exit(1)
	}

	createShortcutsAndUninstallEntry(installDir)

	launchExe := filepath.Join(installDir, "MyHomeIP.exe")
	cmd := exec.Command(launchExe)
	_ = cmd.Start()
}
