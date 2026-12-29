//go:build windows

package daemon

import (
	"archive/zip"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"my-home-ip/internal/netenv"
)

func buildGHCommand(ctx context.Context, ghBin, userHome string, _ int, extraEnv []string, stripAuthEnv bool, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, ghBin, args...)
	netenv.HideSubprocessWindow(cmd)
	cmd.Env = filterAndMergeGHEnv(os.Environ(), userHome, extraEnv, stripAuthEnv)
	return cmd
}

func runGHAuthToken(ctx context.Context, ghBin, userHome string, uid int) string {
	cmd := buildGHCommand(ctx, ghBin, userHome, uid, nil, false, "auth", "token", "--hostname", "github.com")
	if out, err := cmd.Output(); err == nil {
		if tok := strings.TrimSpace(string(out)); tok != "" {
			return tok
		}
	}
	return ""
}

func extractZipArchive(zipPath, destDir string) error {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return err
	}
	defer zr.Close()

	cleanDest := filepath.Clean(destDir)
	for _, f := range zr.File {
		rel := filepath.Clean(filepath.FromSlash(f.Name))
		if strings.HasPrefix(rel, "..") || filepath.IsAbs(rel) {
			continue
		}
		// Strip optional single top-level "MyHomeIP\" folder inside release zip
		parts := strings.Split(rel, string(filepath.Separator))
		if len(parts) > 1 && strings.EqualFold(parts[0], "MyHomeIP") {
			rel = filepath.Join(parts[1:]...)
		}
		if rel == "." || rel == "" {
			continue
		}
		outPath := filepath.Join(cleanDest, rel)
		if !strings.HasPrefix(outPath, cleanDest+string(filepath.Separator)) && outPath != cleanDest {
			continue
		}
		if f.FileInfo().IsDir() {
			if err := os.MkdirAll(outPath, 0o755); err != nil {
				return err
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
			return err
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		wf, err := os.OpenFile(outPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
		if err != nil {
			_ = rc.Close()
			return err
		}
		_, copyErr := io.Copy(wf, io.LimitReader(rc, 256*1024*1024))
		_ = rc.Close()
		closeErr := wf.Close()
		if copyErr != nil {
			return copyErr
		}
		if closeErr != nil {
			return closeErr
		}
	}
	return nil
}

func (u *Updater) resolveWindowsInstallDir() string {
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
		return filepath.Dir(exe)
	}
	if localAppData := os.Getenv("LOCALAPPDATA"); localAppData != "" {
		return filepath.Join(localAppData, "Programs", "MyHomeIP")
	}
	return "."
}

func copyFileAtomic(src, dst string) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}

	// Stage and verify the new file inside installDir\_update_stage FIRST before renaming the live dst!
	// If an antivirus real-time monitor intercepts or deletes the new binary on write/close,
	// the user's existing working executable remains completely untouched.
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	stageDir := filepath.Join(filepath.Dir(dst), "_update_stage")
	if err := os.MkdirAll(stageDir, 0o755); err != nil {
		_ = in.Close()
		return err
	}
	defer os.RemoveAll(stageDir)

	stagedPath := filepath.Join(stageDir, filepath.Base(dst))
	out, err := os.OpenFile(stagedPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		_ = in.Close()
		return err
	}
	_, copyErr := io.Copy(out, in)
	_ = in.Close()
	closeErr := out.Close()
	if copyErr != nil {
		_ = os.Remove(stagedPath)
		return copyErr
	}
	if closeErr != nil {
		_ = os.Remove(stagedPath)
		return closeErr
	}
	// Brief pause so AV minifilter real-time scan completes before we touch the active binary
	time.Sleep(120 * time.Millisecond)
	if st, sErr := os.Stat(stagedPath); sErr != nil || st.Size() == 0 {
		return errors.New("更新文件落地时被本机安全软件拦截删除，请先将安装目录加入火绒或杀毒软件信任区后再试")
	}

	// Clean up any unlocked stale .old* backups from prior updates
	if oldMatches, _ := filepath.Glob(dst + ".old*"); len(oldMatches) > 0 {
		for _, m := range oldMatches {
			_ = os.Remove(m)
		}
	}

	oldBackup := dst + ".old"
	hadExisting := false
	if _, err := os.Stat(dst); err == nil {
		hadExisting = true
		if rErr := os.Rename(dst, oldBackup); rErr != nil {
			oldBackup = fmt.Sprintf("%s.old.%d", dst, time.Now().UnixNano())
			if rErr2 := os.Rename(dst, oldBackup); rErr2 != nil {
				return rErr2
			}
		}
	}

	rollback := func() {
		if hadExisting {
			if _, bErr := os.Stat(oldBackup); bErr == nil {
				_ = os.Rename(oldBackup, dst)
			}
		}
	}

	if err := os.Rename(stagedPath, dst); err != nil {
		rollback()
		return err
	}
	if st, sErr := os.Stat(dst); sErr != nil || st.Size() == 0 {
		rollback()
		return errors.New("替换更新文件后被本机安全软件拦截移除，已自动回滚原程序，请将安装目录加入信任区后重试")
	}
	_ = os.Remove(oldBackup) // Succeeds immediately for non-running files; running .old cleaned on next launch
	return nil
}

func (u *Updater) installVerifiedZip(_ context.Context, tmpDir, zipPath string, skipRestart bool) error {
	extractDir := filepath.Join(tmpDir, "extracted")
	if err := os.MkdirAll(extractDir, 0o755); err != nil {
		return u.setPipelineError(err)
	}
	if err := extractZipArchive(zipPath, extractDir); err != nil {
		return u.setPipelineError(fmt.Errorf("解压安装包失败: %w", err))
	}

	newDaemonBin := filepath.Join(extractDir, "myhomeipd.exe")
	newUIBin := filepath.Join(extractDir, "MyHomeIP.exe")
	if st, err := os.Stat(newDaemonBin); err != nil || st.IsDir() {
		return u.setPipelineError(errors.New("更新包结构无效：缺少 myhomeipd.exe"))
	}
	if st, err := os.Stat(newUIBin); err != nil || st.IsDir() {
		return u.setPipelineError(errors.New("更新包结构无效：缺少 MyHomeIP.exe"))
	}

	u.mu.Lock()
	u.status.Phase = "installing"
	if u.status.ProgressPct < 94 {
		u.status.ProgressPct = 94
	}
	u.status.Message = "正在替换新版本程序文件..."
	u.bumpStateSeqLocked()
	u.mu.Unlock()

	installDir := u.resolveWindowsInstallDir()
	if err := os.MkdirAll(installDir, 0o755); err != nil {
		return u.setPipelineError(fmt.Errorf("目标安装目录不可写: %w", err))
	}

	entries, err := os.ReadDir(extractDir)
	if err != nil {
		return u.setPipelineError(err)
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		src := filepath.Join(extractDir, e.Name())
		dst := filepath.Join(installDir, e.Name())
		if err := copyFileAtomic(src, dst); err != nil {
			return u.setPipelineError(fmt.Errorf("更新文件 %s 失败: %w", e.Name(), err))
		}
	}

	u.mu.Lock()
	if skipRestart {
		u.status.Phase = "done"
		u.status.ProgressPct = 100
		u.status.HasUpdate = false
		u.status.Message = "更新安装完成"
		u.bumpStateSeqLocked()
		u.mu.Unlock()
		return nil
	}
	u.status.Phase = "restarting"
	u.status.ProgressPct = 100
	u.status.Message = "更新已完成，正在重启新版本服务与托盘..."
	u.bumpStateSeqLocked()
	u.mu.Unlock()

	go func() {
		time.Sleep(300 * time.Millisecond)
		wasPrivileged := u.srv != nil && u.srv.privileged
		u.srv.Shutdown()
		trayNotified := notifyWindowsTrayUpdateRestart()
		// Always spawn the replacement daemon directly when running elevated so Administrator
		// privileges are seamlessly inherited across in-app updates without dropping to standard mode.
		if wasPrivileged || !trayNotified {
			targetDaemon := filepath.Join(installDir, "myhomeipd.exe")
			daemonCmd := exec.Command(targetDaemon, u.srv.buildDaemonArgs("--wait-port-handoff")...)
			netenv.HideSubprocessWindow(daemonCmd)
			_ = daemonCmd.Start()
		}
		os.Exit(0)
	}()
	return nil
}
