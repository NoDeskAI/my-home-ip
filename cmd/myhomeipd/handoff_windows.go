//go:build windows

package main

import (
	"log"
	"os"
	"path/filepath"
	"strings"

	"my-home-ip/internal/netenv"
	"my-home-ip/internal/singbox"
)

func initPlatformLogging(configDir string) func() {
	if strings.TrimSpace(configDir) == "" {
		return func() {}
	}
	_ = os.MkdirAll(configDir, 0o700)
	logPath := filepath.Join(configDir, "myhomeipd.log")
	flags := os.O_CREATE | os.O_WRONLY | os.O_APPEND
	if st, err := os.Stat(logPath); err == nil && st.Size() > 512*1024 {
		flags = os.O_CREATE | os.O_WRONLY | os.O_TRUNC
	}
	f, err := os.OpenFile(logPath, flags, 0o600)
	if err != nil {
		return func() {}
	}
	log.SetOutput(f)
	log.SetFlags(log.LstdFlags)
	return func() {
		_ = f.Close()
	}
}

func forceReclaimSameDirDaemon() {
	singbox.ReapOtherSameDirDaemons("")
}

func preparePlatformStartup(elevateHandoff bool, configDir, userHome, singboxBin string) {
	singbox.ReapOrphanedSingBox(singboxBin, 0)
	if exe, err := os.Executable(); err == nil {
		if resolved, rErr := filepath.EvalSymlinks(exe); rErr == nil && resolved != "" {
			exe = resolved
		}
		dir := filepath.Dir(exe)
		if entries, rErr := os.ReadDir(dir); rErr == nil {
			for _, e := range entries {
				if !e.IsDir() {
					lower := strings.ToLower(e.Name())
					if strings.HasSuffix(lower, ".old") || strings.Contains(lower, ".exe.old.") {
						_ = os.Remove(filepath.Join(dir, e.Name()))
					}
				}
			}
		}
		if netenv.IsPrivileged() && (elevateHandoff || netenv.IsWindowsElevatedDaemonTaskRegistered(exe)) {
			sbPath := strings.TrimSpace(singboxBin)
			if sbPath == "" {
				for _, kName := range []string{"sing-box.exe", "traffic-box.exe"} {
					cand := filepath.Join(dir, kName)
					if _, sErr := os.Stat(cand); sErr == nil {
						sbPath = cand
						break
					}
				}
			}
			if regErr := netenv.RegisterWindowsElevatedDaemonTask(exe, configDir, userHome, sbPath); regErr != nil {
				log.Printf("warn: register elevated scheduled task failed: %v", regErr)
			}
		}
	}
}
