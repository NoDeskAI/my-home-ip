//go:build !windows

package singbox

import (
	"os"
	"os/exec"
	"syscall"
	"time"
)

func configureSingBoxCmdPlatform(_ *exec.Cmd) {}

func bindProcessToDaemonJob(_ *os.Process) {}

func CleanupStaleMyHomeIPWinTunAdapters() int {
	return 0
}

func ReapOrphanedSingBox(_ string, _ int) int {
	return 0
}

func ReapOtherSameDirDaemons(_ string) int {
	return 0
}

func gracefulStopProcess(p *os.Process, done <-chan struct{}) {
	if p == nil {
		return
	}
	_ = p.Signal(syscall.SIGTERM)
	if done == nil {
		return
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		_ = p.Kill()
	}
}
