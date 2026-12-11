//go:build !windows

package main

func initPlatformLogging(_ string) func() {
	return func() {}
}

func forceReclaimSameDirDaemon() {}

func preparePlatformStartup(_ bool, _, _, _ string) {}
