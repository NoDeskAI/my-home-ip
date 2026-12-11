package main

import (
	"context"
	"flag"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"my-home-ip/internal/daemon"
	"my-home-ip/internal/model"
	"my-home-ip/internal/netenv"
)

func requestGracefulDaemonShutdown(listenAddr, token string) {
	if token == "" {
		return
	}
	req, err := http.NewRequest(http.MethodPost, "http://"+listenAddr+"/api/daemon/shutdown", nil)
	if err != nil {
		return
	}
	req.Header.Set("X-MyHomeIP-Token", token)
	cl := &http.Client{
		Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true},
		Timeout:   900 * time.Millisecond,
	}
	if resp, dErr := cl.Do(req); dErr == nil {
		_ = resp.Body.Close()
	}
}

// acquireListenerWithHandoff binds listenAddr and returns the live net.Listener WITHOUT closing it,
// eliminating any port-unbound gap between port handoff and HTTP server startup.
func acquireListenerWithHandoff(listenAddr, token string, waitHandoff bool) (net.Listener, error) {
	ln, err := net.Listen("tcp4", listenAddr)
	if err == nil || !waitHandoff {
		return ln, err
	}

	deadline := time.Now().Add(8 * time.Second)
	start := time.Now()
	shutdownAttempts := 0
	reclaimed := false
	var lastErr error = err

	for time.Now().Before(deadline) {
		elapsed := time.Since(start)
		if (shutdownAttempts == 0 && elapsed >= 150*time.Millisecond) ||
			(shutdownAttempts == 1 && elapsed >= 1050*time.Millisecond) {
			shutdownAttempts++
			requestGracefulDaemonShutdown(listenAddr, token)
		}
		if !reclaimed && elapsed >= 1800*time.Millisecond {
			reclaimed = true
			forceReclaimSameDirDaemon()
		}
		time.Sleep(100 * time.Millisecond)
		ln, lastErr = net.Listen("tcp4", listenAddr)
		if lastErr == nil {
			return ln, nil
		}
	}
	return nil, lastErr
}

func main() {
	defaultHome, _ := os.UserHomeDir()
	defaultDir := netenv.DefaultConfigDir(defaultHome)

	var (
		configDir       = flag.String("config-dir", defaultDir, "Directory storing config.json and api.token")
		userHome        = flag.String("user-home", defaultHome, "Console user home directory")
		singboxBin      = flag.String("singbox-bin", "", "Explicit path to sing-box binary")
		ownerUID        = flag.Int("owner-uid", -1, "Optional console user UID to keep config files readable by GUI")
		ownerGID        = flag.Int("owner-gid", -1, "Optional console user GID")
		elevateHandoff  = flag.Bool("elevate-handoff", false, "Register Windows elevated scheduled task and take over daemon port")
		waitPortHandoff = flag.Bool("wait-port-handoff", false, "Wait briefly for previous daemon instance to release port")
	)
	flag.Parse()

	closeLog := initPlatformLogging(*configDir)
	defer closeLog()

	store, err := model.NewStoreWithOwner(*configDir, *ownerUID, *ownerGID)
	if err != nil {
		log.Fatalf("初始化配置目录失败: %v", err)
	}

	cfg := store.Snapshot()
	ln, err := acquireListenerWithHandoff(cfg.ListenAddr, store.Token(), *elevateHandoff || *waitPortHandoff)
	if err != nil {
		log.Fatalf("接管控制端口 %s 失败: %v", cfg.ListenAddr, err)
	}

	preparePlatformStartup(*elevateHandoff, *configDir, *userHome, *singboxBin)

	srv := daemon.NewServer(store, *singboxBin, *userHome)
	srv.PrepareAsyncBoot()

	httpSrv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		log.Printf("myhomeipd listening on http://%s (privileged=%v)", cfg.ListenAddr, netenv.IsPrivileged())
		if err := httpSrv.Serve(ln); err != nil && err != http.ErrServerClosed {
			errCh <- err
		}
	}()

	go func() {
		if err := srv.StartBackgroundWatcher(); err != nil {
			log.Printf("初始同步警告: %v", err)
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	select {
	case sig := <-sigCh:
		log.Printf("收到信号 %v，正在清理系统规则与代理内核...", sig)
	case err := <-errCh:
		log.Printf("HTTP 服务异常退出: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(ctx)
	srv.Shutdown()
}
