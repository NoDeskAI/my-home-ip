package internal

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"my-home-ip/internal/daemon"
	"my-home-ip/internal/model"
	"my-home-ip/internal/procmap"
	"my-home-ip/internal/singbox"
)

func copyTestExecutable(t *testing.T, src, dst string) {
	t.Helper()
	b, err := os.ReadFile(src)
	if err != nil {
		t.Fatalf("read %s: %v", src, err)
	}
	if err := os.WriteFile(dst, b, 0o755); err != nil {
		t.Fatalf("write %s: %v", dst, err)
	}
}

func startMinimalSOCKS5Server(t *testing.T) (port int, closeFn func()) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				br := bufio.NewReader(conn)
				hdr := make([]byte, 2)
				if _, err := io.ReadFull(br, hdr); err != nil || hdr[0] != 0x05 {
					return
				}
				methods := make([]byte, int(hdr[1]))
				if _, err := io.ReadFull(br, methods); err != nil {
					return
				}
				_, _ = conn.Write([]byte{0x05, 0x00})

				req := make([]byte, 4)
				if _, err := io.ReadFull(br, req); err != nil || req[0] != 0x05 || req[1] != 0x01 {
					return
				}
				var host string
				switch req[3] {
				case 0x01:
					ipb := make([]byte, 4)
					if _, err := io.ReadFull(br, ipb); err != nil {
						return
					}
					host = net.IP(ipb).String()
				case 0x03:
					dl, err := br.ReadByte()
					if err != nil {
						return
					}
					db := make([]byte, int(dl))
					if _, err := io.ReadFull(br, db); err != nil {
						return
					}
					host = string(db)
				default:
					return
				}
				var pb [2]byte
				if _, err := io.ReadFull(br, pb[:]); err != nil {
					return
				}
				dstAddr := net.JoinHostPort(host, fmt.Sprintf("%d", binary.BigEndian.Uint16(pb[:])))
				up, err := net.DialTimeout("tcp4", dstAddr, 2*time.Second)
				if err != nil {
					_, _ = conn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
					return
				}
				defer up.Close()
				_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0})
				done := make(chan struct{}, 2)
				go func() { _, _ = io.Copy(up, br); done <- struct{}{} }()
				go func() { _, _ = io.Copy(conn, up); done <- struct{}{} }()
				<-done
			}(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, func() { _ = ln.Close() }
}

func locateTrafficBoxForTest() string {
	ext := ""
	if runtime.GOOS == "windows" {
		ext = ".exe"
	}
	rel := filepath.Clean(filepath.Join("..", "..", "traffic-box", "target", "release", "traffic-box"+ext))
	if st, err := os.Stat(rel); err == nil && !st.IsDir() {
		if abs, aErr := filepath.Abs(rel); aErr == nil {
			return abs
		}
		return rel
	}
	return singbox.FindKernelBinary(model.EngineCoreTrafficBox, "")
}

func TestDualKernelModelAndHotSwitchE2E(t *testing.T) {
	if got := model.EffectiveEngineCore(model.AppConfig{}); got != model.EngineCoreTrafficBox {
		t.Fatalf("expected default EffectiveEngineCore=%q, got %q", model.EngineCoreTrafficBox, got)
	}
	if core, ok := model.ParseEngineCore("SING-BOX"); !ok || core != model.EngineCoreSingBox {
		t.Fatalf("ParseEngineCore(SING-BOX) = (%q, %v)", core, ok)
	}
	if core, ok := model.ParseEngineCore("traffic-box"); !ok || core != model.EngineCoreTrafficBox {
		t.Fatalf("ParseEngineCore(traffic-box) = (%q, %v)", core, ok)
	}
	if _, ok := model.ParseEngineCore("unknown-core"); ok {
		t.Fatal("expected ParseEngineCore(unknown-core) to fail")
	}
	if !procmap.IsInternalEngineProcess("/Applications/MyHomeIP.app/Contents/MacOS/traffic-box") ||
		!procmap.IsInternalEngineProcess(`C:\Users\demo\AppData\Local\Programs\MyHomeIP\traffic-box.exe`) {
		t.Fatal("expected traffic-box to be recognized by IsInternalEngineProcess")
	}
	winDir := `C:\Users\demo\AppData\Local\Programs\MyHomeIP`
	if !singbox.IsSameDirSingBoxExecutable(`C:\Users\demo\AppData\Local\Programs\MyHomeIP\traffic-box.exe`, winDir) ||
		!singbox.IsSameDirSingBoxExecutable(`C:\Users\demo\AppData\Local\Programs\MyHomeIP\traffic-box.exe.old.99`, winDir) {
		t.Fatal("expected traffic-box.exe and .old to match IsSameDirSingBoxExecutable")
	}

	tbSrc := locateTrafficBoxForTest()
	sbSrc := singbox.FindKernelBinary(model.EngineCoreSingBox, "")
	if tbSrc == "" || sbSrc == "" {
		t.Skipf("skipping live dual-kernel hot-switch test (traffic-box=%q, sing-box=%q)", tbSrc, sbSrc)
	}

	binDir := t.TempDir()
	ext := ""
	if runtime.GOOS == "windows" {
		ext = ".exe"
	}
	tbBin := filepath.Join(binDir, "traffic-box"+ext)
	sbBin := filepath.Join(binDir, "sing-box"+ext)
	copyTestExecutable(t, tbSrc, tbBin)
	copyTestExecutable(t, sbSrc, sbBin)

	socksPort, closeSocks := startMinimalSOCKS5Server(t)
	defer closeSocks()

	echoHTTP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("DUAL_KERNEL_OK"))
	}))
	defer echoHTTP.Close()

	dispLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dispPort := dispLn.Addr().(*net.TCPAddr).Port
	_ = dispLn.Close()

	resLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	resLocalPort := resLn.Addr().(*net.TCPAddr).Port
	_ = resLn.Close()

	cfgDir := t.TempDir()
	store, err := model.NewStore(cfgDir)
	if err != nil {
		t.Fatal(err)
	}
	_, err = store.Update(func(c *model.AppConfig) error {
		c.Enabled = true
		c.TunEnabled = false
		c.DispatcherPort = dispPort
		c.Proxies = []model.ResidentialProxy{
			{
				ID:          "res-dk",
				Name:        "LocalRes",
				Protocol:    "socks5",
				Server:      "127.0.0.1",
				Port:        socksPort,
				TransitMode: model.TransitModeDirect,
				LocalPort:   resLocalPort,
			},
		}
		c.Series = []model.Series{
			{
				ID:      "ser-dk",
				Name:    "LocalTest",
				ProxyID: "res-dk",
				Enabled: true,
				Domains: []string{"127.0.0.1"},
			},
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	// Pass sbBin as --singbox-bin hint (just like privilege-ctl.sh / tray launcher);
	// because engine_core is unset by default, MyHomeIP v3.0 must auto-select sibling traffic-box!
	srv := daemon.NewServer(store, sbBin, cfgDir)
	defer srv.Shutdown()
	if err := srv.Reconcile(); err != nil {
		t.Fatalf("initial Reconcile (expected traffic-box): %v", err)
	}

	apiSrv := httptest.NewServer(srv.Handler())
	defer apiSrv.Close()

	apiCall := func(method, path string, payload any) map[string]any {
		t.Helper()
		var body io.Reader
		if payload != nil {
			b, _ := json.Marshal(payload)
			body = bytes.NewReader(b)
		}
		req, err := http.NewRequest(method, apiSrv.URL+path, body)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-MyHomeIP-Token", store.Token())
		if payload != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s %s returned %d: %s", method, path, resp.StatusCode, string(raw))
		}
		var out map[string]any
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatalf("decode %s: %v", path, err)
		}
		return out
	}

	verifyProxyDataPlane := func(label string) {
		t.Helper()
		livePort := store.Snapshot().Proxies[0].LocalPort
		pURL, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", livePort))
		tr := &http.Transport{Proxy: http.ProxyURL(pURL), DisableKeepAlives: true}
		defer tr.CloseIdleConnections()
		cl := &http.Client{Transport: tr, Timeout: 3 * time.Second}
		resp, err := cl.Get(echoHTTP.URL)
		if err != nil {
			t.Fatalf("[%s] proxy GET failed: %v", label, err)
		}
		data, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if strings.TrimSpace(string(data)) != "DUAL_KERNEL_OK" {
			t.Fatalf("[%s] unexpected proxy body: %q", label, string(data))
		}
	}

	// 1. Default kernel must be traffic-box v1.0.x
	st1 := apiCall(http.MethodGet, "/api/status", nil)
	if st1["engine_core"] != "traffic-box" {
		t.Fatalf("expected default engine_core=traffic-box, got %v", st1["engine_core"])
	}
	if st1["traffic_box_available"] != true || st1["sing_box_available"] != true {
		t.Fatalf("expected both kernels available, got tb=%v sb=%v", st1["traffic_box_available"], st1["sing_box_available"])
	}
	verifyProxyDataPlane("traffic-box-initial")
	_ = apiCall(http.MethodGet, "/api/monitor", nil)
	st1After := apiCall(http.MethodGet, "/api/status", nil)
	mem, _ := st1After["engine_memory_bytes"].(float64)
	if mem <= 0 || mem > 35*1024*1024 {
		t.Fatalf("expected realistic physical footprint (0 < mem <= 35 MiB) from traffic-box, got %v (%v)", mem, st1After["engine_memory_text"])
	}
	t.Logf("traffic-box v%v real physical footprint: %.0f bytes (%v), sing-box version: v%v",
		st1After["traffic_box_version"], mem, st1After["engine_memory_text"], st1After["sing_box_version"])

	// 2. Hot-switch at runtime to sing-box
	_ = apiCall(http.MethodPost, "/api/settings", map[string]any{"engine_core": "sing-box"})
	st2 := apiCall(http.MethodGet, "/api/status", nil)
	if st2["engine_core"] != "sing-box" {
		t.Fatalf("expected hot-switched engine_core=sing-box, got %v", st2["engine_core"])
	}
	tray2 := apiCall(http.MethodGet, "/api/tray-state", nil)
	if tray2["engine_core"] != "sing-box" {
		t.Fatalf("expected tray-state engine_core=sing-box, got %v", tray2["engine_core"])
	}
	verifyProxyDataPlane("sing-box-switched")

	// 3. Hot-switch back to traffic-box
	_ = apiCall(http.MethodPost, "/api/settings", map[string]any{"engine_core": "traffic-box"})
	st3 := apiCall(http.MethodGet, "/api/status", nil)
	if st3["engine_core"] != "traffic-box" {
		t.Fatalf("expected hot-switched engine_core=traffic-box, got %v", st3["engine_core"])
	}
	if ver, _ := st3["engine_version"].(string); !strings.HasPrefix(ver, "1.0.") {
		t.Fatalf("expected traffic-box engine_version=1.0.x, got %q", ver)
	}
	if tbVer, _ := st3["traffic_box_version"].(string); !strings.HasPrefix(tbVer, "1.0.") {
		t.Fatalf("expected traffic_box_version=1.0.x, got %q", tbVer)
	}
	if sbVer, _ := st3["sing_box_version"].(string); sbVer == "" {
		t.Fatalf("expected non-empty sing_box_version, got %q", sbVer)
	}
	verifyProxyDataPlane("traffic-box-switched-back")
}
