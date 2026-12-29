package internal_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/md5"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"my-home-ip/internal/daemon"
	"my-home-ip/internal/intercept"
	"my-home-ip/internal/model"
	"my-home-ip/internal/netenv"
	"my-home-ip/internal/procmap"
	"my-home-ip/internal/singbox"
)

func TestExtractCarriersAndSingBoxCheck(t *testing.T) {
	sampleYAML := `
proxies:
  - name: 剩余流量：461 GB
    type: vless
    server: relay-gw1.example.net
    port: 443
    uuid: 00000000-0000-4000-8000-000000000001
  - name: 🇯🇵日本专线02|BGP|流媒体
    type: hysteria2
    server: relay-hy16.example.net
    port: 60000
    mport: 60000-65530
    skip-cert-verify: true
    sni: cdn.example.com
    password: pass-hy2
  - name: 🇺🇸美国洛杉矶01|流媒体|0.01x
    type: vless
    server: us1.example.net
    port: 443
    uuid: 00000000-0000-4000-8000-000000000001
    tls: true
    flow: xtls-rprx-vision
    client-fingerprint: safari
    servername: iosapps.itunes.apple.com
    reality-opts:
      public-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE
      short-id: 01020304
`
	list := daemon.ExtractCarriersFromClashYAML(sampleYAML)
	if len(list) != 2 {
		t.Fatalf("expected 2 non-banner carriers, got %d: %+v", len(list), list)
	}
	if !list[0].Direct || list[0].Name != "🇺🇸美国洛杉矶01|流媒体|0.01x" {
		t.Fatalf("expected direct VLESS node ranked first, got %+v", list[0])
	}
	if list[1].Direct {
		t.Fatalf("expected BGP node marked Direct=false, got %+v", list[1])
	}
	for i, c := range list {
		ob, err := model.BuildTransitOutbound(c.URI, fmt.Sprintf("t-%d", i), "en0")
		if err != nil || ob == nil {
			t.Fatalf("BuildTransitOutbound(%q) failed: %v", c.URI, err)
		}
	}
}

func TestParseQuickProxyFormats(t *testing.T) {
	cases := []struct {
		raw   string
		proto string
		host  string
		port  int
		user  string
		pass  string
	}{
		{"203.0.113.42:10800:alice:sec:ret", "socks5", "203.0.113.42", 10800, "alice", "sec:ret"},
		{"bob:p@ss@1.2.3.4:1080", "http", "1.2.3.4", 1080, "bob", "p@ss"},
		{"socks5://u1:p1@9.9.9.9:9000", "socks5", "9.9.9.9", 9000, "u1", "p1"},
		{"https://u2:p2@proxy.example.com:443", "https", "proxy.example.com", 443, "u2", "p2"},
	}
	for _, tc := range cases {
		got, err := model.ParseQuickProxy(tc.raw, tc.proto)
		if err != nil {
			t.Fatalf("ParseQuickProxy(%q) error: %v", tc.raw, err)
		}
		if got.Protocol != tc.proto || got.Server != tc.host || got.Port != tc.port || got.Username != tc.user || got.Password != tc.pass {
			t.Fatalf("ParseQuickProxy(%q) mismatch: %+v", tc.raw, got)
		}
	}
}

func TestSingBoxConfigCheckWithRealKernel(t *testing.T) {
	bin := singbox.FindBinary("")
	if bin == "" {
		t.Skip("sing-box binary not found")
	}

	cfg := model.DefaultConfig()
	cfg.TunEnabled = true
	cfg.Proxies = []model.ResidentialProxy{
		{
			ID:         "res-us1",
			Name:       "US Residential",
			Protocol:   "socks5",
			Server:     "203.0.113.42",
			Port:       10800,
			Username:   "demo",
			Password:   "demo",
			TransitURI: "hy2://pass123@example.com:60000?sni=iosapps.itunes.apple.com&mport=60000-65530#USCarrier",
			LocalPort:  21911,
		},
	}
	cfg.Rules = []model.AppRule{
		{
			ID:      "rule-agy",
			AppName: "Antigravity",
			AppPath: "/Applications/Antigravity.app",
			ProxyID: "res-us1",
			Enabled: true,
		},
	}

	env := netenv.Detect(21899, 21999, "")
	sbCfg, err := singbox.BuildConfig(cfg, env, true, 21901)
	if err != nil {
		t.Fatalf("BuildConfig failed: %v", err)
	}

	// Verify TUN uses mixed stack (system TCP + gvisor UDP) + non-RFC1918 TEST-NET-2 address so it never collides with 172.16.0.0/12 or OpenVPN utun routes.
	inbounds, _ := sbCfg["inbounds"].([]map[string]any)
	if len(inbounds) == 0 || inbounds[0]["type"] != "tun" {
		t.Fatalf("expected tun inbound first, got %+v", inbounds)
	}
	if inbounds[0]["stack"] != "mixed" {
		t.Fatalf("expected mixed stack, got %v", inbounds[0]["stack"])
	}
	addrs, _ := inbounds[0]["address"].([]string)
	if len(addrs) != 1 || addrs[0] != "198.51.100.1/30" {
		t.Fatalf("expected 198.51.100.1/30 TUN address, got %v", addrs)
	}
	for _, ex := range env.LocalSubnets {
		if ex == "198.51.100.0/30" || ex == "198.51.100.0/24" {
			t.Fatalf("TUN address block must not be in route_exclude_address: %v", env.LocalSubnets)
		}
	}

	// Verify NO global sniff or hijack-dns rules touch unconfigured apps.
	routeMap, _ := sbCfg["route"].(map[string]any)
	rulesList, _ := routeMap["rules"].([]map[string]any)
	for _, r := range rulesList {
		act, _ := r["action"].(string)
		if act == "sniff" || act == "hijack-dns" {
			_, hasIn := r["inbound"]
			_, hasProc := r["process_path_regex"]
			if !hasIn && !hasProc {
				t.Fatalf("found unscoped global %q rule that would affect unconfigured apps: %+v", act, r)
			}
		}
	}

	raw, err := json.MarshalIndent(sbCfg, "", "  ")
	if err != nil {
		t.Fatalf("Marshal failed: %v", err)
	}
	tmp := filepath.Join(t.TempDir(), "sb-check.json")
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		t.Fatalf("WriteFile failed: %v", err)
	}
	if out, err := exec.Command(bin, "check", "-c", tmp).CombinedOutput(); err != nil {
		t.Fatalf("sing-box check failed: %s (%v)", string(out), err)
	}
}

func TestDispatcherProcessAttributionRouting(t *testing.T) {
	// 1. Start mock Residential endpoint
	resLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer resLn.Close()
	go serveBanner(resLn, "ROUTE=RESIDENTIAL")

	// 2. Start mock Clash System Proxy endpoint
	clashLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer clashLn.Close()
	go serveBanner(clashLn, "ROUTE=CLASH_PASSTHROUGH")

	resPort := resLn.Addr().(*net.TCPAddr).Port
	clashPort := clashLn.Addr().(*net.TCPAddr).Port

	dispLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dispPort := dispLn.Addr().(*net.TCPAddr).Port
	_ = dispLn.Close()

	disp := intercept.NewDispatcher()
	if err := disp.Start(dispPort); err != nil {
		t.Fatal(err)
	}
	defer disp.Stop()

	proxies := []model.ResidentialProxy{
		{ID: "res-1", Name: "US-Res", LocalPort: resPort},
	}

	// Case A: Current test binary is NOT pinned -> should pass through to Clash!
	disp.UpdateRouting([]model.AppRule{
		{ID: "r1", AppName: "OtherApp", AppPath: "/Applications/NonExistentApp.app", ProxyID: "res-1", Enabled: true},
	}, nil, proxies, clashPort, clashPort, false)

	gotA := dialAndRead(t, dispPort)
	if gotA != "ROUTE=CLASH_PASSTHROUGH" {
		t.Fatalf("expected passthrough to Clash, got %q", gotA)
	}

	// Case B: Pin current test binary executable path -> libproc should match our live socket & route to Residential!
	selfExe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	selfExe, _ = filepath.EvalSymlinks(selfExe)

	disp.UpdateRouting([]model.AppRule{
		{ID: "r2", AppName: "SelfTestBin", AppPath: selfExe, ProxyID: "res-1", Enabled: true},
	}, nil, proxies, clashPort, clashPort, false)

	gotB := dialAndRead(t, dispPort)
	if gotB != "ROUTE=RESIDENTIAL" {
		t.Fatalf("expected pinned route to Residential, got %q", gotB)
	}

	st := disp.Stats()
	if st.PinnedHits != 1 || st.PassthroughHits != 1 {
		t.Fatalf("unexpected stats: %+v", st)
	}
}

func serveBanner(ln net.Listener, banner string) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func(conn net.Conn) {
			defer conn.Close()
			_, _ = fmt.Fprint(conn, banner)
		}(c)
	}
}

func dialAndRead(t *testing.T, port int) string {
	t.Helper()
	c, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", port), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	b, err := io.ReadAll(c)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestSNIBridgeRestoresDomainFromPoisonedIP(t *testing.T) {
	type recordedReq struct {
		atyp byte
		host string
		port uint16
	}
	reqCh := make(chan recordedReq, 4)

	mockResLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer mockResLn.Close()

	go func() {
		for {
			c, err := mockResLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var greet [3]byte
				if _, err := io.ReadFull(conn, greet[:]); err != nil {
					return
				}
				_, _ = conn.Write([]byte{0x05, 0x00})
				var hdr [4]byte
				if _, err := io.ReadFull(conn, hdr[:]); err != nil {
					return
				}
				var host string
				switch hdr[3] {
				case 0x01:
					var ip4 [4]byte
					_, _ = io.ReadFull(conn, ip4[:])
					host = net.IP(ip4[:]).String()
				case 0x03:
					var l [1]byte
					_, _ = io.ReadFull(conn, l[:])
					d := make([]byte, l[0])
					_, _ = io.ReadFull(conn, d)
					host = string(d)
				}
				var pb [2]byte
				_, _ = io.ReadFull(conn, pb[:])
				port := binary.BigEndian.Uint16(pb[:])
				reqCh <- recordedReq{atyp: hdr[3], host: host, port: port}
				_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	resPort := mockResLn.Addr().(*net.TCPAddr).Port
	var hitCount int
	bridge := intercept.NewSNIBridge(func(seriesID, seriesName, sourceApp, sourceIcon, target, proxyName string) {
		hitCount++
	})
	if err := bridge.Start(0); err != nil {
		t.Fatal(err)
	}
	defer bridge.Stop()

	bridge.UpdateRouting(
		[]model.AppRule{{ID: "rule-1", AppName: "Antigravity", AppPath: "/Applications/Antigravity.app", ProxyID: "res-1", Enabled: true}},
		nil,
		[]model.ResidentialProxy{{ID: "res-1", Name: "US-Res", LocalPort: resPort}},
	)

	// Test 1: >2000-byte TLS ClientHello targeting poisoned IP 159.138.20.20:443 must restore ATYP=0x03 chatgpt.com:443.
	hello := buildTLSClientHelloRecord("chatgpt.com", 2048)
	if len(hello) <= 2000 {
		t.Fatalf("expected >2000-byte ClientHello, got %d", len(hello))
	}
	echoed := sendThroughBridge(t, bridge.Port(), "rule-1", "res-1", net.ParseIP("159.138.20.20").To4(), 443, hello)
	if !bytes.Equal(echoed, hello) {
		t.Fatalf("echoed TLS payload mismatch: got %d bytes, want %d bytes", len(echoed), len(hello))
	}
	got1 := <-reqCh
	if got1.atyp != 0x03 || got1.host != "chatgpt.com" || got1.port != 443 {
		t.Fatalf("expected ATYP=0x03 chatgpt.com:443, got %+v", got1)
	}

	// Test 2: HTTP Host header targeting poisoned IP 159.138.20.20:80 must restore ATYP=0x03 api.example.com:80.
	httpReq := []byte("GET /ping HTTP/1.1\r\nHost: api.example.com:80\r\nConnection: close\r\n\r\n")
	echoedHTTP := sendThroughBridge(t, bridge.Port(), "rule-1", "res-1", net.ParseIP("159.138.20.20").To4(), 80, httpReq)
	if !bytes.Equal(echoedHTTP, httpReq) {
		t.Fatalf("echoed HTTP payload mismatch: %q", string(echoedHTTP))
	}
	got2 := <-reqCh
	if got2.atyp != 0x03 || got2.host != "api.example.com" || got2.port != 80 {
		t.Fatalf("expected ATYP=0x03 api.example.com:80, got %+v", got2)
	}
	if hitCount != 2 {
		t.Fatalf("expected 2 tunnel hits, got %d", hitCount)
	}
}

func sendThroughBridge(t *testing.T, bridgePort int, user, pass string, dstIP net.IP, dstPort uint16, payload []byte) []byte {
	t.Helper()
	c, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", bridgePort), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(4 * time.Second))

	if _, err := c.Write([]byte{0x05, 0x01, 0x02}); err != nil {
		t.Fatal(err)
	}
	var m [2]byte
	if _, err := io.ReadFull(c, m[:]); err != nil || m[1] != 0x02 {
		t.Fatalf("method selection failed: %v %x", err, m)
	}
	var auth bytes.Buffer
	auth.WriteByte(0x01)
	auth.WriteByte(byte(len(user)))
	auth.WriteString(user)
	auth.WriteByte(byte(len(pass)))
	auth.WriteString(pass)
	if _, err := c.Write(auth.Bytes()); err != nil {
		t.Fatal(err)
	}
	var authResp [2]byte
	if _, err := io.ReadFull(c, authResp[:]); err != nil || authResp[1] != 0x00 {
		t.Fatalf("auth failed: %v %x", err, authResp)
	}

	var req bytes.Buffer
	req.Write([]byte{0x05, 0x01, 0x00, 0x01})
	req.Write(dstIP.To4())
	_ = binary.Write(&req, binary.BigEndian, dstPort)
	if _, err := c.Write(req.Bytes()); err != nil {
		t.Fatal(err)
	}
	var rep [10]byte
	if _, err := io.ReadFull(c, rep[:]); err != nil || rep[1] != 0x00 {
		t.Fatalf("connect failed: %v %x", err, rep)
	}

	if _, err := c.Write(payload); err != nil {
		t.Fatal(err)
	}
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
	out, err := io.ReadAll(c)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func buildTLSClientHelloRecord(sni string, paddingLen int) []byte {
	var sniExt bytes.Buffer
	sniBytes := []byte(sni)
	_ = binary.Write(&sniExt, binary.BigEndian, uint16(len(sniBytes)+3))
	sniExt.WriteByte(0x00)
	_ = binary.Write(&sniExt, binary.BigEndian, uint16(len(sniBytes)))
	sniExt.Write(sniBytes)

	var exts bytes.Buffer
	// Padding extension (0x0015) first so SNI sits past 2000 bytes
	_ = binary.Write(&exts, binary.BigEndian, uint16(0x0015))
	_ = binary.Write(&exts, binary.BigEndian, uint16(paddingLen))
	exts.Write(make([]byte, paddingLen))
	// SNI extension (0x0000)
	_ = binary.Write(&exts, binary.BigEndian, uint16(0x0000))
	_ = binary.Write(&exts, binary.BigEndian, uint16(sniExt.Len()))
	exts.Write(sniExt.Bytes())

	var body bytes.Buffer
	body.Write([]byte{0x03, 0x03}) // TLS 1.2 legacy version
	body.Write(make([]byte, 32))   // random
	body.WriteByte(0x00)           // session id len
	body.Write([]byte{0x00, 0x02, 0x13, 0x01})
	body.Write([]byte{0x01, 0x00})
	_ = binary.Write(&body, binary.BigEndian, uint16(exts.Len()))
	body.Write(exts.Bytes())

	var hs bytes.Buffer
	hs.WriteByte(0x01)
	hsLen := body.Len()
	hs.WriteByte(byte(hsLen >> 16))
	hs.WriteByte(byte(hsLen >> 8))
	hs.WriteByte(byte(hsLen))
	hs.Write(body.Bytes())

	var rec bytes.Buffer
	rec.Write([]byte{0x16, 0x03, 0x01})
	_ = binary.Write(&rec, binary.BigEndian, uint16(hs.Len()))
	rec.Write(hs.Bytes())
	return rec.Bytes()
}

func TestSeriesDomainNormalizationAndMatching(t *testing.T) {
	got := model.NormalizeDomainList([]string{
		"*.google.com\nhttps://claude.ai/chats, full:accounts.google.com\nkeyword:openai\n127.0.0.1\n# comment\ngoogle.com",
	})
	want := []string{"google.com", "claude.ai", "full:accounts.google.com", "keyword:openai"}
	if len(got) != len(want) {
		t.Fatalf("NormalizeDomainList got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("item %d: got %q, want %q", i, got[i], want[i])
		}
	}

	cfg := model.DefaultConfig()
	cfg.Series = []model.Series{
		{
			ID:      "ser-g",
			Name:    "Google 系列",
			ProxyID: "res-1",
			Enabled: true,
			Domains: got,
		},
	}
	groups := model.EffectiveDomainRules(cfg)
	for _, host := range []string{"gemini.google.com", "accounts.google.com", "claude.ai", "api.openai.com"} {
		if ok, grp := model.MatchDomain(host, groups); !ok || grp.SeriesID != "ser-g" {
			t.Fatalf("expected %q to match ser-g, got ok=%v grp=%+v", host, ok, grp)
		}
	}
	for _, host := range []string{"res.wx.qq.com", "feishu.cn"} {
		if ok, _ := model.MatchDomain(host, groups); ok {
			t.Fatalf("expected %q NOT to match ser-g", host)
		}
	}
}

func TestDispatcherSeriesDomainRouting(t *testing.T) {
	resLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer resLn.Close()
	go func() {
		for {
			c, err := resLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 512)
				_, _ = conn.Read(buf)
				_, _ = fmt.Fprint(conn, "SERIES_RESIDENTIAL")
			}(c)
		}
	}()

	clashLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer clashLn.Close()
	go func() {
		for {
			c, err := clashLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 512)
				_, _ = conn.Read(buf)
				_, _ = fmt.Fprint(conn, "CLASH_DIRECT")
			}(c)
		}
	}()

	dispLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dispPort := dispLn.Addr().(*net.TCPAddr).Port
	_ = dispLn.Close()

	disp := intercept.NewDispatcher()
	if err := disp.Start(dispPort); err != nil {
		t.Fatal(err)
	}
	defer disp.Stop()

	resPort := resLn.Addr().(*net.TCPAddr).Port
	clashPort := clashLn.Addr().(*net.TCPAddr).Port
	proxies := []model.ResidentialProxy{{ID: "res-1", Name: "US-Res", LocalPort: resPort}}
	cfg := model.DefaultConfig()
	cfg.Series = []model.Series{
		{
			ID:      "ser-google",
			Name:    "Google 系列",
			ProxyID: "res-1",
			Enabled: true,
			Domains: []string{"google.com", "full:accounts.google.com"},
		},
	}
	disp.UpdateRouting(nil, model.EffectiveDomainRules(cfg), proxies, clashPort, clashPort, false)

	sendConnect := func(host string) string {
		c, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", dispPort), 3*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		_, _ = fmt.Fprintf(c, "CONNECT %s:443 HTTP/1.1\r\nHost: %s:443\r\n\r\n", host, host)
		b, _ := io.ReadAll(c)
		return string(b)
	}

	if got := sendConnect("accounts.google.com"); got != "SERIES_RESIDENTIAL" {
		t.Fatalf("expected accounts.google.com to route to SERIES_RESIDENTIAL, got %q", got)
	}
	if got := sendConnect("www.qq.com"); got != "CLASH_DIRECT" {
		t.Fatalf("expected www.qq.com to passthrough to CLASH_DIRECT, got %q", got)
	}
}

func TestSingBoxConfigWithSeriesDomainsAndApps(t *testing.T) {
	bin := singbox.FindBinary("")
	if bin == "" {
		t.Skip("sing-box binary not found")
	}
	cfg := model.DefaultConfig()
	cfg.Proxies = []model.ResidentialProxy{
		{
			ID:        "res-us1",
			Name:      "US Residential",
			Protocol:  "socks5",
			Server:    "203.0.113.42",
			Port:      10800,
			Username:  "demo",
			Password:  "demo",
			LocalPort: 21911,
		},
	}
	cfg.Series = []model.Series{
		{
			ID:      "ser-google",
			Name:    "Google 系列",
			ProxyID: "res-us1",
			Enabled: true,
			Apps: []model.SeriesApp{
				{AppName: "Antigravity", AppPath: "/Applications/Antigravity.app"},
				{AppName: "Gemini", AppPath: "/Applications/Gemini.app"},
			},
			Domains: []string{"google.com", "full:accounts.google.com", "keyword:gemini"},
		},
	}
	env := netenv.Detect(21899, 21999, "")
	sbCfg, err := singbox.BuildConfig(cfg, env, true, 21901)
	if err != nil {
		t.Fatalf("BuildConfig failed: %v", err)
	}
	raw, err := json.MarshalIndent(sbCfg, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	tmp := filepath.Join(t.TempDir(), "sb-series.json")
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(bin, "check", "-c", tmp).CombinedOutput(); err != nil {
		t.Fatalf("sing-box check failed: %s (%v)", string(out), err)
	}
}

func TestLegacyRulesMigratedToSeries(t *testing.T) {
	cfg := model.DefaultConfig()
	cfg.Series = []model.Series{
		{
			ID:      "ser-g",
			Name:    "Google / Gemini 系列",
			ProxyID: "res-1",
			Enabled: true,
			Apps:    []model.SeriesApp{{AppName: "Antigravity", AppPath: "/Applications/Antigravity.app"}},
			Domains: []string{"google.com"},
		},
	}
	cfg.Rules = []model.AppRule{
		{ID: "r1", AppName: "Antigravity", AppPath: "/Applications/Antigravity.app", ProxyID: "res-1", Enabled: true},
		{ID: "r2", AppName: "Claude", AppPath: "/Applications/Claude.app", ProxyID: "res-1", Enabled: true},
	}
	if !model.MigrateLegacyRulesIntoSeries(&cfg) {
		t.Fatal("expected migration to return true")
	}
	if len(cfg.Rules) != 0 {
		t.Fatalf("expected legacy Rules cleared, got %+v", cfg.Rules)
	}
	if len(cfg.Series) != 2 {
		t.Fatalf("expected 2 Series (Antigravity deduplicated, Claude added), got %+v", cfg.Series)
	}
	if cfg.Series[1].Apps[0].AppPath != "/Applications/Claude.app" {
		t.Fatalf("expected migrated Claude series, got %+v", cfg.Series[1])
	}
}

func TestParseClashSubscriptionFormats(t *testing.T) {
	multiLineYAML := `
mixed-port: 7897
proxies:
  - name: 剩余流量：320.5 GB
    type: http
    server: info.example.com
    port: 80
  - name: 套餐到期：2027-08-01
    type: http
    server: info.example.com
    port: 80
  - name: 🇺🇸 US Reality
    type: vless
    server: us.example.com
    port: 443
    uuid: 00000000-0000-4000-8000-000000000001
    tls: true
    flow: xtls-rprx-vision
    client-fingerprint: safari
    servername: iosapps.itunes.apple.com
    reality-opts:
      public-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE
      short-id: 01020304
  - name: 🇯🇵 JP Hy2
    type: hysteria2
    server: jp.example.com
    port: 443
    mport: 20000-20099
    obfs: salamander
    obfs-password: obfspw
    sni: cdn.example.com
    skip-cert-verify: true
    password: hypw
  - {name: "🇭🇰 HK VMess", type: vmess, server: hk.example.com, port: 443, uuid: 00000000-0000-4000-8000-000000000001, alterId: 0, cipher: auto, tls: true, network: ws, ws-opts: {path: /ws, headers: {Host: hk.example.com}}}
  - name: 🇸🇬 SG Trojan
    type: trojan
    server: sg.example.com
    port: 443
    password: trpw
    sni: sg.example.com
  - name: 🇹🇼 TW SS
    type: ss
    server: tw.example.com
    port: 8388
    cipher: aes-256-gcm
    password: sspw
proxy-groups:
  - name: PROXY
`
	nodes, rem, exp, err := model.ParseClashSubscriptionContent(multiLineYAML, "sub-1")
	if err != nil {
		t.Fatalf("ParseClashSubscriptionContent(YAML) failed: %v", err)
	}
	if len(nodes) != 5 {
		t.Fatalf("expected 5 nodes (2 info banners skipped), got %d: %+v", len(nodes), nodes)
	}
	if rem != "320.5 GB" || exp != "2027-08-01" {
		t.Fatalf("expected banner rem=320.5 GB exp=2027-08-01, got rem=%q exp=%q", rem, exp)
	}
	for i, n := range nodes {
		ob, err := model.BuildClashNodeOutbound(n, fmt.Sprintf("cnode-%d", i), "en0")
		if err != nil || ob["bind_interface"] != "en0" {
			t.Fatalf("BuildClashNodeOutbound(%s) failed: %v %+v", n.Name, err, ob)
		}
	}

	// Base64 URI list including vmess:// JSON + vless:// + hy2:// + ss://
	vmessJSON := `{"v":"2","ps":"VMess Node","add":"vm.example.com","port":"443","id":"00000000-0000-4000-8000-000000000001","aid":"0","scy":"auto","net":"ws","host":"vm.example.com","path":"/ws","tls":"tls"}`
	uriList := strings.Join([]string{
		"vmess://" + base64.StdEncoding.EncodeToString([]byte(vmessJSON)),
		"vless://00000000-0000-4000-8000-000000000001@vl.example.com:443?security=tls&sni=vl.example.com#VLESS%20Node",
		"hy2://mypw@hy.example.com:443?sni=hy.example.com&mport=50000-51000#Hy2%20Node",
		"ss://" + base64.RawURLEncoding.EncodeToString([]byte("aes-128-gcm:pass")) + "@ss.example.com:8388#SS%20Node",
	}, "\n")
	b64Sub := base64.StdEncoding.EncodeToString([]byte(uriList))
	uriNodes, _, _, err := model.ParseClashSubscriptionContent(b64Sub, "sub-2")
	if err != nil || len(uriNodes) != 4 {
		t.Fatalf("expected 4 Base64 URI nodes, got %d err=%v", len(uriNodes), err)
	}

	_, _, total, uRem, uExp := model.ParseSubscriptionUserinfo("upload=1073741824; download=2147483648; total=10737418240; expire=1800000000")
	if total != 10737418240 || uRem != "7.0 GB" || uExp == "" {
		t.Fatalf("unexpected ParseSubscriptionUserinfo: total=%d rem=%q exp=%q", total, uRem, uExp)
	}
}

func TestDualEngineClashAndResidentialSingBoxCheck(t *testing.T) {
	bin := singbox.FindBinary("")
	if bin == "" {
		t.Skip("sing-box binary not found")
	}

	rawNodes, _, _, err := model.ParseClashSubscriptionContent(`
proxies:
  - name: Node A
    type: vless
    server: 1.2.3.4
    port: 443
    uuid: 00000000-0000-4000-8000-000000000001
    tls: true
    servername: example.com
  - name: Node B
    type: hysteria2
    server: 5.6.7.8
    port: 443
    mport: 30000-30100
    sni: example.net
    password: hypw
`, "sub-1")
	if err != nil {
		t.Fatal(err)
	}

	// Also parse real local Clash Verge YAML if present on host to catch any real-world subscription schema edge cases
	if home, hErr := os.UserHomeDir(); hErr == nil {
		localClash := filepath.Join(home, "Library/Application Support/io.github.clash-verge-rev.clash-verge-rev/clash-verge.yaml")
		if b, rErr := os.ReadFile(localClash); rErr == nil {
			realNodes, _, _, pErr := model.ParseClashSubscriptionContent(string(b), "sub-real")
			if pErr != nil {
				t.Fatalf("failed to parse real local clash-verge.yaml: %v", pErr)
			}
			t.Logf("parsed %d real nodes from local clash-verge.yaml", len(realNodes))
			rawNodes = append(rawNodes, realNodes...)
		}
	}

	env := netenv.Detect(21899, 21999, "")
	for _, mode := range []string{"rule", "global", "direct"} {
		cfg := model.DefaultConfig()
		cfg.Enabled = true
		cfg.TunEnabled = true
		cfg.Proxies = []model.ResidentialProxy{
			{
				ID:        "res-us1",
				Name:      "US Residential",
				Protocol:  "socks5",
				Server:    "203.0.113.42",
				Port:      10800,
				Username:  "demo",
				Password:  "demo",
				LocalPort: 21911,
			},
		}
		cfg.Series = []model.Series{
			{
				ID:      "ser-google",
				Name:    "Google 系列",
				ProxyID: "res-us1",
				Enabled: true,
				Apps:    []model.SeriesApp{{AppName: "Antigravity", AppPath: "/Applications/Antigravity.app"}},
				Domains: []string{"google.com", "full:accounts.google.com"},
			},
		}
		cfg.Clash = model.ClashConfig{
			Enabled:        true,
			Mode:           mode,
			ListenPort:     21902,
			SetSystemProxy: true,
			SelectedNodeID: model.ClashAutoNodeID,
			Nodes:          rawNodes,
		}

		sbCfg, err := singbox.BuildConfig(cfg, env, true, 21901)
		if err != nil {
			t.Fatalf("BuildConfig(mode=%s) failed: %v", mode, err)
		}

		// Verify Residential Series rules precede Clash rules
		routeMap := sbCfg["route"].(map[string]any)
		rulesList := routeMap["rules"].([]map[string]any)
		appIdx, domIdx, cnIdx := -1, -1, -1
		for idx, r := range rulesList {
			ob, _ := r["outbound"].(string)
			isResOb := strings.HasPrefix(ob, "sni-bridge-") || strings.HasPrefix(ob, "out-")
			if _, ok := r["process_path_regex"]; ok && appIdx == -1 && isResOb {
				appIdx = idx
			}
			if _, ok := r["domain"]; ok && domIdx == -1 && isResOb {
				domIdx = idx
			}
			if (r["ip_cidr"] != nil || r["rule_set"] != nil) && cnIdx == -1 && ob == "direct-nic" {
				cnIdx = idx
			}
		}
		if appIdx < 0 || domIdx < 0 || appIdx > domIdx {
			t.Fatalf("mode=%s expected pinned app (%d) before series domain (%d)", mode, appIdx, domIdx)
		}
		if mode == "rule" && (cnIdx < 0 || domIdx > cnIdx) {
			t.Fatalf("mode=%s expected series domain (%d) before Clash CN rules (%d)", mode, domIdx, cnIdx)
		}

		raw, err := json.MarshalIndent(sbCfg, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		tmp := filepath.Join(t.TempDir(), "sb-dual-"+mode+".json")
		if err := os.WriteFile(tmp, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command(bin, "check", "-c", tmp).CombinedOutput(); err != nil {
			t.Fatalf("sing-box check(mode=%s) failed: %s (%v)", mode, string(out), err)
		}
	}
}

func TestDaemonClashAPIAndDualDispatcherE2E(t *testing.T) {
	// Mock Residential + Clash upstream listeners on ephemeral ports
	resLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer resLn.Close()
	go func() {
		for {
			c, err := resLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 512)
				_, _ = conn.Read(buf)
				_, _ = fmt.Fprint(conn, "ROUTE=RESIDENTIAL")
			}(c)
		}
	}()

	clashLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer clashLn.Close()
	go func() {
		for {
			c, err := clashLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 512)
				_, _ = conn.Read(buf)
				_, _ = fmt.Fprint(conn, "ROUTE=CLASH_NODE")
			}(c)
		}
	}()

	tmpDir := t.TempDir()
	store, err := model.NewStore(tmpDir)
	if err != nil {
		t.Fatal(err)
	}
	dispLn, _ := net.Listen("tcp4", "127.0.0.1:0")
	dispPort := dispLn.Addr().(*net.TCPAddr).Port
	_ = dispLn.Close()

	_, err = store.Update(func(cfg *model.AppConfig) error {
		cfg.DispatcherPort = dispPort
		cfg.Proxies = []model.ResidentialProxy{
			{ID: "res-1", Name: "US Res", Protocol: "socks5", Server: "127.0.0.1", Port: resLn.Addr().(*net.TCPAddr).Port, LocalPort: resLn.Addr().(*net.TCPAddr).Port},
		}
		cfg.Series = []model.Series{
			{ID: "ser-1", Name: "Google", ProxyID: "res-1", Enabled: true, Domains: []string{"google.com"}},
		}
		cfg.Clash.ListenPort = clashLn.Addr().(*net.TCPAddr).Port
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	// Pass empty/fake binPath or verify API endpoints + Dispatcher isolation directly
	srv := daemon.NewServer(store, "/nonexistent-singbox-for-api-test", tmpDir)
	defer srv.Shutdown()
	handler := srv.Handler()

	doReq := func(method, path string, body any) *httptest.ResponseRecorder {
		var rBody io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rBody = bytes.NewReader(b)
		}
		req := httptest.NewRequest(method, path, rBody)
		req.Header.Set("X-MyHomeIP-Token", store.Token())
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	// Import a subscription via API
	rec := doReq(http.MethodPost, "/api/clash/subscriptions", map[string]any{
		"name":    "TestSub",
		"content": "vless://00000000-0000-4000-8000-000000000001@1.2.3.4:443?security=tls#HK-Test",
	})
	// Note: Reconcile inside handleClashSubscriptions will complain about missing sing-box binary ONLY if it tries to apply;
	// verify node persisted in store cleanly regardless!
	snap := store.Snapshot()
	if len(snap.Clash.Subscriptions) != 1 || len(snap.Clash.Nodes) != 1 {
		t.Fatalf("expected 1 subscription + 1 node persisted (code=%d body=%s), got subs=%d nodes=%d",
			rec.Code, rec.Body.String(), len(snap.Clash.Subscriptions), len(snap.Clash.Nodes))
	}

	// Verify dual Dispatcher routing priority directly on its own ephemeral port
	dispLn2, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dispPort2 := dispLn2.Addr().(*net.TCPAddr).Port
	_ = dispLn2.Close()

	disp := intercept.NewDispatcher()
	if err := disp.Start(dispPort2); err != nil {
		t.Fatal(err)
	}
	defer disp.Stop()

	resPort := resLn.Addr().(*net.TCPAddr).Port
	clashPort := clashLn.Addr().(*net.TCPAddr).Port
	disp.UpdateRouting(nil, model.EffectiveDomainRules(snap), []model.ResidentialProxy{{ID: "res-1", Name: "US Res", LocalPort: resPort}}, clashPort, clashPort, false)

	sendConnect := func(host string) string {
		c, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", dispPort2), 3*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		_, _ = fmt.Fprintf(c, "CONNECT %s:443 HTTP/1.1\r\nHost: %s:443\r\n\r\n", host, host)
		b, _ := io.ReadAll(c)
		return string(b)
	}

	if got := sendConnect("gemini.google.com"); got != "ROUTE=RESIDENTIAL" {
		t.Fatalf("expected gemini.google.com -> ROUTE=RESIDENTIAL, got %q", got)
	}
	if got := sendConnect("github.com"); got != "ROUTE=CLASH_NODE" {
		t.Fatalf("expected github.com -> ROUTE=CLASH_NODE, got %q", got)
	}
}

func TestParseClashRulesAndAISelectorSingBoxCheck(t *testing.T) {
	bin := singbox.FindBinary("")
	if bin == "" {
		t.Skip("sing-box binary not found")
	}

	sampleSub := `
proxies:
  - name: 🇭🇰香港高速01
    type: vless
    server: hk.example.com
    port: 443
    uuid: 00000000-0000-4000-8000-000000000001
    tls: true
  - name: 🇯🇵日本专线01|流媒体
    type: hysteria2
    server: jp.example.com
    port: 60000
    mport: 60000-65530
    sni: example.jp
    password: hypw
  - name: 🇺🇸美国01|流媒体
    type: vless
    server: us.example.com
    port: 443
    uuid: 00000000-0000-4000-8000-000000000001
    tls: true
rules:
  - 'DOMAIN,direct.example.cn,DIRECT'
  - 'DOMAIN-SUFFIX,baidu.com,DIRECT'
  - 'DOMAIN-KEYWORD,adservice,REJECT'
  - 'DOMAIN-SUFFIX,github.com,Proxy'
  - 'IP-CIDR,114.114.114.114/32,DIRECT,no-resolve'
  - 'MATCH,Proxy'
`
	nodes, chunks, _, _, err := model.ParseClashSubscriptionFull(sampleSub, "sub-ai")
	if err != nil {
		t.Fatalf("ParseClashSubscriptionFull failed: %v", err)
	}
	if len(nodes) != 3 {
		t.Fatalf("expected 3 nodes, got %d", len(nodes))
	}
	if len(chunks) < 3 {
		t.Fatalf("expected >= 3 rule chunks (direct, reject, proxy), got %+v", chunks)
	}

	cfg := model.DefaultConfig()
	cfg.Clash = model.ClashConfig{
		Enabled:        true,
		Mode:           "rule",
		ListenPort:     21902,
		SetSystemProxy: true,
		SelectedNodeID: model.ClashAutoNodeID,
		Nodes:          nodes,
		RuleChunks:     chunks,
	}
	env := netenv.Detect(21899, 21999, "")
	sbCfg, err := singbox.BuildConfigWithClashAPI(cfg, env, true, 21901, 21903, "test-sec")
	if err != nil {
		t.Fatalf("BuildConfigWithClashAPI failed: %v", err)
	}
	raw, _ := json.MarshalIndent(sbCfg, "", "  ")
	tmp := filepath.Join(t.TempDir(), "sb-clash-api.json")
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(bin, "check", "-c", tmp).CombinedOutput(); err != nil {
		t.Fatalf("sing-box check with clash_api failed: %s (%v)", string(out), err)
	}
}

func TestDispatcherPinnedAppBypassesCNDomain(t *testing.T) {
	resLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer resLn.Close()
	go func() {
		for {
			c, err := resLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 512)
				_, _ = conn.Read(buf)
				_, _ = fmt.Fprint(conn, "ROUTE=RESIDENTIAL")
			}(c)
		}
	}()

	directLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer directLn.Close()
	go func() {
		for {
			c, err := directLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 512)
				_, _ = conn.Read(buf)
				_, _ = fmt.Fprint(conn, "ROUTE=CN_DIRECT")
			}(c)
		}
	}()

	dispLn, _ := net.Listen("tcp4", "127.0.0.1:0")
	dispPort := dispLn.Addr().(*net.TCPAddr).Port
	_ = dispLn.Close()

	disp := intercept.NewDispatcher()
	if err := disp.Start(dispPort); err != nil {
		t.Fatal(err)
	}
	defer disp.Stop()

	selfExe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	selfExe, _ = filepath.EvalSymlinks(selfExe)

	resPort := resLn.Addr().(*net.TCPAddr).Port
	directPort := directLn.Addr().(*net.TCPAddr).Port
	disp.UpdateRouting(
		[]model.AppRule{{ID: "r-self", AppName: "Self", AppPath: selfExe, ProxyID: "res-1", Enabled: true}},
		nil,
		[]model.ResidentialProxy{{ID: "res-1", Name: "US-Res", LocalPort: resPort}},
		directPort,
		directPort,
		false,
	)

	sendConnect := func(host string) string {
		c, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", dispPort), 3*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		_, _ = fmt.Fprintf(c, "CONNECT %s:443 HTTP/1.1\r\nHost: %s:443\r\n\r\n", host, host)
		b, _ := io.ReadAll(c)
		return string(b)
	}

	if got := sendConnect("registry.npmmirror.com"); got != "ROUTE=CN_DIRECT" {
		t.Fatalf("expected pinned app CN domain registry.npmmirror.com -> ROUTE=CN_DIRECT, got %q", got)
	}
	if got := sendConnect("daily-cloudcode-pa.googleapis.com"); got != "ROUTE=RESIDENTIAL" {
		t.Fatalf("expected pinned app Google domain -> ROUTE=RESIDENTIAL, got %q", got)
	}
}

func TestOpenVPNCompatibilityAndCNRules(t *testing.T) {
	for _, cnIP := range []string{"1.0.1.1", "8.130.1.1", "47.116.1.1", "121.89.1.1"} {
		if !singbox.IsBuiltInCNIPv4(net.ParseIP(cnIP)) {
			t.Fatalf("expected %s to match built-in CNIPv4CIDRs", cnIP)
		}
	}

	tmpDir := t.TempDir()
	ovpnPath := filepath.Join(tmpDir, "corp.ovpn")
	if err := os.WriteFile(ovpnPath, []byte("client\ndev tun\nproto udp\nremote 1.0.1.1 1194\n# remote 9.9.9.9 1194\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	wgPath := filepath.Join(tmpDir, "wg0.conf")
	if err := os.WriteFile(wgPath, []byte("[Peer]\nEndpoint = 120.26.1.2:51820\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	epCIDRs := netenv.ExtractVPNEndpointCIDRsFromDirs([]string{tmpDir})
	wantEP := map[string]bool{"1.0.1.1/32": false, "120.26.1.2/32": false}
	for _, c := range epCIDRs {
		if _, ok := wantEP[c]; ok {
			wantEP[c] = true
		}
		if c == "9.9.9.9/32" {
			t.Fatalf("commented remote must not be extracted, got %+v", epCIDRs)
		}
	}
	for c, ok := range wantEP {
		if !ok {
			t.Fatalf("expected extracted VPN endpoint %s in %+v", c, epCIDRs)
		}
	}

	bin := singbox.FindBinary("")
	if bin == "" {
		t.Skip("sing-box binary not found")
	}

	rawNodes, _, _, err := model.ParseClashSubscriptionContent(`
proxies:
  - name: JP Node
    type: vless
    server: 1.2.3.4
    port: 443
    uuid: 00000000-0000-4000-8000-000000000001
    tls: true
    servername: example.com
`, "sub-1")
	if err != nil {
		t.Fatal(err)
	}

	cfg := model.DefaultConfig()
	cfg.Enabled = true
	cfg.TunEnabled = true
	cfg.Clash = model.ClashConfig{
		Enabled:        true,
		Mode:           "rule",
		ListenPort:     21902,
		SetSystemProxy: true,
		SelectedNodeID: model.ClashAutoNodeID,
		Nodes:          rawNodes,
	}

	env := netenv.Detect(21899, 21999, "")
	env.LocalSubnets = append(env.LocalSubnets, "1.0.1.1/32", "198.18.7.121/32")
	env.VPNTunnels = []netenv.VPNTunnelInfo{
		{
			Interface:  "utun5",
			Routes:     []string{"10.8.0.0/24", "172.31.0.0/16", "198.18.7.121/32"},
			DNSServers: []string{"100.96.0.2"},
			DNSDomains: []string{"corp.example.cn"},
		},
	}

	sbCfg, err := singbox.BuildConfig(cfg, env, true, 21901)
	if err != nil {
		t.Fatalf("BuildConfig with VPNTunnels failed: %v", err)
	}

	rulesList := sbCfg["route"].(map[string]any)["rules"].([]map[string]any)
	vpnIdx, privIdx, ovpnProcIdx := -1, -1, -1
	for idx, r := range rulesList {
		if ob, _ := r["outbound"].(string); ob == "direct-vpn-utun5" && vpnIdx == -1 {
			vpnIdx = idx
		}
		if isPriv, _ := r["ip_is_private"].(bool); isPriv && privIdx == -1 {
			privIdx = idx
		}
		if procs, ok := r["process_name"].([]string); ok {
			for _, p := range procs {
				if p == "ovpnagent" {
					ovpnProcIdx = idx
				}
			}
		}
	}
	if ovpnProcIdx < 0 || vpnIdx < 0 || privIdx < 0 {
		t.Fatalf("missing expected rules: ovpnProc=%d vpn=%d priv=%d", ovpnProcIdx, vpnIdx, privIdx)
	}
	if !(ovpnProcIdx < vpnIdx && vpnIdx < privIdx) {
		t.Fatalf("expected ovpnProc (%d) < direct-vpn-utun5 (%d) < ip_is_private (%d)", ovpnProcIdx, vpnIdx, privIdx)
	}

	raw, err := json.MarshalIndent(sbCfg, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	tmp := filepath.Join(t.TempDir(), "sb-ovpn.json")
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(bin, "check", "-c", tmp).CombinedOutput(); err != nil {
		t.Fatalf("sing-box check failed: %s (%v)", string(out), err)
	}
}

func TestClashCustomRulesAPIAndSingBoxCheck(t *testing.T) {
	// 1. Parser & normalizer tests (URL stripping, DST-PORT, inline Clash syntax, IP auto-promotion, prepend/append YAML)
	r1, err := model.NormalizeClashCustomRule("DOMAIN-SUFFIX", "https://res.gcloudcache.com/assets/main.js", "direct", "字节 CDN")
	if err != nil || r1.Type != "DOMAIN-SUFFIX" || r1.Value != "res.gcloudcache.com" || r1.Action != "direct" || r1.Position != "prepend" {
		t.Fatalf("unexpected NormalizeClashCustomRule(URL): %+v err=%v", r1, err)
	}

	rPort, err := model.NormalizeClashCustomRule("DST-PORT", "8080", "direct", "")
	if err != nil || rPort.Type != "DST-PORT" || rPort.Value != "8080" || rPort.Action != "direct" {
		t.Fatalf("unexpected NormalizeClashCustomRule(DST-PORT): %+v err=%v", rPort, err)
	}
	if _, badErr := model.NormalizeClashCustomRule("DST-PORT", "70000", "direct", ""); badErr == nil {
		t.Fatal("expected invalid port 70000 to be rejected")
	}
	if _, badErr := model.NormalizeClashCustomRule("DST-PORT", "0", "direct", ""); badErr == nil {
		t.Fatal("expected invalid port 0 to be rejected")
	}

	batch, err := model.ParseClashCustomRulesText(`
# Custom rules
prepend-rules:
  - DOMAIN-SUFFIX,gcloudcache.com,DIRECT # 放行缓存
  - DOMAIN,ad.qq.com,REJECT
  - DST-PORT,8080,DIRECT
  // DOMAIN-KEYWORD,paused,PROXY
  1.0.1.1,DIRECT
append-rules:
  - DOMAIN-SUFFIX,example.com,PROXY,no-resolve
  - DST-PORT,9090
`, "direct")
	if err != nil || len(batch) != 7 {
		t.Fatalf("expected 7 parsed batch rules, got %d err=%v: %+v", len(batch), err, batch)
	}
	if batch[0].Value != "gcloudcache.com" || batch[0].Action != "direct" || batch[0].Position != "prepend" || batch[0].Note != "放行缓存" || !batch[0].Enabled {
		t.Fatalf("unexpected batch[0]: %+v", batch[0])
	}
	if batch[1].Type != "DOMAIN" || batch[1].Action != "reject" || batch[1].Position != "prepend" {
		t.Fatalf("unexpected batch[1]: %+v", batch[1])
	}
	if batch[2].Type != "DST-PORT" || batch[2].Value != "8080" || batch[2].Action != "direct" || batch[2].Position != "prepend" {
		t.Fatalf("unexpected batch[2] DST-PORT: %+v", batch[2])
	}
	if batch[3].Enabled {
		t.Fatalf("expected '//' prefixed rule to be disabled, got %+v", batch[3])
	}
	if batch[4].Type != "IP-CIDR" || batch[4].Value != "1.0.1.1/32" || batch[4].Position != "prepend" {
		t.Fatalf("expected bare IP promoted to IP-CIDR /32, got %+v", batch[4])
	}
	if batch[5].Type != "DOMAIN-SUFFIX" || batch[5].Value != "example.com" || batch[5].Action != "proxy" || batch[5].Position != "append" {
		t.Fatalf("unexpected append batch[5]: %+v", batch[5])
	}
	if batch[6].Type != "DST-PORT" || batch[6].Value != "9090" || batch[6].Action != "direct" || batch[6].Position != "append" {
		t.Fatalf("unexpected 2-part append batch[6]: %+v", batch[6])
	}
	if !model.MatchCustomDirectHost("res.gcloudcache.com", batch) {
		t.Fatal("expected res.gcloudcache.com to match custom direct rule")
	}

	// 2. REST API CRUD + prepend/append + merged rules + status count
	store, err := model.NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = store.Update(func(c *model.AppConfig) error {
		dLn, _ := net.Listen("tcp4", "127.0.0.1:0")
		c.DispatcherPort = dLn.Addr().(*net.TCPAddr).Port
		_ = dLn.Close()
		c.Clash.RuleChunks = []model.ClashRuleChunk{
			{Action: "proxy", Suffix: []string{"sub-rule.org"}},
		}
		return nil
	})
	srv := daemon.NewServer(store, "", "")
	defer srv.Shutdown()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	tok := store.Token()
	doReq := func(method, path, body string) (int, map[string]any) {
		req, err := http.NewRequest(method, ts.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-MyHomeIP-Token", tok)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var m map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&m)
		return resp.StatusCode, m
	}

	code, createRes := doReq(http.MethodPost, "/api/clash/rules", `{"type":"DOMAIN-SUFFIX","value":"example.com","action":"direct","note":"前置示例"}`)
	if code != 200 {
		t.Fatalf("POST /api/clash/rules failed (%d): %+v", code, createRes)
	}
	ruleObj := createRes["rule"].(map[string]any)
	ruleID := ruleObj["id"].(string)
	if ruleObj["position"] != "prepend" {
		t.Fatalf("expected default position prepend, got %+v", ruleObj)
	}

	// Create an append DST-PORT rule and verify it is placed at the end of custom_rules
	code, appendRes := doReq(http.MethodPost, "/api/clash/rules", `{"type":"DST-PORT","value":"8080","action":"direct","position":"append"}`)
	if code != 200 {
		t.Fatalf("POST append DST-PORT failed (%d): %+v", code, appendRes)
	}
	appendRuleObj := appendRes["rule"].(map[string]any)
	appendID := appendRuleObj["id"].(string)
	if appendRuleObj["position"] != "append" || appendRuleObj["type"] != "DST-PORT" || appendRuleObj["value"] != "8080" {
		t.Fatalf("unexpected append rule response: %+v", appendRuleObj)
	}
	customList := appendRes["custom_rules"].([]any)
	if len(customList) != 2 || customList[1].(map[string]any)["id"] != appendID {
		t.Fatalf("expected append rule at end of custom_rules, got %+v", customList)
	}

	// Create another prepend rule and verify it is placed at the start of custom_rules
	code, prep2Res := doReq(http.MethodPost, "/api/clash/rules", `{"type":"DOMAIN","value":"top.example.com","action":"reject","position":"prepend"}`)
	if code != 200 {
		t.Fatalf("POST prepend rule failed (%d): %+v", code, prep2Res)
	}
	prep2ID := prep2Res["rule"].(map[string]any)["id"].(string)
	customList2 := prep2Res["custom_rules"].([]any)
	if len(customList2) != 3 || customList2[0].(map[string]any)["id"] != prep2ID || customList2[2].(map[string]any)["id"] != appendID {
		t.Fatalf("expected prepend rule at index 0 and append rule at index 2, got %+v", customList2)
	}

	// Disable ruleID and verify GET /api/clash/rules merged table order:
	// [0] prepend (top.example.com REJECT) -> [1] subscription (sub-rule.org PROXY) -> [2] append (DST-PORT 8080 DIRECT) -> [3..5] builtin (CN Domains, GEOIP CN, MATCH *)
	code, updRes := doReq(http.MethodPost, "/api/clash/rules", fmt.Sprintf(`{"id":%q,"action":"proxy","enabled":false}`, ruleID))
	if code != 200 {
		t.Fatalf("update /api/clash/rules failed (%d): %+v", code, updRes)
	}
	updatedRule := updRes["rule"].(map[string]any)
	if updatedRule["action"] != "proxy" || updatedRule["enabled"] != false {
		t.Fatalf("unexpected updated rule: %+v", updatedRule)
	}

	code, getRes := doReq(http.MethodGet, "/api/clash/rules", "")
	if code != 200 {
		t.Fatalf("GET /api/clash/rules failed (%d): %+v", code, getRes)
	}
	mergedItems, ok := getRes["rules"].([]any)
	if !ok || len(mergedItems) != 6 {
		t.Fatalf("expected 6 merged rules (1 prepend + 1 sub + 1 append + 3 builtin), got %+v", getRes)
	}
	if int(getRes["sub_rule_count"].(float64)) != 1 || int(getRes["total_count"].(float64)) != 6 {
		t.Fatalf("unexpected counts in GET /api/clash/rules: %+v", getRes)
	}
	assertItem := func(idx int, wantType, wantPayload, wantTarget, wantSource string) {
		t.Helper()
		it := mergedItems[idx].(map[string]any)
		if it["type"] != wantType || it["payload"] != wantPayload || it["target"] != wantTarget || it["source"] != wantSource {
			t.Fatalf("mergedItems[%d] mismatch: got %+v, want {%s %s %s %s}", idx, it, wantType, wantPayload, wantTarget, wantSource)
		}
	}
	assertItem(0, "DOMAIN", "top.example.com", "REJECT", "prepend")
	assertItem(1, "DOMAIN-SUFFIX", "sub-rule.org", "PROXY", "subscription")
	assertItem(2, "DST-PORT", "8080", "DIRECT", "append")
	assertItem(3, "DOMAIN-SUFFIX", fmt.Sprintf("CN Domains + GeoSite-CN (大陆全量域名库 9680+ 条, 核心 %d 条)", len(model.DefaultCNDomainSuffixes)), "DIRECT", "builtin")
	assertItem(4, "GEOIP", "CN", "DIRECT", "builtin")
	assertItem(5, "MATCH", "*", "PROXY", "builtin")

	code, statusRes := doReq(http.MethodGet, "/api/status", "")
	if code != 200 || statusRes["version"] != daemon.DaemonVersion || int(statusRes["clash_total_rule_count"].(float64)) != 6 {
		t.Fatalf("unexpected /api/status response (%d): version=%v clash_total_rule_count=%v", code, statusRes["version"], statusRes["clash_total_rule_count"])
	}

	// 3. Verify real sing-box check with all 6 custom rule types + prepend/append ordering around RuleChunks
	bin := singbox.FindBinary("")
	if bin == "" {
		return
	}
	rawNodes, _, _, err := model.ParseClashSubscriptionContent(`
proxies:
  - name: JP Node
    type: vless
    server: 1.2.3.4
    port: 443
    uuid: 00000000-0000-4000-8000-000000000001
    tls: true
    servername: example.com
`, "sub-1")
	if err != nil {
		t.Fatal(err)
	}
	cfg := model.DefaultConfig()
	cfg.Enabled = true
	cfg.TunEnabled = true
	cfg.Proxies = []model.ResidentialProxy{
		{ID: "res-1", Name: "US", Protocol: "socks5", Server: "203.0.113.42", Port: 10800, LocalPort: 21913},
	}
	cfg.Series = []model.Series{
		{ID: "ser-1", Name: "Google", ProxyID: "res-1", Enabled: true, Apps: []model.SeriesApp{{AppName: "Antigravity", AppPath: "/Applications/Antigravity.app"}}, Domains: []string{"google.com"}},
	}
	cfg.Clash = model.ClashConfig{
		Enabled:        true,
		Mode:           "rule",
		ListenPort:     21902,
		SelectedNodeID: model.ClashAutoNodeID,
		Nodes:          rawNodes,
		RuleChunks: []model.ClashRuleChunk{
			{Action: "proxy", Suffix: []string{"sub-mid.org"}},
		},
		CustomRules: []model.ClashCustomRule{
			{ID: "c1", Type: "DOMAIN-SUFFIX", Value: "gcloudcache.com", Action: "direct", Position: "prepend", Enabled: true},
			{ID: "c2", Type: "DOMAIN", Value: "ad.qq.com", Action: "reject", Position: "prepend", Enabled: true},
			{ID: "c3", Type: "DOMAIN-KEYWORD", Value: "scholar", Action: "proxy", Position: "prepend", Enabled: true},
			{ID: "c4", Type: "IP-CIDR", Value: "8.8.4.4/32", Action: "proxy", Position: "prepend", Enabled: true},
			{ID: "c5", Type: "PROCESS-NAME", Value: "curl", Action: "direct", Position: "prepend", Enabled: true},
			{ID: "c6", Type: "DST-PORT", Value: "8080", Action: "direct", Position: "append", Enabled: true},
			{ID: "c7", Type: "DOMAIN-SUFFIX", Value: "tail-append.org", Action: "proxy", Position: "append", Enabled: true},
		},
	}
	env := netenv.Detect(21899, 21999, "")
	sbCfg, err := singbox.BuildConfig(cfg, env, true, 21901)
	if err != nil {
		t.Fatalf("BuildConfig with CustomRules failed: %v", err)
	}

	// Ensure ordering:
	// pinned direct DST-PORT (8080) exists before pinned app route,
	// prepend custom REJECT rule (ad.qq.com) < subscription RuleChunk (sub-mid.org) < append DST-PORT (8080) & append domain (tail-append.org) < bottom-fallback safeCNSuffixes < CNIPv4CIDRs < in-clash
	rulesList := sbCfg["route"].(map[string]any)["rules"].([]map[string]any)
	pinnedPortIdx, adRejectIdx, cnSuffixIdx, subChunkIdx, appendPortIdx, appendDomIdx, cnIPIdx, inClashIdx := -1, -1, -1, -1, -1, -1, -1, -1
	for idx, r := range rulesList {
		if ports, ok := r["port"].([]int); ok && len(ports) == 1 && ports[0] == 8080 && r["outbound"] == "direct-nic" {
			if r["process_path_regex"] != nil {
				pinnedPortIdx = idx
			} else {
				appendPortIdx = idx
			}
		}
		if doms, ok := r["domain"].([]string); ok && len(doms) == 1 && doms[0] == "ad.qq.com" && r["action"] == "reject" {
			adRejectIdx = idx
		}
		if sufs, ok := r["domain_suffix"].([]string); ok && r["process_path_regex"] == nil {
			if len(sufs) > 50 && r["outbound"] == "direct-nic" {
				cnSuffixIdx = idx
			} else if len(sufs) == 1 && sufs[0] == "sub-mid.org" {
				subChunkIdx = idx
			} else if len(sufs) == 1 && sufs[0] == "tail-append.org" {
				appendDomIdx = idx
			}
		}
		if cidrs, ok := r["ip_cidr"].([]string); ok && len(cidrs) > 100 && r["outbound"] == "direct-nic" {
			cnIPIdx = idx
		}
		if rsets, ok := r["rule_set"].([]string); ok && len(rsets) == 1 && rsets[0] == "geoip-cn" && r["outbound"] == "direct-nic" {
			cnIPIdx = idx
		}
		if inbs, ok := r["inbound"].([]string); ok && len(inbs) == 1 && inbs[0] == "in-clash" && r["outbound"] == "clash-select" {
			inClashIdx = idx
		}
	}
	if pinnedPortIdx < 0 {
		t.Fatalf("expected pinned-app direct DST-PORT 8080 bypass rule even for append rule")
	}
	if !(adRejectIdx >= 0 && adRejectIdx < subChunkIdx && subChunkIdx < appendPortIdx && appendPortIdx < appendDomIdx && appendDomIdx < cnSuffixIdx && cnSuffixIdx < cnIPIdx && cnSuffixIdx < inClashIdx) {
		t.Fatalf("unexpected route rule ordering: prepend=%d subChunk=%d appendPort=%d appendDom=%d cnSuffix=%d cnIP=%d inClash=%d",
			adRejectIdx, subChunkIdx, appendPortIdx, appendDomIdx, cnSuffixIdx, cnIPIdx, inClashIdx)
	}

	raw, _ := json.MarshalIndent(sbCfg, "", "  ")
	tmp := filepath.Join(t.TempDir(), "sb-custom-rules.json")
	_ = os.WriteFile(tmp, raw, 0o600)
	if out, err := exec.Command(bin, "check", "-c", tmp).CombinedOutput(); err != nil {
		t.Fatalf("sing-box check with CustomRules failed: %s (%v)", string(out), err)
	}
}

func TestResidentialDynamicClashTransitModes(t *testing.T) {
	store, err := model.NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = store.Update(func(c *model.AppConfig) error {
		dLn, _ := net.Listen("tcp4", "127.0.0.1:0")
		c.DispatcherPort = dLn.Addr().(*net.TCPAddr).Port
		_ = dLn.Close()
		return nil
	})
	srv := daemon.NewServer(store, "/nonexistent-singbox", "")
	defer srv.Shutdown()
	handler := srv.Handler()

	postProxy := func(payload map[string]any) *httptest.ResponseRecorder {
		b, _ := json.Marshal(payload)
		req := httptest.NewRequest(http.MethodPost, "/api/proxies", bytes.NewReader(b))
		req.Header.Set("X-MyHomeIP-Token", store.Token())
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	// 1. Adding a new proxy without transit_mode/transit_uri defaults to "clash" (dynamic Clash transit)
	_ = postProxy(map[string]any{
		"name":        "US Residential",
		"quick_input": "203.0.113.42:10800:demo:pass",
		"protocol":    "socks5",
	})
	snap := store.Snapshot()
	if len(snap.Proxies) != 1 {
		t.Fatalf("expected 1 saved proxy, got %d", len(snap.Proxies))
	}
	pid := snap.Proxies[0].ID
	if snap.Proxies[0].TransitMode != model.TransitModeClash || snap.Proxies[0].TransitURI != "" {
		t.Fatalf("expected default transit_mode='clash' and empty transit_uri, got %+v", snap.Proxies[0])
	}

	// 2. Switch to custom static transit URI, then switch back to "clash" -> transit_uri must be cleared
	_ = postProxy(map[string]any{
		"id":           pid,
		"transit_mode": "custom",
		"transit_uri":  "hy2://pass123@example.com:60000?sni=example.com#FixedNode",
	})
	snap = store.Snapshot()
	if snap.Proxies[0].TransitMode != model.TransitModeCustom || snap.Proxies[0].TransitURI == "" {
		t.Fatalf("expected transit_mode='custom' with URI, got %+v", snap.Proxies[0])
	}

	_ = postProxy(map[string]any{
		"id":           pid,
		"transit_mode": "clash",
	})
	snap = store.Snapshot()
	if snap.Proxies[0].TransitMode != model.TransitModeClash || snap.Proxies[0].TransitURI != "" {
		t.Fatalf("expected switching back to 'clash' to clear transit_uri, got %+v", snap.Proxies[0])
	}

	// 2b. Unified top-bar /api/proxies/transit updates all existing proxies AND new proxies inherit it
	postGlobalTransit := func(payload map[string]any) *httptest.ResponseRecorder {
		b, _ := json.Marshal(payload)
		req := httptest.NewRequest(http.MethodPost, "/api/proxies/transit", bytes.NewReader(b))
		req.Header.Set("X-MyHomeIP-Token", store.Token())
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	recCustom := postGlobalTransit(map[string]any{
		"transit_mode": "custom",
		"transit_uri":  "hy2://pass123@example.com:60000?sni=example.com#GlobalFixed",
	})
	if recCustom.Code != http.StatusOK {
		t.Fatalf("POST /api/proxies/transit(custom) status=%d body=%s", recCustom.Code, recCustom.Body.String())
	}
	_ = postProxy(map[string]any{
		"name":        "UK Residential",
		"quick_input": "198.51.100.77:10800:demo:pass",
		"protocol":    "socks5",
	})
	snap = store.Snapshot()
	if len(snap.Proxies) != 2 || snap.ResidentialTransitMode != model.TransitModeCustom {
		t.Fatalf("expected 2 proxies with global custom transit, got %+v", snap)
	}
	for _, p := range snap.Proxies {
		if p.TransitMode != model.TransitModeCustom || !strings.Contains(p.TransitURI, "GlobalFixed") {
			t.Fatalf("expected proxy %s to inherit global custom transit, got %+v", p.Name, p)
		}
	}

	recDirect := postGlobalTransit(map[string]any{"transit_mode": "direct"})
	if recDirect.Code != http.StatusOK {
		t.Fatalf("POST /api/proxies/transit(direct) status=%d body=%s", recDirect.Code, recDirect.Body.String())
	}
	snap = store.Snapshot()
	for _, p := range snap.Proxies {
		if p.TransitMode != model.TransitModeDirect || p.TransitURI != "" {
			t.Fatalf("expected proxy %s switched to direct, got %+v", p.Name, p)
		}
	}

	recClash := postGlobalTransit(map[string]any{"transit_mode": "clash"})
	if recClash.Code != http.StatusOK {
		t.Fatalf("POST /api/proxies/transit(clash) status=%d body=%s", recClash.Code, recClash.Body.String())
	}
	snap = store.Snapshot()
	for _, p := range snap.Proxies {
		if p.TransitMode != model.TransitModeClash || p.TransitURI != "" {
			t.Fatalf("expected proxy %s switched back to clash, got %+v", p.Name, p)
		}
	}

	// 3. Verify sing-box outbound detour generation & real kernel check across "clash", "direct", "custom", and 0-Clash-node fallback
	bin := singbox.FindBinary("")
	if bin == "" {
		t.Skip("sing-box binary not found")
	}

	clashNodes, _, _, err := model.ParseClashSubscriptionContent(`
proxies:
  - name: SG Node
    type: vless
    server: 198.51.100.10
    port: 443
    uuid: 00000000-0000-4000-8000-000000000001
    tls: true
    servername: example.com
`, "sub-1")
	if err != nil {
		t.Fatal(err)
	}

	findOutbound := func(sbCfg map[string]any, tag string) (int, map[string]any) {
		obs := sbCfg["outbounds"].([]map[string]any)
		for idx, ob := range obs {
			if ob["tag"] == tag {
				return idx, ob
			}
		}
		return -1, nil
	}

	checkKernel := func(name string, sbCfg map[string]any) {
		t.Helper()
		raw, _ := json.MarshalIndent(sbCfg, "", "  ")
		tmp := filepath.Join(t.TempDir(), "sb-"+name+".json")
		if err := os.WriteFile(tmp, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command(bin, "check", "-c", tmp).CombinedOutput(); err != nil {
			t.Fatalf("sing-box check(%s) failed: %s (%v)", name, string(out), err)
		}
	}

	baseEnv := netenv.EnvironmentSnapshot{PhysicalInterface: "en0"}

	// Case A: transit_mode="clash" WITH Clash nodes -> detours through "clash-select", ordered after "clash-select"
	cfgClash := model.DefaultConfig()
	cfgClash.Proxies = []model.ResidentialProxy{
		{ID: "res1", Name: "US", Protocol: "socks5", Server: "203.0.113.42", Port: 10800, TransitMode: model.TransitModeClash, LocalPort: 21913},
	}
	cfgClash.Clash.Nodes = clashNodes
	sbClash, err := singbox.BuildConfig(cfgClash, baseEnv, false, 0)
	if err != nil {
		t.Fatalf("BuildConfig(clash transit) failed: %v", err)
	}
	selIdx, _ := findOutbound(sbClash, "clash-select")
	resIdx, resOb := findOutbound(sbClash, "out-res1")
	if selIdx < 0 || resIdx < 0 || selIdx > resIdx {
		t.Fatalf("expected clash-select (%d) before out-res1 (%d)", selIdx, resIdx)
	}
	if resOb["detour"] != "clash-select" || resOb["bind_interface"] != nil {
		t.Fatalf("expected out-res1 detour='clash-select' without bind_interface, got %+v", resOb)
	}
	checkKernel("transit-clash", sbClash)

	// Case B: transit_mode="clash" WITHOUT Clash nodes -> graceful fallback to direct bind_interface
	cfgNoNodes := model.DefaultConfig()
	cfgNoNodes.Proxies = cfgClash.Proxies
	sbNoNodes, err := singbox.BuildConfig(cfgNoNodes, baseEnv, false, 0)
	if err != nil {
		t.Fatalf("BuildConfig(no clash nodes) failed: %v", err)
	}
	_, resNoNodes := findOutbound(sbNoNodes, "out-res1")
	if resNoNodes["detour"] != nil || resNoNodes["bind_interface"] != "en0" {
		t.Fatalf("expected graceful fallback to bind_interface=en0 when 0 Clash nodes exist, got %+v", resNoNodes)
	}
	checkKernel("transit-clash-empty", sbNoNodes)

	// Case C: transit_mode="direct" WITH Clash nodes -> no detour, uses bind_interface=en0
	cfgDirect := model.DefaultConfig()
	cfgDirect.Proxies = []model.ResidentialProxy{
		{ID: "res1", Name: "US", Protocol: "socks5", Server: "203.0.113.42", Port: 10800, TransitMode: model.TransitModeDirect, LocalPort: 21913},
	}
	cfgDirect.Clash.Nodes = clashNodes
	sbDirect, err := singbox.BuildConfig(cfgDirect, baseEnv, false, 0)
	if err != nil {
		t.Fatalf("BuildConfig(direct transit) failed: %v", err)
	}
	_, resDirect := findOutbound(sbDirect, "out-res1")
	if resDirect["detour"] != nil || resDirect["bind_interface"] != "en0" {
		t.Fatalf("expected out-res1 direct bind_interface=en0, got %+v", resDirect)
	}
	checkKernel("transit-direct", sbDirect)

	// Case D: transit_mode="custom" WITH Clash nodes -> detours through "transit-res1"
	cfgCustom := model.DefaultConfig()
	cfgCustom.Proxies = []model.ResidentialProxy{
		{
			ID:          "res1",
			Name:        "US",
			Protocol:    "socks5",
			Server:      "203.0.113.42",
			Port:        10800,
			TransitMode: model.TransitModeCustom,
			TransitURI:  "hy2://pass123@example.com:60000?sni=example.com#FixedNode",
			LocalPort:   21913,
		},
	}
	cfgCustom.Clash.Nodes = clashNodes
	sbCustom, err := singbox.BuildConfig(cfgCustom, baseEnv, false, 0)
	if err != nil {
		t.Fatalf("BuildConfig(custom transit) failed: %v", err)
	}
	_, resCustom := findOutbound(sbCustom, "out-res1")
	if resCustom["detour"] != "transit-res1" {
		t.Fatalf("expected out-res1 detour='transit-res1', got %+v", resCustom)
	}
	checkKernel("transit-custom", sbCustom)
}

func TestShopifySeriesEndToEndRouting(t *testing.T) {
	bin := singbox.FindBinary("")
	if bin == "" {
		t.Skip("sing-box binary not found")
	}

	shopifyDomains := []string{
		"shopify.com",
		"myshopify.com",
		"shopifypreview.com",
		"shopifycdn.com",
		"shopifycdn.net",
		"shopifycloud.com",
		"shopifysvc.com",
		"shopifycs.com",
		"shopifyinc.com",
		"shopifyapps.com",
		"shop.app",
		"shoppay.com",
		"shop.dev",
		"shopify.dev",
		"shopify.ai",
		"shopify.plus",
		"shopifyplus.com",
		"shopifystatus.com",
		"linkpop.com",
		"shopify.ca",
		"shopify.co.uk",
		"shopify.jp",
		"shopify.hk",
		"shopify.sg",
		"shopify.de",
		"shopify.fr",
		"shopify.com.au",
		"stripe.com",
		"stripe.network",
		"stripecdn.com",
		"hcaptcha.com",
		"challenges.cloudflare.com",
		"recaptcha.net",
		"px-cloud.net",
		"px-cdn.net",
		"pxchk.net",
		"perimeterx.net",
		"nr-data.net",
		"newrelic.com",
		"arkoselabs.com",
		"funcaptcha.com",
	}

	cfg := model.DefaultConfig()
	cfg.Enabled = true
	cfg.TunEnabled = true
	cfg.Proxies = []model.ResidentialProxy{
		{
			ID:          "res-us",
			Name:        "US-LAX",
			Protocol:    "socks5",
			Server:      "203.0.113.38",
			Port:        1080,
			TransitMode: model.TransitModeClash,
			LocalPort:   21913,
		},
	}
	cfg.Series = []model.Series{
		{
			ID:      "ser-shopify",
			Name:    "Shopify 系列",
			ProxyID: "res-us",
			Enabled: true,
			Domains: model.NormalizeDomainList(shopifyDomains),
		},
	}

	groups := model.EffectiveDomainRules(cfg)
	mustMatch := []string{
		"www.shopify.com",
		"admin.shopify.com",
		"accounts.shopify.com",
		"partners.shopify.com",
		"pay.shopify.com",
		"checkout.shopify.com",
		"brand-store.myshopify.com",
		"abc123.shopifypreview.com",
		"shopify-assets.shopifycdn.com",
		"cdn.shopifycdn.net",
		"cdn.shopifycloud.com",
		"monorail-edge.shopifysvc.com",
		"deposit.shopifycs.com",
		"checkout.pci.shopifyinc.com",
		"server.shop.app",
		"web-shop-client.shop.dev",
		"shopify.dev",
		"sidekick.shopify.ai",
		"js.stripe.com",
		"m.stripe.network",
		"newassets.hcaptcha.com",
		"challenges.cloudflare.com",
		"hagen.challenges.cloudflare.com",
		"www.recaptcha.net",
		"ift.px-cloud.net",
		"bam.nr-data.net",
	}
	for _, host := range mustMatch {
		matched, grp := model.MatchDomain(host, groups)
		if !matched || grp.SeriesID != "ser-shopify" {
			t.Fatalf("expected %q to match Shopify series, got matched=%v grp=%+v", host, matched, grp)
		}
	}

	mustNotMatch := []string{
		"dev-tunnel.myshopify.io", // @shopify/cli local loopback (127.0.0.1) must never be hijacked to remote proxy
		"shop.jd.com",
		"taobao.com",
	}
	for _, host := range mustNotMatch {
		if matched, grp := model.MatchDomain(host, groups); matched {
			t.Fatalf("expected %q NOT to match Shopify series, got %+v", host, grp)
		}
	}

	env := netenv.EnvironmentSnapshot{PhysicalInterface: "en0"}
	sbCfg, err := singbox.BuildConfig(cfg, env, true, 21901)
	if err != nil {
		t.Fatalf("BuildConfig failed: %v", err)
	}
	raw, err := json.MarshalIndent(sbCfg, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	tmp := filepath.Join(t.TempDir(), "sb-shopify.json")
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(bin, "check", "-c", tmp).CombinedOutput(); err != nil {
		t.Fatalf("sing-box check(shopify) failed: %s (%v)", string(out), err)
	}
}

func TestSubscriptionQuotaFallbacksAndRefreshStability(t *testing.T) {
	// 1. YAML comment fallback (# subscription-userinfo: ...)
	yamlCommentSub := `# subscription-userinfo: upload=1073741824; download=9663676416; total=107374182400; expire=1893456000
proxies:
  - name: US-01
    type: vless
    server: us1.example.com
    port: 443
    uuid: 00000000-0000-4000-8000-000000000001
`
	_, _, rem1, exp1, err := model.ParseClashSubscriptionFull(yamlCommentSub, "s1")
	if err != nil || rem1 != "90.0 GB" || exp1 == "" {
		t.Fatalf("expected 90.0 GB & expire from YAML comment, got rem=%q exp=%q err=%v", rem1, exp1, err)
	}

	// 2. Shadowrocket STATUS= (Total - Up - Down) in URI list
	statusSub := "STATUS=🚀↑:10GB,↓:30GB,TOT:500GB\nvless://00000000-0000-4000-8000-000000000001@us1.example.com:443?security=tls#US-01\n"
	_, _, rem2, _, err := model.ParseClashSubscriptionFull(statusSub, "s2")
	if err != nil || rem2 != "460.0 GB" {
		t.Fatalf("expected 460.0 GB from STATUS= line, got rem=%q err=%v", rem2, err)
	}

	// 3. Banner node with Used / Total difference calculation
	usedTotalSub := `proxies:
  - name: "已用流量：39.9 GB / 总流量：500 GB"
    type: ss
    server: 127.0.0.1
    port: 8388
    cipher: aes-128-gcm
    password: x
  - name: SG-01
    type: vless
    server: sg1.example.com
    port: 443
    uuid: 00000000-0000-4000-8000-000000000001
`
	nodes3, _, rem3, _, err := model.ParseClashSubscriptionFull(usedTotalSub, "s3")
	if err != nil || len(nodes3) != 1 || rem3 != "460.1 GB" {
		t.Fatalf("expected 1 real node & 460.1 GB, got nodes=%d rem=%q err=%v", len(nodes3), rem3, err)
	}

	// 4. Refresh preserves existing node ID, measured LatencyMs, and last known RemainingText on transient header drop
	sendHeader := true
	mockSubSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if sendHeader {
			w.Header().Set("Subscription-Userinfo", "upload=0; download=53687091200; total=536870912000")
		}
		_, _ = w.Write([]byte(`proxies:
  - name: SG-01
    type: vless
    server: sg1.example.com
    port: 443
    uuid: 00000000-0000-4000-8000-000000000001
`))
	}))
	defer mockSubSrv.Close()

	store, err := model.NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = store.Update(func(c *model.AppConfig) error {
		dLn, _ := net.Listen("tcp4", "127.0.0.1:0")
		c.DispatcherPort = dLn.Addr().(*net.TCPAddr).Port
		_ = dLn.Close()
		cLn, _ := net.Listen("tcp4", "127.0.0.1:0")
		c.Clash.ListenPort = cLn.Addr().(*net.TCPAddr).Port
		_ = cLn.Close()
		return nil
	})
	srv := daemon.NewServer(store, "", "")
	defer srv.Shutdown()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	doPost := func(path string, body string) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodPost, ts.URL+path, strings.NewReader(body))
		req.Header.Set("X-MyHomeIP-Token", store.Token())
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			b, _ := io.ReadAll(resp.Body)
			t.Fatalf("POST %s status=%d body=%s", path, resp.StatusCode, string(b))
		}
	}

	doPost("/api/clash/subscriptions", fmt.Sprintf(`{"name":"TestSub","url":%q}`, mockSubSrv.URL))
	snap1 := store.Snapshot()
	if len(snap1.Clash.Nodes) != 1 || snap1.Clash.Subscriptions[0].RemainingText != "450.0 GB" {
		t.Fatalf("unexpected initial import: %+v", snap1.Clash)
	}
	origNodeID := snap1.Clash.Nodes[0].ID
	subID := snap1.Clash.Subscriptions[0].ID
	_, _ = store.Update(func(c *model.AppConfig) error {
		c.Clash.Nodes[0].LatencyMs = 88
		c.Clash.Nodes[0].LastCheckedAt = "18:00:00"
		return nil
	})

	// Simulate transient CDN header drop on silent refresh -> must keep Node ID, LatencyMs=88, and RemainingText="450.0 GB"
	sendHeader = false
	doPost("/api/clash/subscriptions/refresh", fmt.Sprintf(`{"id":%q}`, subID))
	snap2 := store.Snapshot()
	if snap2.Clash.Nodes[0].ID != origNodeID || snap2.Clash.Nodes[0].LatencyMs != 88 {
		t.Fatalf("expected node ID %q and LatencyMs 88 preserved across refresh, got %+v", origNodeID, snap2.Clash.Nodes[0])
	}
	if snap2.Clash.Subscriptions[0].RemainingText != "450.0 GB" {
		t.Fatalf("expected last known RemainingText preserved on header drop, got %q", snap2.Clash.Subscriptions[0].RemainingText)
	}
}

func TestDualBufferMonitorIsolation(t *testing.T) {
	disp := intercept.NewDispatcher()
	disp.RecordCustomHit("domain", "ser-shopify", "Shopify 系列", "Google Chrome", "/Applications/Google Chrome.app", "admin.shopify.com", "203.0.113.38:1080", 1001)

	// Flood 250 proxy events and 250 direct events — must never evict the residential hit or starve each other.
	for i := 0; i < 250; i++ {
		disp.RecordGeneralHit("proxy", "常规分流", "Google Chrome", "/Applications/Google Chrome.app", fmt.Sprintf("cdn-%d.example.com", i), "🇸🇬新加坡高速03", 1001)
		disp.RecordGeneralHit("direct", "大陆域名直连", "Feishu", "/Applications/Lark.app", fmt.Sprintf("api-%d.feishu.cn", i), "直连 (en0)", 2002)
	}

	st := disp.Stats()
	if len(st.RecentEvents) != 1 || st.RecentEvents[0].SeriesName != "Shopify 系列" {
		t.Fatalf("residential buffer must remain completely isolated, got %+v", st.RecentEvents)
	}
	if len(st.GeneralEvents) != 240 {
		t.Fatalf("expected 240 isolated general events (120 proxy + 120 direct), got %d", len(st.GeneralEvents))
	}
	if st.GeneralEvents[0].Seq <= st.GeneralEvents[len(st.GeneralEvents)-1].Seq {
		t.Fatalf("expected GeneralEvents sorted descending by Seq")
	}
}

func TestCNDomainsBottomFallbackAndEditableAPI(t *testing.T) {
	tmpDir := t.TempDir()
	store, err := model.NewStore(tmpDir)
	if err != nil {
		t.Fatal(err)
	}
	nodes, _, _, err := model.ParseClashSubscriptionContent(`proxies:
  - name: SG-01
    type: vless
    server: sg1.example.com
    port: 443
    uuid: 00000000-0000-4000-8000-000000000001
`, "sub-cn")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = store.Update(func(c *model.AppConfig) error {
		dLn, _ := net.Listen("tcp4", "127.0.0.1:0")
		c.DispatcherPort = dLn.Addr().(*net.TCPAddr).Port
		_ = dLn.Close()
		cLn, _ := net.Listen("tcp4", "127.0.0.1:0")
		c.Clash.ListenPort = cLn.Addr().(*net.TCPAddr).Port
		_ = cLn.Close()
		c.Clash.Enabled = true
		c.Clash.Mode = "rule"
		c.Clash.Nodes = nodes
		// Subscription explicitly sends special.cn to PROXY -> must beat bottom CN fallback in both DNS and Route rules!
		c.Clash.RuleChunks = []model.ClashRuleChunk{
			{Action: "proxy", Suffix: []string{"special.cn"}},
		}
		return nil
	})

	srv := daemon.NewServer(store, "", "")
	defer srv.Shutdown()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	doReq := func(method, body string) map[string]any {
		t.Helper()
		req, _ := http.NewRequest(method, ts.URL+"/api/clash/rules", strings.NewReader(body))
		req.Header.Set("X-MyHomeIP-Token", store.Token())
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			b, _ := io.ReadAll(resp.Body)
			t.Fatalf("%s /api/clash/rules status=%d body=%s", method, resp.StatusCode, string(b))
		}
		var out map[string]any
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}

	// 1. Default state returns built-in CN domains with cn_domains_customized=false
	initRes := doReq(http.MethodGet, "")
	if initRes["cn_domains_customized"] != false {
		t.Fatalf("expected cn_domains_customized=false initially, got %+v", initRes)
	}
	initList := initRes["cn_domains"].([]any)
	if len(initList) != len(model.DefaultCNDomainSuffixes) {
		t.Fatalf("expected %d default CN domains, got %d", len(model.DefaultCNDomainSuffixes), len(initList))
	}

	// 2. Customize CN domain list (including single-label "cn", comments, wildcards, duplicates)
	saveRes := doReq(http.MethodPost, `{"cn_domains_text":"# custom cn list\ncn, *.Feishu.cn\n// disabled.com\nqq.com\nfeishu.cn\n"}`)
	if saveRes["cn_domains_customized"] != true {
		t.Fatalf("expected cn_domains_customized=true after save, got %+v", saveRes)
	}
	savedDomains := saveRes["cn_domains"].([]any)
	if len(savedDomains) != 3 || savedDomains[0] != "cn" || savedDomains[1] != "feishu.cn" || savedDomains[2] != "qq.com" {
		t.Fatalf("unexpected saved cn_domains: %+v", savedDomains)
	}

	// Verify persistence across disk reload + DNS/Route ordering in sing-box BuildConfig
	reloadedStore, err := model.NewStore(tmpDir)
	if err != nil {
		t.Fatal(err)
	}
	snap := reloadedStore.Snapshot()
	effCN := model.EffectiveCNDomains(snap.Clash)
	if !snap.Clash.CNDomainsCustomized || len(effCN) != 3 {
		t.Fatalf("expected persisted custom CN domains (3), got customized=%v list=%+v", snap.Clash.CNDomainsCustomized, effCN)
	}

	sbCfg, err := singbox.BuildConfig(snap, netenv.EnvironmentSnapshot{PhysicalInterface: "en0"}, true, 21901)
	if err != nil {
		t.Fatalf("BuildConfig with custom CN domains failed: %v", err)
	}
	dnsRules := sbCfg["dns"].(map[string]any)["rules"].([]map[string]any)
	subDNSIdx, cnDNSIdx := -1, -1
	for idx, dr := range dnsRules {
		if sufs, ok := dr["domain_suffix"].([]string); ok {
			if len(sufs) == 1 && sufs[0] == "special.cn" && dr["server"] == "dns-clash" {
				subDNSIdx = idx
			} else if len(sufs) == 3 && sufs[0] == "cn" && dr["server"] == "dns-direct" {
				cnDNSIdx = idx
			}
		}
	}
	if subDNSIdx < 0 || cnDNSIdx < 0 || subDNSIdx > cnDNSIdx {
		t.Fatalf("expected subscription PROXY DNS rule (%d) before bottom CN fallback DNS rule (%d)", subDNSIdx, cnDNSIdx)
	}

	if bin := singbox.FindBinary(""); bin != "" {
		raw, _ := json.MarshalIndent(sbCfg, "", "  ")
		tmp := filepath.Join(t.TempDir(), "sb-custom-cn.json")
		_ = os.WriteFile(tmp, raw, 0o600)
		if out, err := exec.Command(bin, "check", "-c", tmp).CombinedOutput(); err != nil {
			t.Fatalf("sing-box check(custom CN domains) failed: %s (%v)", string(out), err)
		}
	}

	// 3. Clearing CN domain list completely omits __cn_domains__ fallback rule
	emptyRes := doReq(http.MethodPost, `{"cn_domains_text":"   \n# empty\n"}`)
	if emptyRes["cn_domains_customized"] != true || len(emptyRes["cn_domains"].([]any)) != 0 {
		t.Fatalf("expected empty custom CN domains, got %+v", emptyRes)
	}
	for _, item := range emptyRes["rules"].([]any) {
		if item.(map[string]any)["custom_id"] == "__cn_domains__" {
			t.Fatalf("expected __cn_domains__ omitted when list is empty, got %+v", item)
		}
	}

	// 4. Resetting restores DefaultCNDomainSuffixes
	resetRes := doReq(http.MethodPost, `{"reset_cn_domains":true}`)
	if resetRes["cn_domains_customized"] != false || len(resetRes["cn_domains"].([]any)) != len(model.DefaultCNDomainSuffixes) {
		t.Fatalf("expected reset to restore %d default CN domains, got %+v", len(model.DefaultCNDomainSuffixes), resetRes)
	}
}

func TestMonitorEndpointAndResidentialPortMetadata(t *testing.T) {
	disp := intercept.NewDispatcher()
	disp.RegisterResidentialPort(54321, intercept.ResidentialPortMeta{
		MatchType:  "domain",
		SeriesID:   "ser-shopify",
		SeriesName: "Shopify 系列",
		Host:       "accounts.shopify.com",
		ProxyID:    "res-1",
		ProxyName:  "US-LAX",
		Proc: procmap.ProcessInfo{
			PID:           1188,
			ProcessName:   "ego lite",
			AppBundlePath: "/Applications/ego lite.app",
			ExecPath:      "/Applications/ego lite.app/Contents/MacOS/ego lite",
		},
	})
	meta, ok := disp.ResolveResidentialPort(54321)
	if !ok || meta.SeriesID != "ser-shopify" || meta.Proc.ProcessName != "ego lite" || meta.Host != "accounts.shopify.com" {
		t.Fatalf("unexpected ResolveResidentialPort result: ok=%v meta=%+v", ok, meta)
	}
	disp.FinishResidentialPort(54321)

	store, err := model.NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = store.Update(func(c *model.AppConfig) error {
		dLn, _ := net.Listen("tcp4", "127.0.0.1:0")
		c.DispatcherPort = dLn.Addr().(*net.TCPAddr).Port
		_ = dLn.Close()
		cLn, _ := net.Listen("tcp4", "127.0.0.1:0")
		c.Clash.ListenPort = cLn.Addr().(*net.TCPAddr).Port
		_ = cLn.Close()
		return nil
	})

	srv := daemon.NewServer(store, "", "")
	defer srv.Shutdown()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/monitor", nil)
	req.Header.Set("X-MyHomeIP-Token", store.Token())
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("GET /api/monitor status=%d", resp.StatusCode)
	}
	var snap daemon.MonitorSnapshot
	if err := json.NewDecoder(resp.Body).Decode(&snap); err != nil {
		t.Fatalf("decode /api/monitor failed: %v", err)
	}
	if snap.History == nil || snap.Connections == nil || snap.SeriesUsage == nil {
		t.Fatalf("expected non-nil slices/maps in MonitorSnapshot, got %+v", snap)
	}

	clearReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/stats/clear", strings.NewReader("{}"))
	clearReq.Header.Set("X-MyHomeIP-Token", store.Token())
	clearResp, err := http.DefaultClient.Do(clearReq)
	if err != nil || clearResp.StatusCode != 200 {
		t.Fatalf("POST /api/stats/clear failed: status=%v err=%v", clearResp, err)
	}
	_ = clearResp.Body.Close()
}

func TestPrivateRepoAutoUpdateCheckVerifyAndSwap(t *testing.T) {
	workDir := t.TempDir()

	// Build a realistic MyHomeIP.app zip payload for v9.1.2
	buildSrcApp := filepath.Join(workDir, "build", "MyHomeIP.app")
	if err := os.MkdirAll(filepath.Join(buildSrcApp, "Contents/MacOS"), 0o755); err != nil {
		t.Fatal(err)
	}
	newDaemonPayload := "#!/bin/sh\necho myhomeipd-v9.1.2\n"
	newUIPayload := "#!/bin/sh\necho myhomeip-ui-v9.1.2\n"
	if err := os.WriteFile(filepath.Join(buildSrcApp, "Contents/MacOS/myhomeipd"), []byte(newDaemonPayload), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(buildSrcApp, "Contents/MacOS/MyHomeIP"), []byte(newUIPayload), 0o755); err != nil {
		t.Fatal(err)
	}

	archSuffix := "arm64"
	if runtime.GOARCH == "amd64" {
		archSuffix = "amd64"
	}
	zipAssetName := fmt.Sprintf("MyHomeIP-v9.1.2-macos-%s.zip", archSuffix)
	zipPath := filepath.Join(workDir, zipAssetName)
	if out, err := exec.Command("/usr/bin/ditto", "-c", "-k", "--sequesterRsrc", "--keepParent", buildSrcApp, zipPath).CombinedOutput(); err != nil {
		t.Fatalf("ditto zip failed: %s (%v)", string(out), err)
	}
	zipBytes, err := os.ReadFile(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	sumArr := sha256.Sum256(zipBytes)
	validSHA := hex.EncodeToString(sumArr[:])

	// Prepare existing target /Applications/MyHomeIP.app inside isolated TempDir
	targetApp := filepath.Join(workDir, "Applications", "MyHomeIP.app")
	if err := os.MkdirAll(filepath.Join(targetApp, "Contents/MacOS"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(targetApp, "Contents/MacOS/myhomeipd"), []byte("old-v2.2.6"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(targetApp, "Contents/MacOS/MyHomeIP"), []byte("old-ui-v2.2.6"), 0o755); err != nil {
		t.Fatal(err)
	}

	var tamperSums atomic.Bool
	tamperSums.Store(true)

	// Simulated signed S3 / objects.githubusercontent.com server: rejects requests carrying Authorization header!
	s3Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if gotAuth := r.Header.Get("Authorization"); gotAuth != "" {
			http.Error(w, "S3 must not receive GitHub Authorization header", http.StatusBadRequest)
			return
		}
		switch r.URL.Path {
		case "/signed/sums":
			sha := validSHA
			if tamperSums.Load() {
				sha = strings.Repeat("0", 64)
			}
			_, _ = fmt.Fprintf(w, "%s  %s\n", sha, zipAssetName)
		case "/signed/zip":
			w.Header().Set("Content-Type", "application/zip")
			_, _ = w.Write(zipBytes)
		default:
			http.NotFound(w, r)
		}
	}))
	defer s3Srv.Close()

	var enforceRateLimit atomic.Bool
	var serveAtomFeed atomic.Bool
	const fallbackToken = "ghp_readonly_test_token_123"
	var ghSrvURL string
	ghSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/NoDeskAI/my-home-ip/releases.atom" && serveAtomFeed.Load() {
			w.Header().Set("Content-Type", "application/atom+xml")
			_, _ = fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <entry>
    <id>tag:github.com,2008:Repository/1/v9.1.2</id>
    <updated>2026-12-01T06:30:00Z</updated>
    <link rel="alternate" type="text/html" href="%s/NoDeskAI/my-home-ip/releases/tag/v9.1.2"/>
    <title>MyHomeIP v9.1.2</title>
    <content type="html">&lt;h3&gt;Atom Fallback&lt;/h3&gt;&lt;ul&gt;&lt;li&gt;Zero API quota&lt;/li&gt;&lt;/ul&gt;</content>
  </entry>
</feed>`, ghSrvURL)
			return
		}
		if enforceRateLimit.Load() && r.Header.Get("Authorization") != "Bearer "+fallbackToken {
			http.Error(w, `{"message":"API rate limit exceeded"}`, http.StatusForbidden)
			return
		}
		switch r.URL.Path {
		case "/repos/NoDeskAI/my-home-ip/releases":
			releases := []map[string]any{
				{
					"tag_name":   "v9.9.9",
					"draft":      true,
					"prerelease": false,
					"assets": []map[string]any{
						{"id": 1, "name": "MyHomeIP-v9.9.9-macos-arm64.zip", "url": ghSrvURL + "/repos/NoDeskAI/my-home-ip/releases/assets/1", "size": len(zipBytes)},
					},
				},
				{
					"tag_name":   "v9.9.8",
					"draft":      false,
					"prerelease": true,
					"assets": []map[string]any{
						{"id": 2, "name": "MyHomeIP-v9.9.8-macos-arm64.zip", "url": ghSrvURL + "/repos/NoDeskAI/my-home-ip/releases/assets/2", "size": len(zipBytes)},
					},
				},
				{
					"tag_name":   "v9.9.7-beta.1",
					"draft":      false,
					"prerelease": false,
					"assets": []map[string]any{
						{"id": 3, "name": "MyHomeIP-v9.9.7-macos-arm64.zip", "url": ghSrvURL + "/repos/NoDeskAI/my-home-ip/releases/assets/3", "size": len(zipBytes)},
					},
				},
				{
					"tag_name":     "v2.2.5",
					"body":         "older release",
					"draft":        false,
					"prerelease":   false,
					"published_at": "2026-11-29T10:00:00Z",
					"assets": []map[string]any{
						{"id": 4, "name": zipAssetName, "url": ghSrvURL + "/repos/NoDeskAI/my-home-ip/releases/assets/4", "size": len(zipBytes)},
					},
				},
				{
					"tag_name":     "v9.1.2",
					"body":         "- 新增公开库免鉴权自动更新\n- 支持 SHA256 强校验",
					"draft":        false,
					"prerelease":   false,
					"published_at": "2026-12-01T06:30:00Z",
					"html_url":     "https://github.com/NoDeskAI/my-home-ip/releases/tag/v9.1.2",
					"assets": []map[string]any{
						{
							"id":                   101,
							"name":                 zipAssetName,
							"url":                  ghSrvURL + "/repos/NoDeskAI/my-home-ip/releases/assets/101",
							"browser_download_url": s3Srv.URL + "/signed/zip",
							"size":                 len(zipBytes),
						},
						{
							"id":                   102,
							"name":                 "SHA256SUMS.txt",
							"url":                  ghSrvURL + "/repos/NoDeskAI/my-home-ip/releases/assets/102",
							"browser_download_url": s3Srv.URL + "/signed/sums",
							"size":                 96,
						},
					},
				},
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(releases)
		default:
			http.NotFound(w, r)
		}
	}))
	defer ghSrv.Close()
	ghSrvURL = ghSrv.URL

	// Pre-seed config.json with legacy external repo & stale token to verify startup NormalizeUpdateConfig wipes both clean!
	cfgDir := filepath.Join(workDir, "cfg")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(
		filepath.Join(cfgDir, "config.json"),
		[]byte(`{"update":{"repo":"legacy-org/legacy-repo","github_token":"ghp_stale_legacy_token"}}`),
		0o600,
	); err != nil {
		t.Fatal(err)
	}

	store, err := model.NewStore(cfgDir)
	if err != nil {
		t.Fatal(err)
	}
	if snapUpd := store.Snapshot().Update; snapUpd.Repo != "" || snapUpd.GitHubToken != "" {
		t.Fatalf("expected NormalizeUpdateConfig to clear non-NoDeskAI repo & legacy token on startup, got %+v", snapUpd)
	}

	_, _ = store.Update(func(c *model.AppConfig) error {
		dLn, _ := net.Listen("tcp4", "127.0.0.1:0")
		c.DispatcherPort = dLn.Addr().(*net.TCPAddr).Port
		_ = dLn.Close()
		cLn, _ := net.Listen("tcp4", "127.0.0.1:0")
		c.Clash.ListenPort = cLn.Addr().(*net.TCPAddr).Port
		_ = cLn.Close()
		return nil
	})

	srv := daemon.NewServer(store, "", "")
	defer srv.Shutdown()
	srv.Updater().ConfigureForTest(ghSrv.URL, targetApp)

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	callAPI := func(method, path, body string) (int, []byte) {
		t.Helper()
		var rdr io.Reader
		if body != "" {
			rdr = strings.NewReader(body)
		}
		req, _ := http.NewRequest(method, ts.URL+path, rdr)
		req.Header.Set("X-MyHomeIP-Token", store.Token())
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, b
	}

	// 1. Public unauthenticated check -> succeeds with zero token against NoDeskAI/my-home-ip (ignoring draft/prerelease/beta)
	code, raw := callAPI(http.MethodPost, "/api/update/check", `{}`)
	if code != 200 {
		t.Fatalf("POST /api/update/check status=%d body=%s", code, string(raw))
	}
	var stPublic daemon.UpdateStatus
	_ = json.Unmarshal(raw, &stPublic)
	if !stPublic.HasUpdate || stPublic.LatestVersion != "9.1.2" || stPublic.Repo != "NoDeskAI/my-home-ip" || stPublic.Error != "" {
		t.Fatalf("unexpected public update status: %+v", stPublic)
	}

	// 2. Simulate shared office/proxy NAT IP hitting GitHub anonymous 403 rate limit:
	// a) When releases.atom is available on github.com -> succeeds with ZERO token and ZERO gh CLI!
	enforceRateLimit.Store(true)
	serveAtomFeed.Store(true)
	code, raw = callAPI(http.MethodPost, "/api/update/check", `{}`)
	var stAtomOK daemon.UpdateStatus
	_ = json.Unmarshal(raw, &stAtomOK)
	if code != 200 || !stAtomOK.HasUpdate || stAtomOK.LatestVersion != "9.1.2" || stAtomOK.Error != "" || !strings.Contains(stAtomOK.ReleaseNotes, "Zero API quota") {
		t.Fatalf("expected unauthenticated releases.atom fallback to succeed on 403 rate limit, got code=%d st=%+v", code, stAtomOK)
	}

	// b) When both API and Atom feed fail without credentials -> friendly rate-limit message; with fallback token -> succeeds!
	serveAtomFeed.Store(false)
	code, raw = callAPI(http.MethodPost, "/api/update/check", `{}`)
	var stRateLimited daemon.UpdateStatus
	_ = json.Unmarshal(raw, &stRateLimited)
	if code != 200 || !strings.Contains(stRateLimited.Error, "匿名限流") {
		t.Fatalf("expected friendly rate-limit error when anonymous quota exhausted, got code=%d st=%+v", code, stRateLimited)
	}

	code, raw = callAPI(http.MethodPost, "/api/update/check", fmt.Sprintf(`{"github_token":%q}`, fallbackToken))
	var stFallbackOK daemon.UpdateStatus
	_ = json.Unmarshal(raw, &stFallbackOK)
	if code != 200 || !stFallbackOK.HasUpdate || stFallbackOK.LatestVersion != "9.1.2" || stFallbackOK.Error != "" {
		t.Fatalf("expected silent token fallback on rate limit to succeed, got code=%d st=%+v", code, stFallbackOK)
	}
	enforceRateLimit.Store(false)

	// 3. Tampered SHA256SUMS.txt (via direct browser_download_url) -> must abort safely without touching existing targetApp
	code, raw = callAPI(http.MethodPost, "/api/update/apply", `{}`)
	if code != http.StatusBadRequest || !strings.Contains(string(raw), "SHA256 校验不一致") {
		t.Fatalf("expected SHA256 mismatch error (400), got %d: %s", code, string(raw))
	}
	stillOld, _ := os.ReadFile(filepath.Join(targetApp, "Contents/MacOS/myhomeipd"))
	if string(stillOld) != "old-v2.2.6" {
		t.Fatalf("existing app bundle was modified despite SHA256 mismatch: %q", string(stillOld))
	}

	// 4. Valid SHA256SUMS.txt -> streams directly via public browser_download_url, verifies SHA256, and atomically swaps bundle
	tamperSums.Store(false)
	code, raw = callAPI(http.MethodPost, "/api/update/apply", `{}`)
	if code != http.StatusOK {
		t.Fatalf("expected 200 on valid update apply, got %d: %s", code, string(raw))
	}
	var stDone daemon.UpdateStatus
	_ = json.Unmarshal(raw, &stDone)
	if stDone.Phase != "done" || stDone.ProgressPct != 100 || stDone.HasUpdate {
		t.Fatalf("expected phase=done progress=100 has_update=false, got %+v", stDone)
	}
	swappedDaemon, err := os.ReadFile(filepath.Join(targetApp, "Contents/MacOS/myhomeipd"))
	if err != nil || string(swappedDaemon) != newDaemonPayload {
		t.Fatalf("expected swapped myhomeipd payload %q, got %q (err=%v)", newDaemonPayload, string(swappedDaemon), err)
	}
	swappedUI, err := os.ReadFile(filepath.Join(targetApp, "Contents/MacOS/MyHomeIP"))
	if err != nil || string(swappedUI) != newUIPayload {
		t.Fatalf("expected swapped MyHomeIP UI payload %q, got %q (err=%v)", newUIPayload, string(swappedUI), err)
	}

	// 5. Clear temporary test token
	code, raw = callAPI(http.MethodPost, "/api/update/check", `{"clear_token":true}`)
	if code != 200 || store.Snapshot().Update.GitHubToken != "" {
		t.Fatalf("clear_token failed: %d %s", code, string(raw))
	}
}

func TestSettingsBypassPoolAndVPNDirectResolution(t *testing.T) {
	store, err := model.NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	nodes, _, _, err := model.ParseClashSubscriptionContent(`proxies:
  - name: SG-01
    type: vless
    server: sg1.example.com
    port: 443
    uuid: 00000000-0000-4000-8000-000000000001
`, "sub-bypass")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = store.Update(func(c *model.AppConfig) error {
		dLn, _ := net.Listen("tcp4", "127.0.0.1:0")
		c.DispatcherPort = dLn.Addr().(*net.TCPAddr).Port
		_ = dLn.Close()
		cLn, _ := net.Listen("tcp4", "127.0.0.1:0")
		c.Clash.ListenPort = cLn.Addr().(*net.TCPAddr).Port
		_ = cLn.Close()
		c.Clash.Enabled = true
		c.Clash.Mode = "rule"
		c.Clash.Nodes = nodes
		return nil
	})

	srv := daemon.NewServer(store, "", "")
	defer srv.Shutdown()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	callSettings := func(method, body string) map[string]any {
		t.Helper()
		var rdr io.Reader
		if body != "" {
			rdr = strings.NewReader(body)
		}
		req, _ := http.NewRequest(method, ts.URL+"/api/settings", rdr)
		req.Header.Set("X-MyHomeIP-Token", store.Token())
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			b, _ := io.ReadAll(resp.Body)
			t.Fatalf("%s /api/settings status=%d body=%s", method, resp.StatusCode, string(b))
		}
		var out map[string]any
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}

	// 1. Default bypass pool contains built-in loopback/LAN entries; custom domain expands to both apex + *.domain for macOS system proxy
	initRes := callSettings(http.MethodGet, "")
	if initRes["bypass_customized"] != false {
		t.Fatalf("expected bypass_customized=false initially, got %+v", initRes)
	}
	expanded := model.ExpandMacOSProxyBypassArgs(append(model.EffectiveBypassEntries(store.Snapshot()), "corp.internal"))
	hasApex, hasWild := false, false
	for _, x := range expanded {
		if x == "corp.internal" {
			hasApex = true
		}
		if x == "*.corp.internal" {
			hasWild = true
		}
	}
	if !hasApex || !hasWild {
		t.Fatalf("expected corp.internal and *.corp.internal in expanded macOS bypass args, got %+v", expanded)
	}

	// 2. Add custom domain & public CIDR, remove one, then verify sing-box BuildConfig + check with OpenVPN utun5
	addRes := callSettings(http.MethodPost, `{"add_bypass":"https://oa.corp.internal/login, 203.0.113.0/24"}`)
	if addRes["bypass_customized"] != true {
		t.Fatalf("expected bypass_customized=true after add_bypass, got %+v", addRes)
	}

	snap := store.Snapshot()
	sbCfg, err := singbox.BuildConfig(snap, netenv.EnvironmentSnapshot{
		PhysicalInterface: "en0",
		VPNTunnels: []netenv.VPNTunnelInfo{
			{
				Interface:  "utun5",
				Routes:     []string{"10.0.0.0/12", "10.8.0.0/24"},
				DNSServers: []string{"100.96.0.2"},
				DNSDomains: []string{"corp.example.internal"},
			},
		},
	}, true, 21901)
	if err != nil {
		t.Fatalf("BuildConfig with bypass pool & VPN tunnel failed: %v", err)
	}

	// Verify resolve rule for bypassDomains appears BEFORE direct-vpn-utun5 CIDR rule!
	routeRules := sbCfg["route"].(map[string]any)["rules"].([]map[string]any)
	resolveIdx, vpnCIDRIdx, directBypassIdx := -1, -1, -1
	for idx, rr := range routeRules {
		if rr["action"] == "resolve" && rr["domain_suffix"] != nil && resolveIdx < 0 {
			resolveIdx = idx
		}
		if rr["outbound"] == "direct-vpn-utun5" && rr["ip_cidr"] != nil {
			vpnCIDRIdx = idx
		}
		if rr["outbound"] == "direct-nic" && rr["domain_suffix"] != nil {
			if sufs, ok := rr["domain_suffix"].([]string); ok {
				for _, s := range sufs {
					if s == "oa.corp.internal" && directBypassIdx < 0 {
						directBypassIdx = idx
					}
				}
			}
		}
	}
	if resolveIdx < 0 || vpnCIDRIdx < 0 || directBypassIdx < 0 || !(resolveIdx < vpnCIDRIdx && vpnCIDRIdx < directBypassIdx) {
		t.Fatalf("expected resolve (%d) < direct-vpn-utun5 (%d) < direct-nic (%d)", resolveIdx, vpnCIDRIdx, directBypassIdx)
	}

	if bin := singbox.FindBinary(""); bin != "" {
		raw, _ := json.MarshalIndent(sbCfg, "", "  ")
		tmp := filepath.Join(t.TempDir(), "sb-bypass-vpn.json")
		_ = os.WriteFile(tmp, raw, 0o600)
		if out, err := exec.Command(bin, "check", "-c", tmp).CombinedOutput(); err != nil {
			t.Fatalf("sing-box check(bypass + VPN) failed: %s (%v)", string(out), err)
		}
	}

	// 3. Remove & reset
	_ = callSettings(http.MethodPost, `{"remove_bypass":"oa.corp.internal"}`)
	resetRes := callSettings(http.MethodPost, `{"reset_bypass":true}`)
	if resetRes["bypass_customized"] != false {
		t.Fatalf("expected bypass_customized=false after reset, got %+v", resetRes)
	}
}

func TestKernelDrivenGenericVPNDetectionAndSingBoxCheck(t *testing.T) {
	// 1. Hardware/local interface exclusion vs generic VPN/SD-WAN tunnel interfaces
	hw := map[string]bool{"en0": true, "en4": true, "bridge0": true}
	for _, nonVPN := range []string{"lo0", "en0", "en8", "bridge0", "bridge100", "awdl0", "llw0", "ap1", "anpi0", "vmenet0", "vmnet8", "utun99", "utun1024"} {
		if netenv.IsCandidateVPNTunnelInterface(nonVPN, net.FlagUp, hw) {
			t.Fatalf("expected %s to NOT be classified as VPN tunnel", nonVPN)
		}
	}
	for _, vpnIface := range []string{"utun5", "ppp0", "ipsec0", "feth3921", "tap0", "tun0", "sdwan0"} {
		if !netenv.IsCandidateVPNTunnelInterface(vpnIface, net.FlagUp, hw) {
			t.Fatalf("expected %s to be classified as VPN tunnel candidate", vpnIface)
		}
	}

	// 2. XNU kctl socket owner parsing (including spaces in process name, SystemExtensions, and root blank comm)
	sampleSysCtl := `
Proto Recv-Q Send-Q      rxbytes      txbytes  rhiwat  shiwat          process:pid    state  options           gencnt    flags   flags1 usecnt rtncnt fltrs   unit     id name
kctl     100      0          200            0  524288  524288                 :424    00182 00000000 0000000000000d19 00008000 00000000      1      0 000000      1      5 com.apple.net.utun_control
kctl       0      0            0            0  524288  524288 io.tailscale.ipn:23299  00182 00000000 000000000024fcd1 00008000 00000000      1      0 000000      7      5 com.apple.net.utun_control
kctl       0      0    138287982   3120316591  524288  524288  OpenVPN Connect:74212  00182 00000000 0000000000ef1a50 00008000 00000000      1      0 000000      6      5 com.apple.net.utun_control
kctl       0      0         1024         2048   65536   65536           racoon:8812   00182 00000000 0000000000ef1a99 00008000 00000000      1      0 000000      1      6 com.apple.net.ipsec_control
kctl       0      0    468646842      5804691  524288  524288         sing-box:19112  00182 00000000 00000000016fb701 00008000 00000000      1      0 000000    100      5 com.apple.net.utun_control
`
	ifacePIDs := netenv.ParseSysCtlTunnelPIDs(sampleSysCtl)
	if ifacePIDs["utun0"] != 424 || ifacePIDs["utun5"] != 74212 || ifacePIDs["utun6"] != 23299 || ifacePIDs["ipsec0"] != 8812 || ifacePIDs["utun99"] != 19112 {
		t.Fatalf("unexpected ParseSysCtlTunnelPIDs result: %+v", ifacePIDs)
	}

	samplePS := `
  424 /usr/libexec/nesessionmanager
23299 /Library/SystemExtensions/C6A70864-9655-459D-8E5F-C046A356BA7F/io.tailscale.ipn.macsys.network-extension.systemextension/Contents/MacOS/io.tailscale.ipn.macsys.network-extension
74212 /Applications/OpenVPN Connect/OpenVPN Connect.app/Contents/MacOS/OpenVPN Connect
`
	pidPaths := netenv.ParsePSPIDPaths(samplePS)
	if pidPaths[74212] != "/Applications/OpenVPN Connect/OpenVPN Connect.app/Contents/MacOS/OpenVPN Connect" {
		t.Fatalf("unexpected ParsePSPIDPaths[74212]: %q", pidPaths[74212])
	}
	if got := netenv.FriendlyTunnelOwnerName(pidPaths[74212], "utun5"); got != "OpenVPN Connect" {
		t.Fatalf("expected OpenVPN Connect owner name, got %q", got)
	}
	if got := netenv.FriendlyTunnelOwnerName(pidPaths[424], "utun0"); got != "macOS 系统 VPN" {
		t.Fatalf("expected macOS 系统 VPN owner name, got %q", got)
	}

	// 3. Physical NIC static gateway route extraction (both UGSc /32 or /24 and classic UGHS)
	sampleNetstat := `
Routing tables

Internet:
Destination        Gateway            Flags               Netif Expire
default            192.168.0.1        UGScg                 en0
0/1                10.8.0.1           UGSc                utun5
128.0/1            10.8.0.1           UGSc                utun5
203.0.113.230/32  192.168.0.1        UGSc                  en0
203.0.113.9        192.168.0.1        UGHS                  en0
198.51.200.0/24    192.168.0.1        UGSc                  en0
192.0.2.95/32      10.8.0.1           UGSc                utun5
192.168.0.1        02:00:5e:10:00:01  UHLWIir               en0   1193
192.168.0          link#14            UCS                   en0      !
224.0.0/4          link#14            UmCS                  en0      !
`
	gwRoutes := netenv.ParsePhysNICStaticGatewayRoutes(sampleNetstat, "en0")
	wantGW := map[string]bool{
		"203.0.113.230/32": true,
		"203.0.113.9/32":    true,
		"198.51.200.0/24":   true,
	}
	if len(gwRoutes) != len(wantGW) {
		t.Fatalf("expected %d static gateway routes on en0, got %+v", len(wantGW), gwRoutes)
	}
	for _, r := range gwRoutes {
		if !wantGW[r] {
			t.Fatalf("unexpected static gateway route %q in %+v", r, gwRoutes)
		}
	}

	// 4. Unknown custom corporate VPN / ZeroTier tunnel + sing-box check validation
	cfg := model.DefaultConfig()
	cfg.Enabled = true
	cfg.TunEnabled = true
	customDaemonPath := "/Applications/UnknownCorpZeroTrust.app/Contents/MacOS/corp-zt-agent"
	sbCfg, err := singbox.BuildConfig(cfg, netenv.EnvironmentSnapshot{
		PhysicalInterface:  "en0",
		LocalSubnets:       []string{"10.0.0.0/8", "203.0.113.230/32"},
		TunnelProcessPaths: []string{customDaemonPath},
		VPNTunnels: []netenv.VPNTunnelInfo{
			{
				Interface: "feth3921",
				OwnerName: "UnknownCorpZeroTrust",
				OwnerPath: customDaemonPath,
				Routes:    []string{"172.28.0.0/16"},
			},
			{
				Interface: "ppp0",
				OwnerName: "PPP / L2TP",
				Routes:    []string{"192.168.222.0/24"},
			},
		},
	}, true, 21901)
	if err != nil {
		t.Fatalf("BuildConfig with generic tunnels failed: %v", err)
	}

	rawJSON, _ := json.MarshalIndent(sbCfg, "", "  ")
	jsonStr := string(rawJSON)
	for _, mustContain := range []string{
		customDaemonPath,
		"corp-zt-agent",
		`^/Library/SystemExtensions/`,
		"direct-vpn-feth3921",
		"direct-vpn-ppp0",
	} {
		if !strings.Contains(jsonStr, mustContain) {
			t.Fatalf("expected generated sing-box config to contain %q", mustContain)
		}
	}

	if bin := singbox.FindBinary(""); bin != "" {
		tmp := filepath.Join(t.TempDir(), "sb-generic-vpn.json")
		_ = os.WriteFile(tmp, rawJSON, 0o600)
		if out, err := exec.Command(bin, "check", "-c", tmp).CombinedOutput(); err != nil {
			t.Fatalf("sing-box check(generic VPN) failed: %s (%v)", string(out), err)
		}
	}
}

func TestMultiSubscriptionProfileSwitchingIsolation(t *testing.T) {
	store, err := model.NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = store.Update(func(c *model.AppConfig) error {
		dLn, _ := net.Listen("tcp4", "127.0.0.1:0")
		c.DispatcherPort = dLn.Addr().(*net.TCPAddr).Port
		_ = dLn.Close()
		cLn, _ := net.Listen("tcp4", "127.0.0.1:0")
		c.Clash.ListenPort = cLn.Addr().(*net.TCPAddr).Port
		_ = cLn.Close()
		c.Enabled = false
		return nil
	})
	srv := daemon.NewServer(store, "/nonexistent/sing-box", t.TempDir())
	defer srv.Shutdown()
	h := srv.Handler()
	tok := store.Token()

	doReq := func(method, path, body string) *httptest.ResponseRecorder {
		var rdr io.Reader
		if body != "" {
			rdr = strings.NewReader(body)
		}
		req := httptest.NewRequest(method, path, rdr)
		req.Header.Set("X-MyHomeIP-Token", tok)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	yamlA := `
proxies:
  - name: "SubA-HK-01"
    type: socks5
    server: 127.0.0.1
    port: 10801
  - name: "SubA-US-02"
    type: socks5
    server: 127.0.0.1
    port: 10802
rules:
  - DOMAIN-SUFFIX,only-in-sub-a.example.com,PROXY
`
	yamlB := `
proxies:
  - name: "SubB-JP-01"
    type: socks5
    server: 127.0.0.1
    port: 20801
rules:
  - DOMAIN-SUFFIX,only-in-sub-b.example.com,PROXY
`

	bodyA, _ := json.Marshal(map[string]any{"name": "机场A", "content": yamlA})
	recA := doReq(http.MethodPost, "/api/clash/subscriptions", string(bodyA))
	// First subscription auto-enables Clash; disable Enabled right after if sing-box binary is fake
	snapA := store.Snapshot()
	if len(snapA.Clash.Subscriptions) != 1 || len(snapA.Clash.Nodes) != 2 {
		t.Fatalf("expected 1 subscription and 2 active nodes after importing A (code=%d): %+v", recA.Code, snapA.Clash)
	}
	subAID := snapA.Clash.Subscriptions[0].ID
	if snapA.Clash.ActiveSubID != subAID {
		t.Fatalf("expected ActiveSubID=%s, got %s", subAID, snapA.Clash.ActiveSubID)
	}
	nodeA2ID := snapA.Clash.Nodes[1].ID

	// Disable Clash runtime start for pure API switching assertions, select SubA-US-02 and record latency 72ms
	_, _ = store.Update(func(c *model.AppConfig) error {
		c.Clash.Enabled = false
		c.Clash.SelectedNodeID = nodeA2ID
		c.Clash.Nodes[1].LatencyMs = 72
		return nil
	})

	// Import Subscription B -> must SWITCH to B (NOT merge into 3 nodes!)
	bodyB, _ := json.Marshal(map[string]any{"name": "机场B", "content": yamlB})
	recB := doReq(http.MethodPost, "/api/clash/subscriptions", string(bodyB))
	if recB.Code != http.StatusOK {
		t.Fatalf("import B failed (%d): %s", recB.Code, recB.Body.String())
	}
	snapB := store.Snapshot()
	if len(snapB.Clash.Subscriptions) != 2 {
		t.Fatalf("expected 2 subscriptions stored, got %d", len(snapB.Clash.Subscriptions))
	}
	subBID := snapB.Clash.Subscriptions[1].ID
	if snapB.Clash.ActiveSubID != subBID {
		t.Fatalf("expected ActiveSubID switched to B (%s), got %s", subBID, snapB.Clash.ActiveSubID)
	}
	if len(snapB.Clash.Nodes) != 1 || snapB.Clash.Nodes[0].Name != "SubB-JP-01" {
		t.Fatalf("expected ONLY B's 1 node in active Clash.Nodes, got %+v", snapB.Clash.Nodes)
	}
	if len(snapB.Clash.RuleChunks) != 1 || snapB.Clash.RuleChunks[0].Suffix[0] != "only-in-sub-b.example.com" {
		t.Fatalf("expected ONLY B's rule chunks active, got %+v", snapB.Clash.RuleChunks)
	}

	// Switch back to Subscription A via /api/clash/toggle -> must restore A's 2 nodes, selected node, latency, and rules!
	recSwitch := doReq(http.MethodPost, "/api/clash/toggle", fmt.Sprintf(`{"active_sub_id":%q}`, subAID))
	if recSwitch.Code != http.StatusOK {
		t.Fatalf("switch back to A failed (%d): %s", recSwitch.Code, recSwitch.Body.String())
	}
	snapBackA := store.Snapshot()
	if snapBackA.Clash.ActiveSubID != subAID || len(snapBackA.Clash.Nodes) != 2 {
		t.Fatalf("expected A active with 2 nodes, got active=%s nodes=%+v", snapBackA.Clash.ActiveSubID, snapBackA.Clash.Nodes)
	}
	if snapBackA.Clash.SelectedNodeID != nodeA2ID || snapBackA.Clash.Nodes[1].LatencyMs != 72 {
		t.Fatalf("expected A's SelectedNodeID=%s and LatencyMs=72 preserved, got sel=%s node=%+v",
			nodeA2ID, snapBackA.Clash.SelectedNodeID, snapBackA.Clash.Nodes[1])
	}
	if len(snapBackA.Clash.RuleChunks) != 1 || snapBackA.Clash.RuleChunks[0].Suffix[0] != "only-in-sub-a.example.com" {
		t.Fatalf("expected A's rule chunks restored, got %+v", snapBackA.Clash.RuleChunks)
	}

	// Verify /api/status scrubs inactive subscription Nodes/RuleChunks while preserving NodeCount
	recStatus := doReq(http.MethodGet, "/api/status", "")
	var stObj map[string]any
	_ = json.Unmarshal(recStatus.Body.Bytes(), &stObj)
	subsJSON := stObj["config"].(map[string]any)["clash"].(map[string]any)["subscriptions"].([]any)
	for _, rawSub := range subsJSON {
		sm := rawSub.(map[string]any)
		if sm["nodes"] != nil || sm["rule_chunks"] != nil {
			t.Fatalf("expected /api/status to scrub heavy sub.nodes and sub.rule_chunks, got %+v", sm)
		}
	}

	// Delete currently active Subscription A -> must automatically fallback and activate Subscription B!
	recDelA := doReq(http.MethodDelete, "/api/clash/subscriptions?id="+subAID, "")
	if recDelA.Code != http.StatusOK {
		t.Fatalf("delete A failed (%d): %s", recDelA.Code, recDelA.Body.String())
	}
	snapAfterDel := store.Snapshot()
	if len(snapAfterDel.Clash.Subscriptions) != 1 || snapAfterDel.Clash.ActiveSubID != subBID {
		t.Fatalf("expected automatic fallback to B (%s) after deleting active A, got %+v", subBID, snapAfterDel.Clash)
	}
	if len(snapAfterDel.Clash.Nodes) != 1 || snapAfterDel.Clash.Nodes[0].Name != "SubB-JP-01" {
		t.Fatalf("expected B's node active after fallback, got %+v", snapAfterDel.Clash.Nodes)
	}
}

func TestAutoOptimizeResidentialTransitSelectorAndHysteresis(t *testing.T) {
	// 1. Anti-flap hysteresis assertions (>= 35ms AND >= 15% required to switch away from healthy incumbent)
	if !singbox.ShouldKeepIncumbentTransit("n1", 250, "n2", 225) {
		t.Fatal("expected 25ms (<35ms) diff to keep incumbent n1")
	}
	if !singbox.ShouldKeepIncumbentTransit("n1", 500, "n2", 440) {
		t.Fatal("expected 60ms / 12% (<15%) diff on 500ms incumbent to keep incumbent n1")
	}
	if singbox.ShouldKeepIncumbentTransit("n1", 400, "n2", 280) {
		t.Fatal("expected 120ms / 30% improvement to switch from n1 to n2")
	}
	if singbox.ShouldKeepIncumbentTransit("n1", -1, "n2", 600) {
		t.Fatal("expected timed-out incumbent (-1) to immediately switch to healthy n2")
	}

	// 2. Gateway deduplication & US country ranking + incumbent guarantee
	nodes := []model.ClashNode{
		{ID: "hk1", Name: "🇭🇰 香港高速01", Protocol: "vless", Server: "hk.example.com", Port: 443, LatencyMs: 45},
		{ID: "us-dup1", Name: "🇺🇸 美国高速01|0.1x", Protocol: "vless", Server: "mirror.example.com", Port: 443, LatencyMs: 170},
		{ID: "us-dup2", Name: "🇺🇸 美国高速02|0.1x", Protocol: "vless", Server: "mirror.example.com", Port: 443, LatencyMs: 165},
		{ID: "us-iepl", Name: "🇺🇸 美国洛杉矶专线01", Protocol: "hysteria2", Server: "198.51.100.35", Port: 60000, LatencyMs: 180},
		{ID: "jp-incumbent", Name: "🇯🇵 日本节点", Protocol: "vless", Server: "jp.example.com", Port: 443, LatencyMs: 90},
	}
	resProxy := model.ResidentialProxy{
		ID:                "res-us",
		Name:              "LA Home",
		Protocol:          "socks5",
		Server:            "203.0.113.38",
		Port:              1080,
		LocalPort:         21913,
		TransitMode:       model.TransitModeAuto,
		LastCountry:       "US",
		AutoTransitNodeID: "jp-incumbent",
	}
	cands := singbox.SelectTransitProbeCandidates(resProxy, nodes, 16)
	// us-dup1 & us-dup2 share mirror.example.com:443 -> must deduplicate to 4 unique gateways!
	if len(cands) != 4 {
		t.Fatalf("expected 4 deduplicated gateway candidates, got %d: %+v", len(cands), cands)
	}
	if cands[0].ID != "jp-incumbent" {
		t.Fatalf("expected incumbent jp-incumbent ranked #0 so hysteresis is always evaluated, got %+v", cands[0])
	}
	if cands[1].ID != "us-iepl" {
		t.Fatalf("expected direct US Hysteria2 node ranked ahead of CF mirror & HK, got %+v", cands[1])
	}

	// 3. BuildConfigWithClashAPI generates independent `res-transit-res-us` selector & passes sing-box check
	clashNodesParsed, _, _, _, err := model.ParseClashSubscriptionFull(`
proxies:
  - name: "US-IEPL"
    type: socks5
    server: 127.0.0.1
    port: 10808
`, "sub1")
	if err != nil {
		t.Fatal(err)
	}
	cfg := model.DefaultConfig()
	cfg.Enabled = true
	cfg.TunEnabled = false
	cfg.ResidentialTransitMode = model.TransitModeAuto
	cfg.Proxies = []model.ResidentialProxy{resProxy}
	cfg.Clash.Enabled = true
	cfg.Clash.Nodes = clashNodesParsed

	sbCfg, err := singbox.BuildConfigWithClashAPI(cfg, netenv.EnvironmentSnapshot{PhysicalInterface: "en0"}, false, 21901, 21903, "sec123")
	if err != nil {
		t.Fatalf("BuildConfigWithClashAPI(auto transit) failed: %v", err)
	}
	raw, _ := json.MarshalIndent(sbCfg, "", "  ")
	if !strings.Contains(string(raw), `"res-transit-res-us"`) {
		t.Fatalf("expected res-transit-res-us selector outbound in sing-box config, got:\n%s", string(raw))
	}
	if bin := singbox.FindBinary(""); bin != "" {
		tmp := filepath.Join(t.TempDir(), "sb-auto-transit.json")
		_ = os.WriteFile(tmp, raw, 0o600)
		if out, err := exec.Command(bin, "check", "-c", tmp).CombinedOutput(); err != nil {
			t.Fatalf("sing-box check(auto transit selector) failed: %s (%v)", string(out), err)
		}
	}
}

func TestIDNPunycodeAndChineseHanziDomainDirectFallback(t *testing.T) {
	// 1. RFC 3492 Punycode round-trip vectors across Chinese & European IDNs
	vectors := [][2]string{
		{"新华网.com", "xn--xkrr14bows.com"},
		{"人民网.com", "xn--gmq282eogn.com"},
		{"中国", "xn--fiqs8s"},
		{"公司", "xn--55qx5d"},
		{"网络", "xn--io0a7i"},
		{"中文测试.中国", "xn--fiq228copfr97a.xn--fiqs8s"},
		{"海外中文站.com", "xn--fiqu9xb4jf3hsnr.com"},
		{"münchen.de", "xn--mnchen-3ya.de"},
	}
	for _, tc := range vectors {
		gotASCII := model.DomainToASCII(tc[0])
		if gotASCII != tc[1] {
			t.Fatalf("DomainToASCII(%q) = %q, want %q", tc[0], gotASCII, tc[1])
		}
		gotUni := model.DomainToUnicode(tc[1])
		if gotUni != tc[0] {
			t.Fatalf("DomainToUnicode(%q) = %q, want %q", tc[1], gotUni, tc[0])
		}
	}
	// Fullwidth period & URL extraction
	if got := model.DomainToASCII("https://新华网。com:443/#/home"); got != "xn--xkrr14bows.com" {
		t.Fatalf("expected URL with fullwidth dot to resolve to xn--xkrr14bows.com, got %q", got)
	}

	// 2. Generic Chinese-Hanzi detection (without any hardcoded site list!)
	if !model.ContainsChineseHanzi("新华网.com") || !model.ContainsChineseHanzi("xn--xkrr14bows.com") {
		t.Fatalf("expected ContainsChineseHanzi to detect Chinese Hanzi in both Unicode and Punycode")
	}
	if model.ContainsChineseHanzi("münchen.de") || model.ContainsChineseHanzi("xn--mnchen-3ya.de") || model.ContainsChineseHanzi("google.com") {
		t.Fatalf("expected ContainsChineseHanzi=false for European diacritics and ASCII domains")
	}
	if !model.MatchCNDomain("xn--xkrr14bows.com", model.DefaultCNDomainSuffixes) ||
		!model.MatchCNDomain("sub.xn--gmq282eogn.com", model.DefaultCNDomainSuffixes) ||
		!model.MatchCNDomain("任意中文网站.net", model.DefaultCNDomainSuffixes) {
		t.Fatalf("expected MatchCNDomain to auto-match any Chinese-Hanzi domain at bottom fallback")
	}
	if model.MatchCNDomain("xn--mnchen-3ya.de", model.DefaultCNDomainSuffixes) {
		t.Fatalf("expected MatchCNDomain=false for German IDN münchen.de")
	}

	// 3. User-entered IDN in Bypass Pool emits both Unicode and Punycode & deduplicates cleanly
	customBypass := model.ParseBypassEntries([]string{"https://新华网。com/#/home, xn--xkrr14bows.com"})
	if len(customBypass) != 1 || customBypass[0] != "新华网.com" {
		t.Fatalf("expected Unicode + Punycode duplicate to collapse to [新华网.com], got %+v", customBypass)
	}
	macArgs := model.ExpandMacOSProxyBypassArgs(customBypass)
	hasUni, hasWildUni, hasPuny, hasWildPuny := false, false, false, false
	for _, a := range macArgs {
		switch a {
		case "新华网.com":
			hasUni = true
		case "*.新华网.com":
			hasWildUni = true
		case "xn--xkrr14bows.com":
			hasPuny = true
		case "*.xn--xkrr14bows.com":
			hasWildPuny = true
		}
	}
	if !hasUni || !hasWildUni || !hasPuny || !hasWildPuny {
		t.Fatalf("expected macOS bypass args to include both Unicode and Punycode, got %+v", macArgs)
	}
	bypassDoms, _ := model.SplitBypassDomainsAndCIDRs(customBypass)
	if len(bypassDoms) != 1 || bypassDoms[0] != "xn--xkrr14bows.com" {
		t.Fatalf("expected SplitBypassDomainsAndCIDRs to emit wire Punycode xn--xkrr14bows.com, got %+v", bypassDoms)
	}

	// 4. Custom Clash Rules, Subscription Rules & Series Domains priority over generic Chinese-Hanzi fallback
	cr, err := model.NormalizeClashCustomRule("DOMAIN-SUFFIX", "中文测试。中国", "direct", "")
	if err != nil || cr.Value != "中文测试.中国" {
		t.Fatalf("NormalizeClashCustomRule failed on Chinese domain: cr=%+v err=%v", cr, err)
	}
	wireTestHost := model.DomainToASCII("api.中文测试.中国")
	if !model.MatchCustomDirectHost(wireTestHost, []model.ClashCustomRule{cr}) {
		t.Fatalf("expected MatchCustomDirectHost(%q) to match Chinese custom rule %+v", wireTestHost, cr)
	}

	clashNodesParsed, subChunks, _, _, err := model.ParseClashSubscriptionFull(`
proxies:
  - name: "HK-01"
    type: socks5
    server: 127.0.0.1
    port: 10808
rules:
  - DOMAIN-SUFFIX,smartdns中文站.com,PROXY
`, "sub1")
	if err != nil {
		t.Fatal(err)
	}

	cfg := model.DefaultConfig()
	cfg.Enabled = true
	cfg.TunEnabled = true
	cfg.Proxies = []model.ResidentialProxy{
		{ID: "res-1", Name: "US-Res", Protocol: "socks5", Server: "127.0.0.1", Port: 10809, LocalPort: 21911},
	}
	cfg.Series = []model.Series{
		{ID: "ser-idn", Name: "IDN 系列", ProxyID: "res-1", Enabled: true, Domains: []string{"海外中文站.com"}},
	}
	cfg.Clash.Enabled = true
	cfg.Clash.Nodes = clashNodesParsed
	cfg.Clash.RuleChunks = subChunks
	cfg.Clash.CustomRules = []model.ClashCustomRule{cr}

	domGroups := model.EffectiveDomainRules(cfg)
	if matched, _ := model.MatchDomain(model.DomainToASCII("sub.海外中文站.com"), domGroups); !matched {
		t.Fatalf("expected Series Chinese domain rule to match wire Punycode host")
	}

	sbCfg, err := singbox.BuildConfig(cfg, netenv.EnvironmentSnapshot{PhysicalInterface: "en0"}, true, 21901)
	if err != nil {
		t.Fatalf("BuildConfig with IDN rules failed: %v", err)
	}
	raw, _ := json.MarshalIndent(sbCfg, "", "  ")
	rawStr := string(raw)
	if !strings.Contains(rawStr, `"domain_regex"`) || !strings.Contains(rawStr, `xn--([a-z0-9_]+-)*[b-z0-9]{2}[q-z0-9]`) {
		t.Fatalf("expected sing-box config to contain generic ChineseHanziPunycodeRegex fallback, got:\n%s", rawStr)
	}
	if strings.Contains(rawStr, `"中文测试.中国"`) || strings.Contains(rawStr, `"海外中文站.com"`) || strings.Contains(rawStr, `"smartdns中文站.com"`) {
		t.Fatalf("expected sing-box wire domain matchers to be pure ASCII Punycode, got:\n%s", rawStr)
	}
	if bin := singbox.FindBinary(""); bin != "" {
		tmp := filepath.Join(t.TempDir(), "sb-idn.json")
		_ = os.WriteFile(tmp, raw, 0o600)
		if out, err := exec.Command(bin, "check", "-c", tmp).CombinedOutput(); err != nil {
			t.Fatalf("sing-box check(IDN config) failed: %s (%v)", string(out), err)
		}
	}
}

func TestUnifiedDelayStripsHandshakeOverhead(t *testing.T) {
	// 1. Mock Keep-Alive HTTP 204 target with 25ms per-request round-trip
	httpLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer httpLn.Close()
	httpPort := httpLn.Addr().(*net.TCPAddr).Port

	httpSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			time.Sleep(25 * time.Millisecond)
			w.WriteHeader(http.StatusNoContent)
		}),
	}
	go func() { _ = httpSrv.Serve(httpLn) }()
	defer httpSrv.Close()

	// 2. Mock authenticated SOCKS5 proxy injecting a 240ms cold handshake penalty during CONNECT
	socksLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socksLn.Close()

	go func() {
		for {
			c, aErr := socksLn.Accept()
			if aErr != nil {
				return
			}
			go func(client net.Conn) {
				defer client.Close()
				var greet [3]byte
				if _, err := io.ReadFull(client, greet[:]); err != nil || greet[0] != 0x05 {
					return
				}
				_, _ = client.Write([]byte{0x05, 0x02})
				var ver [2]byte
				if _, err := io.ReadFull(client, ver[:]); err != nil {
					return
				}
				uBuf := make([]byte, ver[1])
				_, _ = io.ReadFull(client, uBuf)
				var pLen [1]byte
				_, _ = io.ReadFull(client, pLen[:])
				pBuf := make([]byte, pLen[0])
				_, _ = io.ReadFull(client, pBuf)
				if string(uBuf) != "cnode-jp05" || string(pBuf) != "sec-probe" {
					_, _ = client.Write([]byte{0x01, 0x01})
					return
				}
				_, _ = client.Write([]byte{0x01, 0x00})

				// Read SOCKS5 CONNECT IPv4 (10 bytes: 5,1,0,1 + 4-byte IP + 2-byte port)
				var req [10]byte
				if _, err := io.ReadFull(client, req[:]); err != nil {
					return
				}
				// Simulate 240ms outer TLS / Reality / WS cold handshake!
				time.Sleep(240 * time.Millisecond)
				up, dErr := net.Dial("tcp4", fmt.Sprintf("127.0.0.1:%d", httpPort))
				if dErr != nil {
					return
				}
				defer up.Close()
				_, _ = client.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 80})

				done := make(chan struct{}, 2)
				go func() { _, _ = io.Copy(up, client); done <- struct{}{} }()
				go func() { _, _ = io.Copy(client, up); done <- struct{}{} }()
				<-done
			}(c)
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Wrong auth must return -1
	if bad := singbox.ProbeUnifiedDelaySOCKS5Target(ctx, socksLn.Addr().String(), "cnode-jp05", "wrong", "127.0.0.1", httpPort, "/generate_204"); bad != -1 {
		t.Fatalf("expected auth failure to return -1, got %d", bad)
	}

	// Valid unified-delay must strip the 240ms cold handshake and return ~25ms (well below 120ms)!
	lat := singbox.ProbeUnifiedDelaySOCKS5Target(ctx, socksLn.Addr().String(), "cnode-jp05", "sec-probe", "127.0.0.1", httpPort, "/generate_204")
	if lat < 15 || lat > 120 {
		t.Fatalf("expected unified-delay ~25ms (stripping 240ms handshake), got %d ms", lat)
	}
}

func TestAutoTransitIntervalSettingsAPI(t *testing.T) {
	store, err := model.NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = store.Update(func(c *model.AppConfig) error {
		dLn, _ := net.Listen("tcp4", "127.0.0.1:0")
		c.DispatcherPort = dLn.Addr().(*net.TCPAddr).Port
		_ = dLn.Close()
		cLn, _ := net.Listen("tcp4", "127.0.0.1:0")
		c.Clash.ListenPort = cLn.Addr().(*net.TCPAddr).Port
		_ = cLn.Close()
		return nil
	})
	srv := daemon.NewServer(store, "", "")
	defer srv.Shutdown()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	doReq := func(method, body string) (int, map[string]any) {
		var rBody io.Reader
		if body != "" {
			rBody = strings.NewReader(body)
		}
		req, _ := http.NewRequest(method, ts.URL+"/api/settings", rBody)
		req.Header.Set("X-MyHomeIP-Token", store.Token())
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}

	code, getRes := doReq(http.MethodGet, "")
	if code != 200 || int(getRes["auto_transit_interval_min"].(float64)) != 10 {
		t.Fatalf("expected default auto_transit_interval_min=10, got code=%d body=%+v", code, getRes)
	}

	code, postRes := doReq(http.MethodPost, `{"auto_transit_interval_min":15}`)
	if code != 200 || int(postRes["auto_transit_interval_min"].(float64)) != 15 {
		t.Fatalf("expected updated auto_transit_interval_min=15, got code=%d body=%+v", code, postRes)
	}

	if badCode, _ := doReq(http.MethodPost, `{"auto_transit_interval_min":0}`); badCode != 400 {
		t.Fatalf("expected 400 for interval=0, got %d", badCode)
	}
	if badCode, _ := doReq(http.MethodPost, `{"auto_transit_interval_min":999}`); badCode != 400 {
		t.Fatalf("expected 400 for interval=999, got %d", badCode)
	}
}

func TestWindowsCrossPlatformSupport(t *testing.T) {
	// 1. Windows ProxyOverride conversion (CIDRs + Punycode IDN + <local>)
	override := netenv.FormatWindowsProxyOverride([]string{
		"127.0.0.1",
		"localhost",
		"*.local",
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"corp.internal",
		"*.corp.internal",
	})
	for _, want := range []string{"10.*", "172.16.*", "172.31.*", "192.168.*", "corp.internal", "*.corp.internal", "<local>"} {
		if !strings.Contains(override, want) {
			t.Fatalf("FormatWindowsProxyOverride missing %q in %q", want, override)
		}
	}

	// 2. Windows .exe path extraction & install directory child-helper grouping
	exeIcon, dispName := procmap.ExtractOuterAppBundle(`C:\Users\demo\AppData\Local\Programs\Cursor\Cursor.exe`)
	if dispName != "Cursor" || !strings.HasSuffix(exeIcon, "Cursor.exe") {
		t.Fatalf("unexpected ExtractOuterAppBundle for Windows exe: icon=%q name=%q", exeIcon, dispName)
	}
	installDir := procmap.WindowsAppInstallDir(`C:\Users\demo\AppData\Local\Programs\Antigravity\Antigravity.exe`)
	if installDir != `c:\users\demo\appdata\local\programs\antigravity\` {
		t.Fatalf("unexpected WindowsAppInstallDir: %q", installDir)
	}
	// Shared system / Microsoft Store alias folder must NEVER match as an app install root
	if sysDir := procmap.WindowsAppInstallDir(`C:\Windows\System32\curl.exe`); sysDir != "" {
		t.Fatalf("expected empty install dir for System32 binary, got %q", sysDir)
	}
	if storeAliasDir := procmap.WindowsAppInstallDir(`C:\Users\demo\AppData\Local\Microsoft\WindowsApps\ChatGPT.exe`); storeAliasDir != "" {
		t.Fatalf("expected empty install dir for shared WindowsApps alias dir, got %q", storeAliasDir)
	}
	if studioDir := procmap.WindowsAppInstallDir(`D:\Program Files\Android\Android Studio\bin\studio64.exe`); studioDir != `d:\program files\android\android studio\` {
		t.Fatalf("expected Android Studio outer dir from \\bin\\studio64.exe, got %q", studioDir)
	}
}

func TestAutoStartSettingsLifecycle(t *testing.T) {
	fakeHome := t.TempDir()
	store, err := model.NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = store.Update(func(c *model.AppConfig) error {
		dLn, _ := net.Listen("tcp4", "127.0.0.1:0")
		c.DispatcherPort = dLn.Addr().(*net.TCPAddr).Port
		_ = dLn.Close()
		cLn, _ := net.Listen("tcp4", "127.0.0.1:0")
		c.Clash.ListenPort = cLn.Addr().(*net.TCPAddr).Port
		_ = cLn.Close()
		return nil
	})

	srv := daemon.NewServer(store, "", fakeHome)
	defer srv.Shutdown()
	srv.Updater().ConfigureForTest("http://127.0.0.1:1", "/Applications/MyHomeIP.app")
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	callJSON := func(method, path, body string) (int, map[string]any) {
		var rdr io.Reader
		if body != "" {
			rdr = strings.NewReader(body)
		}
		req, _ := http.NewRequest(method, ts.URL+path, rdr)
		req.Header.Set("X-MyHomeIP-Token", store.Token())
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}

	// 1. Default off
	code, st0 := callJSON(http.MethodGet, "/api/status", "")
	if code != 200 || st0["auto_start"] != false {
		t.Fatalf("expected initial auto_start=false, got code=%d auto_start=%v", code, st0["auto_start"])
	}

	// 2. Enable auto_start
	code, postOn := callJSON(http.MethodPost, "/api/settings", `{"auto_start":true}`)
	if code != 200 || postOn["auto_start"] != true {
		t.Fatalf("expected auto_start=true after POST, got code=%d body=%+v", code, postOn)
	}
	if runtime.GOOS == "darwin" {
		plistPath := filepath.Join(fakeHome, "Library", "LaunchAgents", "local.myhomeip.app.plist")
		b, rErr := os.ReadFile(plistPath)
		if rErr != nil {
			t.Fatalf("expected LaunchAgent plist at %s: %v", plistPath, rErr)
		}
		txt := string(b)
		if !strings.Contains(txt, "local.myhomeip.app") || !strings.Contains(txt, "--silent") {
			t.Fatalf("unexpected LaunchAgent plist content: %s", txt)
		}
	}

	// 3. Disable auto_start
	code, postOff := callJSON(http.MethodPost, "/api/settings", `{"auto_start":false}`)
	if code != 200 || postOff["auto_start"] != false {
		t.Fatalf("expected auto_start=false after disable, got code=%d body=%+v", code, postOff)
	}
	if runtime.GOOS == "darwin" {
		plistPath := filepath.Join(fakeHome, "Library", "LaunchAgents", "local.myhomeip.app.plist")
		if _, sErr := os.Stat(plistPath); !os.IsNotExist(sErr) {
			t.Fatalf("expected LaunchAgent plist removed, stat err=%v", sErr)
		}
	}
}

func TestParseWindowsLnkTarget(t *testing.T) {
	// Construct a spec-compliant MS-SHLLINK (.lnk) buffer with Unicode LinkInfo pointing to D:\Apps\Antigravity\Antigravity.exe
	buf := make([]byte, 76)
	buf[0] = 0x4C // HeaderSize = 76
	// CLSID prefix 00021401-...
	buf[4], buf[5], buf[6], buf[7] = 0x01, 0x14, 0x02, 0x00
	buf[20] = 0x02 // LinkFlags = HasLinkInfo (0x02)

	targetASCII := "D:\\Apps\\Antigravity\\Antigravity.exe\x00"
	var targetUTF16 []byte
	for _, r := range "D:\\Apps\\Antigravity\\Antigravity.exe" {
		targetUTF16 = append(targetUTF16, byte(r), byte(r>>8))
	}
	targetUTF16 = append(targetUTF16, 0, 0)

	hdrSize := 0x24
	aBaseOff := hdrSize
	aSufOff := aBaseOff + len(targetASCII)
	uBaseOff := aSufOff + 1
	uSufOff := uBaseOff + len(targetUTF16)
	infoSize := uSufOff + 2

	info := make([]byte, infoSize)
	info[0], info[1] = byte(infoSize), byte(infoSize>>8)
	info[4] = byte(hdrSize)
	info[8] = 0x01 // VolumeIDAndLocalBasePath
	info[16] = byte(aBaseOff)
	info[24] = byte(aSufOff)
	info[28] = byte(uBaseOff)
	info[32] = byte(uSufOff)
	copy(info[aBaseOff:], []byte(targetASCII))
	copy(info[uBaseOff:], targetUTF16)

	lnkBytes := append(buf, info...)
	got := netenv.ParseWindowsLnkTarget(lnkBytes)
	if got != `D:\Apps\Antigravity\Antigravity.exe` {
		t.Fatalf("expected parsed .lnk target D:\\Apps\\Antigravity\\Antigravity.exe, got %q", got)
	}
}

func TestOrphanPortConflictAutoRemapAndMonitorTelemetry(t *testing.T) {
	bin := singbox.FindBinary("")
	if bin == "" {
		t.Skip("sing-box binary not found")
	}

	// Simulate an orphaned sing-box process holding Clash.ListenPort, Residential LocalPort, and default clash_api port (21903)
	// returning HTTP 401 Unauthorized for new Bearer tokens.
	orphanClashLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer orphanClashLn.Close()
	occupiedClashPort := orphanClashLn.Addr().(*net.TCPAddr).Port

	orphanResLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer orphanResLn.Close()
	occupiedResPort := orphanResLn.Addr().(*net.TCPAddr).Port

	// Also occupy 21903 with a fake HTTP 401 listener if 21903 is currently free on the test host
	if orphanAPILn, aErr := net.Listen("tcp4", "127.0.0.1:21903"); aErr == nil {
		srv401 := &http.Server{
			Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
			}),
		}
		go srv401.Serve(orphanAPILn)
		defer srv401.Close()
		defer orphanAPILn.Close()
	}

	dispLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dispPort := dispLn.Addr().(*net.TCPAddr).Port
	_ = dispLn.Close()

	store, err := model.NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	_, err = store.Update(func(c *model.AppConfig) error {
		c.Enabled = true
		c.TunEnabled = false
		c.DispatcherPort = dispPort
		c.Proxies = []model.ResidentialProxy{
			{
				ID:        "res-1",
				Name:      "US Test Res",
				Protocol:  "socks5",
				Server:    "203.0.113.42",
				Port:      10800,
				LocalPort: occupiedResPort,
			},
		}
		c.Series = []model.Series{
			{
				ID:      "ser-google",
				Name:    "Google 系列",
				ProxyID: "res-1",
				Enabled: true,
				Domains: []string{"google.com"},
			},
		}
		c.Clash.Enabled = true
		c.Clash.SetSystemProxy = false
		c.Clash.ListenPort = occupiedClashPort
		c.Clash.Nodes = []model.ClashNode{
			{
				ID:       "node-1",
				Name:     "US Relay",
				Protocol: "socks5",
				Server:   "203.0.113.55",
				Port:     10801,
			},
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	srv := daemon.NewServer(store, bin, t.TempDir())
	defer srv.Shutdown()

	if err := srv.Reconcile(); err != nil {
		t.Fatalf("expected Reconcile to auto-remap occupied ports and succeed, got error: %v", err)
	}

	afterCfg := store.Snapshot()
	if afterCfg.Clash.ListenPort == occupiedClashPort {
		t.Fatalf("expected Clash.ListenPort to remap away from occupied %d", occupiedClashPort)
	}
	if afterCfg.Proxies[0].LocalPort == occupiedResPort {
		t.Fatalf("expected Proxies[0].LocalPort to remap away from occupied %d", occupiedResPort)
	}

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/monitor", nil)
	req.Header.Set("X-MyHomeIP-Token", store.Token())
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 from /api/monitor, got %d", resp.StatusCode)
	}
	var mon struct {
		MemoryBytes int64 `json:"memory_bytes"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&mon); err != nil {
		t.Fatal(err)
	}
	if mon.MemoryBytes <= 0 {
		t.Fatalf("expected live sing-box memory_bytes > 0 from /api/monitor after port conflict recovery, got %d", mon.MemoryBytes)
	}
}

func TestCrossPlatformPortAndProcessPathNormalization(t *testing.T) {
	// 1. Verify Win32 MIB_TCPROW network-byte-order DWORD -> host uint16 port conversion (high-byte shift regression test)
	portCases := []uint16{80, 443, 21900, 21913, 54321, 65535}
	for _, want := range portCases {
		// On little-endian x86_64/arm64, network-byte-order u_short in DWORD places high byte in bits 0..7 and low byte in bits 8..15.
		rawLE := uint32(want>>8) | (uint32(want&0xFF) << 8)
		if got := procmap.NtohsPort(rawLE); got != want {
			t.Fatalf("NtohsPort(0x%04x) = %d, want %d", rawLE, got, want)
		}
		// Upper 16 bits in Win32 dwLocalPort must be ignored if non-zero
		if gotDirty := procmap.NtohsPort(rawLE | 0xCAFE0000); gotDirty != want {
			t.Fatalf("NtohsPort(dirty 0x%08x) = %d, want %d", rawLE|0xCAFE0000, gotDirty, want)
		}
	}

	// 2. Verify IsInternalEngineProcess & BaseName across Windows and macOS paths
	internalPaths := []string{
		`C:\Users\demo\AppData\Local\Programs\MyHomeIP\myhomeipd.exe`,
		`D:\MyHomeIP\SING-BOX.EXE`,
		`myhomeipd.exe`,
		`sing-box.exe`,
		`/Applications/MyHomeIP.app/Contents/MacOS/myhomeipd`,
		`/Applications/MyHomeIP.app/Contents/MacOS/sing-box`,
		`myhomeipd`,
		`sing-box`,
	}
	for _, p := range internalPaths {
		if !procmap.IsInternalEngineProcess(p) {
			t.Fatalf("expected IsInternalEngineProcess(%q) == true", p)
		}
	}
	externalPaths := []string{
		`C:\Program Files\Google\Chrome\Application\chrome.exe`,
		`C:\Program Files\MyHomeIP\MyHomeIP.exe`,
		`/Applications/Google Chrome.app/Contents/MacOS/Google Chrome`,
		`chrome`,
	}
	for _, p := range externalPaths {
		if procmap.IsInternalEngineProcess(p) {
			t.Fatalf("expected IsInternalEngineProcess(%q) == false", p)
		}
	}
	if got := procmap.BaseName(`C:\Program Files\Google\Chrome\Application\chrome.exe`); got != "chrome.exe" {
		t.Fatalf("unexpected BaseName for Windows path: %q", got)
	}

	// 3. Verify PROCESS-NAME custom rule normalization with Windows backslash paths and macOS .app paths
	winProcRule, err := model.NormalizeClashCustomRule("PROCESS-NAME", `C:\Program Files\Google\Chrome\Application\chrome.exe`, "direct", "")
	if err != nil || winProcRule.Value != "chrome.exe" {
		t.Fatalf("expected Windows path PROCESS-NAME normalized to chrome.exe, got %+v err=%v", winProcRule, err)
	}
	macAppRule, err := model.NormalizeClashCustomRule("PROCESS-NAME", `/Applications/Slack.app/`, "proxy", "")
	if err != nil || macAppRule.Value != "Slack" {
		t.Fatalf("expected macOS .app PROCESS-NAME normalized to Slack, got %+v err=%v", macAppRule, err)
	}

	// 4. Verify Windows case-insensitive & mixed-slash AppPath deduplication in EffectiveAppRules
	cfg := model.DefaultConfig()
	cfg.Enabled = true
	cfg.Series = []model.Series{
		{
			ID:      "ser-1",
			Name:    "Chrome Series",
			ProxyID: "res-1",
			Enabled: true,
			Apps: []model.SeriesApp{
				{AppPath: `C:/Program Files/Google/Chrome/Application/chrome.exe`},
				{AppPath: `c:\program files\google\chrome\application\chrome.exe`},
			},
		},
	}
	eff := model.EffectiveAppRules(cfg)
	if len(eff) != 1 {
		t.Fatalf("expected duplicate mixed-case/slash Windows AppPath to deduplicate to 1 rule, got %+v", eff)
	}
	if eff[0].AppPath != `C:\Program Files\Google\Chrome\Application\chrome.exe` {
		t.Fatalf("unexpected cleaned Windows AppPath: %q", eff[0].AppPath)
	}
	if gotName := model.CrossPlatformAppName(eff[0].AppPath); gotName != "chrome" {
		t.Fatalf("expected CrossPlatformAppName='chrome', got %q", gotName)
	}
}

func TestHealthWarningsAndOutboundErrorDetection(t *testing.T) {
	// 1. Verify ParseSingBoxOutboundErrorLine catches real upstream errors (including ANSI-colored sing-box logs) and filters benign noise
	evReset, ok := singbox.ParseSingBoxOutboundErrorLine(
		"+0800 2026-12-07 17:07:12 \x1b[31mERROR\x1b[0m [\x1b[38;5;42m102938\x1b[0m 1.24s] connection: open connection to gemini.google.com:443 using outbound/socks[out-res-demo1]: read tcp 127.0.0.1:55100->203.0.113.42:10805: read: connection reset by peer",
	)
	if !ok || evReset.OutboundTag != "out-res-demo1" || !strings.Contains(evReset.Summary, "拦截") {
		t.Fatalf("expected ANSI-colored out-res-demo1 reset error parsed cleanly, got ok=%v ev=%+v", ok, evReset)
	}

	evAuth, ok := singbox.ParseSingBoxOutboundErrorLine(
		`+0800 2026-12-07 17:07:13 ERROR [102939 320ms] connection: open connection to api.openai.com:443 using outbound/http[out-res-demo2]: unexpected status: 407 Proxy Authentication Required`,
	)
	if !ok || evAuth.OutboundTag != "out-res-demo2" || !strings.Contains(evAuth.Summary, "认证") {
		t.Fatalf("expected 407 auth error parsed cleanly, got ok=%v ev=%+v", ok, evAuth)
	}

	for _, benign := range []string{
		`+0800 2026-12-07 17:07:14 ERROR [102940 8.1s] connection: open connection to www.google.com:443 using outbound/hysteria2[cnode-1]: Application error 0x0 (local)`,
		`+0800 2026-12-07 17:07:15 ERROR [102941 200ms] connection: open connection to example.cn:443 using outbound/direct[direct-nic]: i/o timeout`,
		`+0800 2026-12-07 17:07:16 ERROR [102942 15ms] connection: open connection to fonts.gstatic.com:443 using outbound/socks[out-res-demo1]: context canceled`,
	} {
		if gotEv, gotOK := singbox.ParseSingBoxOutboundErrorLine(benign); gotOK {
			t.Fatalf("expected benign log line to be ignored, got %+v for %q", gotEv, benign)
		}
	}

	// 2. Verify incremental PollOutboundErrors reads newly appended log lines once and handles truncation
	logDir := t.TempDir()
	mgr := singbox.NewManager("", logDir, false)
	logPath := filepath.Join(logDir, "sing-box.log")
	line1 := "+0800 2026-12-07 17:08:01 ERROR [1 500ms] connection: open connection to gemini.google.com:443 using outbound/socks[out-res-demo1]: EOF\n"
	if err := os.WriteFile(logPath, []byte(line1), 0o600); err != nil {
		t.Fatal(err)
	}
	batch1 := mgr.PollOutboundErrors()
	if len(batch1) != 1 || batch1[0].OutboundTag != "out-res-demo1" {
		t.Fatalf("expected 1 event in batch1, got %+v", batch1)
	}
	if batchEmpty := mgr.PollOutboundErrors(); len(batchEmpty) != 0 {
		t.Fatalf("expected 0 events when no new lines appended, got %+v", batchEmpty)
	}
	line2 := "+0800 2026-12-07 17:08:03 ERROR [2 3.0s] connection: open connection to github.com:443 using outbound/vless[cnode-jp]: i/o timeout\n"
	f, err := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString(line2)
	_ = f.Close()
	batch2 := mgr.PollOutboundErrors()
	if len(batch2) != 1 || batch2[0].OutboundTag != "cnode-jp" {
		t.Fatalf("expected 1 incremental event in batch2, got %+v", batch2)
	}

	// 3. Verify PickInitialResidentialTransitTag avoids port-blocking BGP relay nodes on startup
	nodes := []model.ClashNode{
		{ID: "jp-bgp", Name: "JP Relay 01 | BGP", Protocol: "vless", Server: "198.51.100.11", Port: 443, LatencyMs: 42},
		{ID: "us-direct", Name: "US Direct 01 | Streaming", Protocol: "vless", Server: "198.51.100.12", Port: 443, LatencyMs: 145},
	}
	tagByID := map[string]string{
		"jp-bgp":    "cnode-jp-bgp",
		"us-direct": "cnode-us-direct",
	}
	resProxy := model.ResidentialProxy{
		ID:          "res-1",
		Name:        "US Residential",
		Server:      "203.0.113.42",
		Port:        10805,
		TransitMode: model.TransitModeAuto,
		LastCountry: "US",
	}
	if gotTag := singbox.PickInitialResidentialTransitTag(resProxy, nodes, tagByID); gotTag != "cnode-us-direct" {
		t.Fatalf("expected PickInitialResidentialTransitTag to avoid BGP node and pick cnode-us-direct, got %q", gotTag)
	}

	// 4. Verify /api/status surfaces actionable health_warnings when residential node has an error in clash-follow mode
	bin := singbox.FindBinary("")
	if bin == "" {
		t.Skip("sing-box binary not found")
	}
	dispLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dispPort := dispLn.Addr().(*net.TCPAddr).Port
	_ = dispLn.Close()

	store, err := model.NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	_, err = store.Update(func(c *model.AppConfig) error {
		c.Enabled = true
		c.ResidentialTransitMode = model.TransitModeClash
		c.DispatcherPort = dispPort
		c.Proxies = []model.ResidentialProxy{
			{
				ID:          "res-1",
				Name:        "203.0.113.42:10805",
				Protocol:    "socks5",
				Server:      "203.0.113.42",
				Port:        10805,
				LocalPort:   21941,
				TransitMode: model.TransitModeClash,
				LastExitIP:  "203.0.113.42",
				LastCountry: "US",
				LastError:   "连接被重置或前置拦截了目标端口",
			},
		}
		c.Series = []model.Series{
			{
				ID:      "ser-gemini",
				Name:    "Google / Gemini 系列",
				ProxyID: "res-1",
				Enabled: true,
				Domains: []string{"gemini.google.com"},
			},
		}
		c.Clash.Enabled = true
		c.Clash.SetSystemProxy = false
		c.Clash.ListenPort = 21940
		c.Clash.Nodes = []model.ClashNode{
			{
				ID:       "node-bgp",
				Name:     "JP BGP Relay",
				Protocol: "socks5",
				Server:   "198.51.100.10",
				Port:     10801,
			},
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	srv := daemon.NewServer(store, bin, t.TempDir())
	defer srv.Shutdown()
	if err := srv.Reconcile(); err != nil {
		t.Fatalf("Reconcile failed: %v", err)
	}

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/status", nil)
	req.Header.Set("X-MyHomeIP-Token", store.Token())
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 from /api/status, got %d", resp.StatusCode)
	}
	var statusPayload struct {
		HealthWarnings []struct {
			ID      string `json:"id"`
			Level   string `json:"level"`
			Scope   string `json:"scope"`
			ProxyID string `json:"proxy_id"`
			Message string `json:"message"`
			Action  string `json:"action"`
		} `json:"health_warnings"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&statusPayload); err != nil {
		t.Fatal(err)
	}
	foundResWarn := false
	for _, w := range statusPayload.HealthWarnings {
		if w.Scope == "residential" && w.ProxyID == "res-1" && w.Action == "switch_auto_transit" {
			foundResWarn = true
			break
		}
	}
	if !foundResWarn {
		t.Fatalf("expected residential switch_auto_transit warning in /api/status, got %+v", statusPayload.HealthWarnings)
	}
}

func TestWindowsOrphanSingBoxMatcherAndTUNSubnetAnd503Error(t *testing.T) {
	installDir := `C:\Users\demo\AppData\Local\Programs\MyHomeIP`

	matchCases := []struct {
		cand string
		dir  string
		want bool
	}{
		{`C:\Users\demo\AppData\Local\Programs\MyHomeIP\sing-box.exe`, installDir, true},
		{`c:/users/demo/appdata/local/programs/myhomeip/SING-BOX.EXE`, installDir, true},
		{`C:\Users\demo\AppData\Local\Programs\MyHomeIP\sing-box.exe.old`, installDir, true},
		{`C:\Users\demo\AppData\Local\Programs\MyHomeIP\sing-box.exe.old.179664`, installDir, true},
		{`D:\Tools\sing-box\sing-box.exe`, installDir, false},
		{`C:\Users\demo\AppData\Local\Programs\MyHomeIP\MyHomeIP.exe.old`, installDir, false},
		{`C:\Users\demo\AppData\Local\Programs\MyHomeIP\sub\sing-box.exe`, installDir, false},
	}
	for _, tc := range matchCases {
		if got := singbox.IsSameDirSingBoxExecutable(tc.cand, tc.dir); got != tc.want {
			t.Fatalf("IsSameDirSingBoxExecutable(%q, %q) = %v, want %v", tc.cand, tc.dir, got, tc.want)
		}
	}

	if sub := singbox.SelectCleanTUNSubnet("", false, func(ip string) bool { return false }); sub != "198.51.100.1/30" {
		t.Fatalf("expected primary subnet 198.51.100.1/30 when free, got %q", sub)
	}
	if sub := singbox.SelectCleanTUNSubnet("", false, func(ip string) bool { return ip == "198.51.100.1" }); sub != "198.51.100.5/30" {
		t.Fatalf("expected fallback subnet 198.51.100.5/30 when 198.51.100.1 is occupied, got %q", sub)
	}
	if sub := singbox.SelectCleanTUNSubnet("198.51.100.9/30", true, func(ip string) bool { return false }); sub != "198.51.100.9/30" {
		t.Fatalf("expected active subnet preserved when alive=true, got %q", sub)
	}

	cfg := model.DefaultConfig()
	cfg.Enabled = true
	cfg.TunEnabled = true
	cfg.Clash.Enabled = true
	cfg.Clash.ListenPort = 21940
	cfg.Clash.Nodes = []model.ClashNode{
		{
			ID:       "node-us-01",
			Name:     "US Relay 01",
			Protocol: "socks5",
			Server:   "198.51.100.20",
			Port:     10801,
			URI:      "socks5://198.51.100.20:10801",
		},
	}
	rawCfg, err := singbox.BuildConfigWithOptions(cfg, netenv.EnvironmentSnapshot{PhysicalInterface: "en0"}, true, 21901, 0, "", "MyHomeIP|198.51.100.5/30")
	if err != nil {
		t.Fatalf("BuildConfigWithOptions failed: %v", err)
	}
	inbounds, _ := rawCfg["inbounds"].([]map[string]any)
	foundTUN := false
	for _, ib := range inbounds {
		if ib["tag"] == "tun-myhomeip" {
			foundTUN = true
			if ib["interface_name"] != "MyHomeIP" {
				t.Fatalf("expected interface_name=MyHomeIP, got %v", ib["interface_name"])
			}
			addrs, _ := ib["address"].([]string)
			if len(addrs) != 1 || addrs[0] != "198.51.100.5/30" {
				t.Fatalf("expected address=[198.51.100.5/30], got %v", ib["address"])
			}
		}
	}
	if !foundTUN {
		t.Fatalf("expected tun-myhomeip inbound in generated config")
	}

	ev503, ok := singbox.ParseSingBoxOutboundErrorLine("+0800 2026-12-07 17:08:10 \x1b[31mERROR\x1b[0m [42 120ms] connection: open connection to www.gstatic.com:443 using outbound/trojan[cnode-demo01]: unexpected HTTP response status: 503")
	if !ok || ev503.OutboundTag != "cnode-demo01" {
		t.Fatalf("expected ok=true tag=cnode-demo01, got ok=%v ev=%+v", ok, ev503)
	}
	if ev503.Summary != "节点网关返回 HTTP 502/503 异常，当前节点不可用" {
		t.Fatalf("unexpected 503 summary: %q", ev503.Summary)
	}
}

func TestSingBoxStartupTimeoutAndTUNHonestSwitchState(t *testing.T) {
	if got := singbox.SingBoxStartupTimeout("windows", true); got != 22*time.Second {
		t.Fatalf("expected Windows TUN startup timeout 22s, got %v", got)
	}
	if got := singbox.SingBoxStartupTimeout("darwin", true); got != 6*time.Second {
		t.Fatalf("expected macOS TUN startup timeout 6s, got %v", got)
	}
	if got := singbox.SingBoxStartupTimeout("windows", false); got != 4*time.Second {
		t.Fatalf("expected non-TUN startup timeout 4s, got %v", got)
	}

	rootCause := errors.New("wintun driver blocked")
	wrapped := error(&singbox.TUNStartError{Err: rootCause})
	var tunErr *singbox.TUNStartError
	if !errors.As(wrapped, &tunErr) || !errors.Is(wrapped, rootCause) {
		t.Fatalf("expected TUNStartError to satisfy errors.As and errors.Is")
	}

	// Verify cfg.TunEnabled == false strictly disables TUN inbound even if OtherProxyTUN is detected
	cfg := model.DefaultConfig()
	cfg.Enabled = true
	cfg.TunEnabled = false
	cfg.Proxies = []model.ResidentialProxy{
		{ID: "res-1", Name: "Res 01", Protocol: "socks5", Server: "203.0.113.10", Port: 10801, LocalPort: 21950},
	}
	cfg.Series = []model.Series{
		{ID: "ser-1", Name: "Demo Series", ProxyID: "res-1", Enabled: true, Domains: []string{"example.com"}},
	}
	rawCfg, err := singbox.BuildConfigWithOptions(
		cfg,
		netenv.EnvironmentSnapshot{PhysicalInterface: "en0", OtherProxyTUN: "Meta"},
		true,
		21901,
		0,
		"",
		"MyHomeIP",
	)
	if err != nil {
		t.Fatalf("BuildConfigWithOptions failed: %v", err)
	}
	inbounds, _ := rawCfg["inbounds"].([]map[string]any)
	for _, ib := range inbounds {
		if ib["type"] == "tun" {
			t.Fatalf("expected no tun inbound when cfg.TunEnabled is false, got %+v", ib)
		}
	}
}

func TestSameDirDaemonMatcherAndAsyncBootPingReadiness(t *testing.T) {
	installDir := `C:\Users\demo\AppData\Local\Programs\MyHomeIP`
	cases := []struct {
		cand string
		dir  string
		want bool
	}{
		{`C:\Users\demo\AppData\Local\Programs\MyHomeIP\myhomeipd.exe`, installDir, true},
		{`c:/users/demo/appdata/local/programs/myhomeip/MYHOMEIPD.EXE`, installDir, true},
		{`C:\Users\demo\AppData\Local\Programs\MyHomeIP\myhomeipd.exe.old`, installDir, true},
		{`C:\Users\demo\AppData\Local\Programs\MyHomeIP\myhomeipd.exe.old.9988`, installDir, true},
		{`C:\Users\demo\AppData\Local\Programs\MyHomeIP\MyHomeIP.exe`, installDir, false},
		{`C:\Users\demo\AppData\Local\Programs\MyHomeIP\sing-box.exe`, installDir, false},
		{`D:\Other\MyHomeIP\myhomeipd.exe`, installDir, false},
	}
	for _, tc := range cases {
		if got := singbox.IsSameDirDaemonExecutable(tc.cand, tc.dir); got != tc.want {
			t.Fatalf("IsSameDirDaemonExecutable(%q, %q) = %v, want %v", tc.cand, tc.dir, got, tc.want)
		}
	}

	// Verify PrepareAsyncBoot allows /api/ping to respond immediately BEFORE StartBackgroundWatcher runs,
	// while /api/status blocks cleanly until initial Reconcile finishes.
	store, err := model.NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	srv := daemon.NewServer(store, "", t.TempDir())
	defer srv.Shutdown()
	srv.PrepareAsyncBoot()

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. /api/ping must respond immediately even before StartBackgroundWatcher is called
	pingResp, err := http.Get(ts.URL + "/api/ping")
	if err != nil {
		t.Fatalf("/api/ping failed during async boot: %v", err)
	}
	_ = pingResp.Body.Close()
	if pingResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 from /api/ping during async boot, got %d", pingResp.StatusCode)
	}

	// 2. /api/status waits until StartBackgroundWatcher completes initial Reconcile
	statusDone := make(chan int, 1)
	go func() {
		req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/status", nil)
		req.Header.Set("X-MyHomeIP-Token", store.Token())
		resp, sErr := http.DefaultClient.Do(req)
		if sErr != nil {
			statusDone <- -1
			return
		}
		defer resp.Body.Close()
		statusDone <- resp.StatusCode
	}()

	select {
	case code := <-statusDone:
		t.Fatalf("expected /api/status to wait for initial Reconcile, but returned early with %d", code)
	case <-time.After(80 * time.Millisecond):
	}

	if err := srv.StartBackgroundWatcher(); err != nil {
		t.Fatalf("StartBackgroundWatcher failed: %v", err)
	}
	select {
	case code := <-statusDone:
		if code != http.StatusOK {
			t.Fatalf("expected /api/status 200 after StartBackgroundWatcher, got %d", code)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("/api/status did not unblock after StartBackgroundWatcher completed")
	}
}

func TestWinTunSelfHealingGUIDMatcherAndCandidateRotation(t *testing.T) {
	// 1. Verify ComputeSingTunWindowsGUID matches little-endian windows.GUID layout of md5("wintun"+name)
	guid0 := singbox.ComputeSingTunWindowsGUID("MyHomeIP")
	guid1 := singbox.ComputeSingTunWindowsGUID("MyHomeIP-Tun1")
	if len(guid0) != 38 || guid0[0] != '{' || guid0[37] != '}' {
		t.Fatalf("expected braced 38-char GUID, got %q", guid0)
	}
	if guid0 == guid1 {
		t.Fatalf("expected distinct WinTun GUIDs across rotated candidate names, both were %q", guid0)
	}
	rawSum := md5.Sum([]byte("wintunMyHomeIP"))
	wantPrefix := fmt.Sprintf("{%08x-%04x-%04x-",
		binary.LittleEndian.Uint32(rawSum[0:4]),
		binary.LittleEndian.Uint16(rawSum[4:6]),
		binary.LittleEndian.Uint16(rawSum[6:8]),
	)
	if !strings.HasPrefix(guid0, wantPrefix) {
		t.Fatalf("expected little-endian GUID prefix %q, got %q", wantPrefix, guid0)
	}

	// 2. Verify IsMyHomeIPWinTunDevice matches ONLY MyHomeIP* WinTun nodes (including unnamed ghost SWD\WINTUN nodes)
	// and strictly rejects physical NICs and third-party VPN/proxy adapters.
	metaGUID := singbox.ComputeSingTunWindowsGUID("Meta")
	tailscaleGUID := singbox.ComputeSingTunWindowsGUID("Tailscale")
	devCases := []struct {
		name         string
		instanceID   string
		hardwareID   string
		friendlyName string
		deviceDesc   string
		want         bool
	}{
		{
			name:         "named MyHomeIP WinTun node",
			instanceID:   `SWD\WINTUN\` + strings.ToUpper(guid0),
			hardwareID:   "Wintun",
			friendlyName: "MyHomeIP",
			deviceDesc:   "Wintun Userspace Tunnel",
			want:         true,
		},
		{
			name:         "half-created unnamed ghost MyHomeIP SWD\\WINTUN node",
			instanceID:   `SWD\WINTUN\` + strings.ToUpper(guid0),
			hardwareID:   "Wintun",
			friendlyName: "",
			deviceDesc:   "Wintun Userspace Tunnel",
			want:         true,
		},
		{
			name:         "rotated MyHomeIP-Tun1 ghost node with generic desc",
			instanceID:   `SWD\WINTUN\` + guid1,
			hardwareID:   "",
			friendlyName: "Wintun Userspace Tunnel #2",
			deviceDesc:   "Wintun Userspace Tunnel",
			want:         true,
		},
		{
			name:         "Clash Meta sing-tun adapter must NOT be touched",
			instanceID:   `SWD\WINTUN\` + metaGUID,
			hardwareID:   "Wintun",
			friendlyName: "Meta",
			deviceDesc:   "Wintun Userspace Tunnel",
			want:         false,
		},
		{
			name:         "unnamed Clash Meta ghost node must NOT be touched",
			instanceID:   `SWD\WINTUN\` + metaGUID,
			hardwareID:   "Wintun",
			friendlyName: "",
			deviceDesc:   "Wintun Userspace Tunnel",
			want:         false,
		},
		{
			name:         "Tailscale WinTun adapter must NOT be touched",
			instanceID:   `SWD\WINTUN\` + tailscaleGUID,
			hardwareID:   "Wintun",
			friendlyName: "Tailscale",
			deviceDesc:   "Wintun Userspace Tunnel",
			want:         false,
		},
		{
			name:         "Physical Intel Wi-Fi NIC must NOT be touched",
			instanceID:   `PCI\VEN_8086&DEV_2725&SUBSYS_00248086\4&1A2B3C4D&0&00E0`,
			hardwareID:   `PCI\VEN_8086&DEV_2725`,
			friendlyName: "Wi-Fi",
			deviceDesc:   "Intel(R) Wi-Fi 6E AX210 160MHz",
			want:         false,
		},
		{
			name:         "OpenVPN TAP adapter must NOT be touched",
			instanceID:   `ROOT\NET\0001`,
			hardwareID:   "tap0901",
			friendlyName: "OpenVPN TAP-Windows6",
			deviceDesc:   "TAP-Windows Adapter V9",
			want:         false,
		},
	}
	for _, tc := range devCases {
		got := singbox.IsMyHomeIPWinTunDevice(tc.instanceID, tc.hardwareID, tc.friendlyName, tc.deviceDesc)
		if got != tc.want {
			t.Fatalf("%s: IsMyHomeIPWinTunDevice(%q, %q, %q, %q) = %v, want %v",
				tc.name, tc.instanceID, tc.hardwareID, tc.friendlyName, tc.deviceDesc, got, tc.want)
		}
	}

	// 3. Verify BuildWindowsTUNCandidates prioritizes previously validated adapter name without duplicates
	defCands := singbox.BuildWindowsTUNCandidates("")
	if len(defCands) < 3 || defCands[0] != "MyHomeIP" || defCands[1] != "MyHomeIP-Tun1" {
		t.Fatalf("unexpected default Windows TUN candidates: %+v", defCands)
	}
	rotCands := singbox.BuildWindowsTUNCandidates("MyHomeIP-Tun1")
	if len(rotCands) != len(defCands) || rotCands[0] != "MyHomeIP-Tun1" || rotCands[1] != "MyHomeIP" {
		t.Fatalf("expected preferred MyHomeIP-Tun1 moved to front without duplicates, got %+v", rotCands)
	}
}

func TestRuleModeGeositeGeoipResolveAndTUNGamingDirectPath(t *testing.T) {
	// 1. Complete Mainland China IPv4 range check (including 122.247.210.96 Zhejiang Telecom missed by legacy 542-CIDR table)
	for _, cnIP := range []string{"122.247.210.96", "115.228.155.97", "122.228.60.105", "36.25.251.240"} {
		if !singbox.IsBuiltInCNIPv4(net.ParseIP(cnIP)) {
			t.Fatalf("expected %s to match full built-in geoip-cn IPv4 table", cnIP)
		}
	}
	for _, nonCNIP := range []string{"1.1.1.1", "8.8.8.8", "93.184.216.34"} {
		if singbox.IsBuiltInCNIPv4(net.ParseIP(nonCNIP)) {
			t.Fatalf("expected %s NOT to match built-in geoip-cn IPv4 table", nonCNIP)
		}
	}

	// 2. DefaultCNDomainSuffixes includes Douyin/ByteDance & domestic game anti-cheat domains, and excludes overseas TikTok/HoYoverse
	for _, mustHave := range []string{"douyin.com", "douyinvod.com", "douyincdn.com", "douyinliving.com", "douyinstatic.com", "amemv.com", "zijieapi.com", "anticheatexpert.com", "dl.steam.clngaa.com"} {
		if !model.MatchCNDomain("test."+mustHave, model.DefaultCNDomainSuffixes) {
			t.Fatalf("expected %s in DefaultCNDomainSuffixes", mustHave)
		}
	}
	for _, mustNotHave := range []string{"byteoversea.com", "tiktok.com", "hoyoverse.com"} {
		if model.MatchCNDomain("www."+mustNotHave, model.DefaultCNDomainSuffixes) {
			t.Fatalf("expected overseas domain %s NOT in DefaultCNDomainSuffixes", mustNotHave)
		}
	}

	// 3. BuildConfig in rule + TUN mode: verify domestic-first dns.final, embedded rule-sets, action:resolve before geoip-cn,
	// mixed TUN stack, NO sni-bridge-clash, and NO global tun-myhomeip UDP 443 reject.
	cfg := model.DefaultConfig()
	cfg.TunEnabled = true
	cfg.Clash.Enabled = true
	cfg.Clash.Mode = "rule"
	cfg.Clash.ListenPort = 21952
	cfg.Clash.Nodes = []model.ClashNode{
		{
			ID:       "cnode-jp01",
			Name:     "JP-WS-01",
			Protocol: "socks",
			Server:   "127.0.0.1",
			Port:     10809,
			Outbound: map[string]any{"type": "socks", "server": "127.0.0.1", "server_port": 10809},
		},
	}

	workDir := t.TempDir()
	sbCfg, err := singbox.BuildConfigWithWorkDir(
		cfg,
		netenv.EnvironmentSnapshot{PhysicalInterface: "en0"},
		true,
		21901,
		0,
		"",
		"utun99",
		workDir,
	)
	if err != nil {
		t.Fatalf("BuildConfigWithWorkDir failed: %v", err)
	}

	dnsMap := sbCfg["dns"].(map[string]any)
	if dnsMap["final"] != "dns-direct" {
		t.Fatalf("expected domestic-first dns.final=dns-direct in rule mode, got %v", dnsMap["final"])
	}

	outbounds := sbCfg["outbounds"].([]map[string]any)
	for _, ob := range outbounds {
		if ob["tag"] == "sni-bridge-clash" {
			t.Fatalf("sni-bridge-clash must NOT exist in TUN Clash routing (breaks non-TLS game TCP)")
		}
	}

	routeMap := sbCfg["route"].(map[string]any)
	rsets, _ := routeMap["rule_set"].([]map[string]any)
	if len(rsets) != 3 {
		t.Fatalf("expected 3 embedded local rule_sets (geosite-cn, geosite-noncn, geoip-cn), got %+v", rsets)
	}

	routeRules := routeMap["rules"].([]map[string]any)
	geositeCNIdx, geositeNonCNIdx, resolveIdx, geoipCNIdx := -1, -1, -1, -1
	for idx, r := range routeRules {
		if r["action"] == "reject" {
			if inbs, ok := r["inbound"].([]string); ok && len(inbs) == 1 && inbs[0] == "tun-myhomeip" {
				ports, _ := r["port"].([]int)
				isDoT853Only := len(ports) == 1 && ports[0] == 853
				if !isDoT853Only {
					t.Fatalf("tun-myhomeip must NOT globally reject UDP 443 in general proxy mode: %+v", r)
				}
			}
		}
		if r["action"] == "resolve" && r["server"] == "dns-direct" {
			resolveIdx = idx
		}
		if rs, ok := r["rule_set"].([]string); ok && len(rs) == 1 {
			switch rs[0] {
			case "geosite-cn":
				geositeCNIdx = idx
			case "geosite-noncn":
				geositeNonCNIdx = idx
			case "geoip-cn":
				geoipCNIdx = idx
			}
		}
	}
	if !(geositeCNIdx >= 0 && geositeCNIdx < geositeNonCNIdx && geositeNonCNIdx < resolveIdx && resolveIdx < geoipCNIdx) {
		t.Fatalf("expected geosite-cn(%d) < geosite-noncn(%d) < resolve(%d) < geoip-cn(%d)",
			geositeCNIdx, geositeNonCNIdx, resolveIdx, geoipCNIdx)
	}

	if bin := singbox.FindBinary(""); bin != "" {
		raw, _ := json.MarshalIndent(sbCfg, "", "  ")
		cfgFile := filepath.Join(workDir, "sb-rule-tun-gaming.json")
		_ = os.WriteFile(cfgFile, raw, 0o600)
		if out, err := exec.Command(bin, "check", "-c", cfgFile).CombinedOutput(); err != nil {
			t.Fatalf("sing-box check(rule + TUN gaming) failed: %s (%v)", string(out), err)
		}

		// 4. Live sing-box 1.13 routing verification:
		// Spin up mock domestic UDP DNS + mock upstream SOCKS5 proxy + real sing-box mixed inbound (no TUN privileges needed)
		// and prove Douyin CDN, unlisted CN game domain (via resolve -> geoip-cn), and raw CN game IP all bypass the proxy,
		// while TikTok, OpenAI, and unlisted overseas domains all route through the proxy!
		dnsConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer dnsConn.Close()
		dnsPort := dnsConn.LocalAddr().(*net.UDPAddr).Port
		go func() {
			buf := make([]byte, 512)
			for {
				n, addr, rErr := dnsConn.ReadFrom(buf)
				if rErr != nil || n < 17 {
					return
				}
				// Parse QNAME labels to decide whether to return CN IP (122.247.210.96) or overseas IP (93.184.216.34)
				var labels []string
				pos := 12
				for pos < n && buf[pos] != 0 {
					ln := int(buf[pos])
					pos++
					if pos+ln > n {
						break
					}
					labels = append(labels, strings.ToLower(string(buf[pos:pos+ln])))
					pos += ln
				}
				qEnd := pos + 5
				if qEnd > n {
					continue
				}
				qname := strings.Join(labels, ".")
				ansIP := net.IPv4(93, 184, 216, 34).To4()
				if strings.Contains(qname, "cn-game") || strings.Contains(qname, "douyin") || strings.Contains(qname, "amemv") {
					ansIP = net.IPv4(122, 247, 210, 96).To4()
				}
				resp := make([]byte, 0, qEnd+16)
				resp = append(resp, buf[0], buf[1], 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00)
				resp = append(resp, buf[12:qEnd]...)
				resp = append(resp, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04)
				resp = append(resp, ansIP...)
				_, _ = dnsConn.WriteTo(resp, addr)
			}
		}()

		proxyLn, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer proxyLn.Close()
		proxyPort := proxyLn.Addr().(*net.TCPAddr).Port
		var proxyHitsMu sync.Mutex
		var proxyTargets []string
		go func() {
			for {
				c, aErr := proxyLn.Accept()
				if aErr != nil {
					return
				}
				go func(conn net.Conn) {
					defer conn.Close()
					_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
					var greet [2]byte
					if _, err := io.ReadFull(conn, greet[:]); err != nil {
						return
					}
					methods := make([]byte, greet[1])
					_, _ = io.ReadFull(conn, methods)
					_, _ = conn.Write([]byte{0x05, 0x00})
					var reqHdr [4]byte
					if _, err := io.ReadFull(conn, reqHdr[:]); err != nil {
						return
					}
					var target string
					switch reqHdr[3] {
					case 0x01:
						var ip4 [4]byte
						_, _ = io.ReadFull(conn, ip4[:])
						target = net.IP(ip4[:]).String()
					case 0x03:
						var l [1]byte
						_, _ = io.ReadFull(conn, l[:])
						d := make([]byte, l[0])
						_, _ = io.ReadFull(conn, d)
						target = string(d)
					}
					var pBuf [2]byte
					_, _ = io.ReadFull(conn, pBuf[:])
					proxyHitsMu.Lock()
					proxyTargets = append(proxyTargets, target)
					proxyHitsMu.Unlock()
					_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
					_, _ = conn.Write([]byte("VIA_PROXY"))
				}(c)
			}
		}()

		// Mock local target HTTP server to prove direct-nic reaches target without touching proxyLn
		directLn, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer directLn.Close()

		inPort := singbox.PickFreeLoopbackPort(0, map[int]bool{})
		liveCfg := cfg
		liveCfg.TunEnabled = false
		liveCfg.Clash.ListenPort = inPort
		liveCfg.Clash.Nodes[0].Port = proxyPort
		liveCfg.Clash.Nodes[0].Outbound = map[string]any{"type": "socks", "server": "127.0.0.1", "server_port": proxyPort}

		liveMap, err := singbox.BuildConfigWithWorkDir(
			liveCfg,
			netenv.EnvironmentSnapshot{PhysicalInterface: "lo0"},
			false,
			0,
			0,
			"",
			"",
			workDir,
		)
		if err != nil {
			t.Fatal(err)
		}
		// Point dns-direct at our mock domestic DNS server (and remove bind_interface on direct-nic so loopback test runs portably)
		for _, srv := range liveMap["dns"].(map[string]any)["servers"].([]map[string]any) {
			if srv["tag"] == "dns-direct" {
				srv["type"] = "udp"
				srv["server"] = "127.0.0.1"
				srv["server_port"] = dnsPort
				delete(srv, "path")
				delete(srv, "detour")
			}
		}
		for _, ob := range liveMap["outbounds"].([]map[string]any) {
			if ob["tag"] == "direct-nic" {
				delete(ob, "bind_interface")
			}
		}
		liveRaw, _ := json.MarshalIndent(liveMap, "", "  ")
		livePath := filepath.Join(workDir, "sb-live.json")
		_ = os.WriteFile(livePath, liveRaw, 0o600)

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		sbCmd := exec.CommandContext(ctx, bin, "run", "-c", livePath)
		if err := sbCmd.Start(); err != nil {
			t.Fatal(err)
		}
		defer func() {
			cancel()
			_ = sbCmd.Wait()
		}()

		// Wait for mixed port to accept connections
		inAddr := fmt.Sprintf("127.0.0.1:%d", inPort)
		ready := false
		for i := 0; i < 40; i++ {
			if c, dErr := net.DialTimeout("tcp4", inAddr, 100*time.Millisecond); dErr == nil {
				_ = c.Close()
				ready = true
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		if !ready {
			t.Fatalf("live sing-box failed to listen on %s", inAddr)
		}

		tryConnect := func(hostPort string) string {
			c, dErr := net.DialTimeout("tcp4", inAddr, 2*time.Second)
			if dErr != nil {
				t.Fatalf("dial %s failed: %v", inAddr, dErr)
			}
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(1500 * time.Millisecond))
			_, _ = fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", hostPort, hostPort)
			buf := make([]byte, 256)
			n, _ := c.Read(buf)
			if strings.Contains(string(buf[:n]), "200") {
				n2, _ := c.Read(buf)
				if strings.Contains(string(buf[:n2]), "VIA_PROXY") {
					return "PROXY"
				}
			}
			return "NOT_PROXY"
		}

		// Overseas sites (geosite-noncn and unlisted non-CN IP) MUST hit proxyLn ("VIA_PROXY")
		for _, foreignHost := range []string{"www.tiktok.com:443", "api.openai.com:443", "unlisted-foreign-game.invalid:443"} {
			if got := tryConnect(foreignHost); got != "PROXY" {
				t.Fatalf("expected %s to route via PROXY, got %s", foreignHost, got)
			}
		}

		// Douyin video CDN, Douyin core API, and unlisted domestic game domain (resolved to 122.247.210.96 -> geoip-cn)
		// MUST go direct-nic (so they NEVER appear in proxyTargets!)
		proxyHitsMu.Lock()
		beforeCnt := len(proxyTargets)
		proxyHitsMu.Unlock()

		// Use closed/unreachable port 1 on CN domains so direct-nic fails fast locally without touching external internet,
		// proving zero packets are ever sent to proxyLn!
		for _, cnHost := range []string{"v26-web.douyinvod.com:1", "api5-normal-c-lf.amemv.com:1", "unlisted-cn-game-2026.invalid:1", "122.247.210.96:1"} {
			if got := tryConnect(cnHost); got == "PROXY" {
				t.Fatalf("expected domestic target %s to bypass proxy (DIRECT), but it routed via PROXY!", cnHost)
			}
		}

		proxyHitsMu.Lock()
		var unexpected []string
		for _, tgt := range proxyTargets[beforeCnt:] {
			if tgt != "cp.cloudflare.com" && tgt != "www.gstatic.com" {
				unexpected = append(unexpected, tgt)
			}
		}
		proxyHitsMu.Unlock()
		if len(unexpected) > 0 {
			t.Fatalf("expected ZERO proxy hits for Douyin & domestic game targets, but proxy received new targets: %+v", unexpected)
		}
	}
}

func TestForcedDirectBypassAppsOverridesGlobalSeriesTUNAndDispatcher(t *testing.T) {
	// 1. Normalization & Cross-Platform Process Matching (macOS .app helpers, Windows install dir child exes, bare process names)
	normalized := model.NormalizeBypassApps([]model.SeriesApp{
		{AppName: "", AppPath: `"/Applications/DemoGame.app/Contents/Frameworks/DemoGame Helper.app/Contents/MacOS/DemoGame Helper"`},
		{AppName: "Duplicate Bundle", AppPath: `/Applications/DemoGame.app`},
		{AppName: "", AppPath: `D:\SteamLibrary\steamapps\common\CS2\game\bin\win64\cs2.exe`},
		{AppName: "Dup Win", AppPath: `d:/steamlibrary/steamapps/common/cs2/game/bin/win64/CS2.EXE`},
		{AppName: "", AppPath: `VALORANT.exe`},
		{AppName: "Dup Bare", AppPath: `valorant`},
	})
	if len(normalized) != 3 {
		t.Fatalf("expected 3 normalized deduplicated bypass apps, got %d: %+v", len(normalized), normalized)
	}
	if normalized[0].AppPath != "/Applications/DemoGame.app" || normalized[0].AppName != "DemoGame" {
		t.Fatalf("expected macOS inner helper collapsed to outer .app bundle, got %+v", normalized[0])
	}
	if normalized[1].AppName != "cs2" || !strings.HasSuffix(strings.ToLower(normalized[1].AppPath), `\cs2.exe`) {
		t.Fatalf("unexpected Windows .exe normalization: %+v", normalized[1])
	}
	if normalized[2].AppName != "VALORANT" || normalized[2].AppPath != "VALORANT.exe" {
		t.Fatalf("unexpected bare process normalization: %+v", normalized[2])
	}

	// Verify procmap.MatchesBypassApps across macOS helpers, Windows sibling/child executables, and bare names
	if ok, _ := procmap.MatchesBypassApps(procmap.ProcessInfo{
		PID:           1001,
		ProcessName:   "DemoGame Helper",
		AppBundlePath: "/Applications/DemoGame.app",
		ExecPath:      "/Applications/DemoGame.app/Contents/MacOS/DemoGame Helper",
	}, normalized); !ok {
		t.Fatal("expected macOS inner helper binary to match /Applications/DemoGame.app")
	}
	if ok, _ := procmap.MatchesBypassApps(procmap.ProcessInfo{
		PID:         1002,
		ProcessName: "cs2_launcher",
		ExecPath:    `D:\SteamLibrary\steamapps\common\CS2\game\bin\win64\cs2_launcher.exe`,
	}, normalized); !ok {
		t.Fatal("expected sibling child process in dedicated Windows game folder to match cs2.exe entry")
	}
	if ok, _ := procmap.MatchesBypassApps(procmap.ProcessInfo{
		PID:         1003,
		ProcessName: "valorant",
		ExecPath:    `C:\Riot Games\VALORANT\live\VALORANT.exe`,
	}, normalized); !ok {
		t.Fatal("expected bare process name VALORANT.exe to match case-insensitively")
	}
	if ok, _ := procmap.MatchesBypassApps(procmap.ProcessInfo{
		PID:         1004,
		ProcessName: "OtherApp",
		ExecPath:    "/Applications/OtherApp.app/Contents/MacOS/OtherApp",
	}, normalized); ok {
		t.Fatal("unexpected match for unrelated application")
	}

	// 2. /api/settings add_bypass_app / remove_bypass_app / GET round-trip
	tmpDir := t.TempDir()
	store, err := model.NewStore(tmpDir)
	if err != nil {
		t.Fatal(err)
	}
	srv := daemon.NewServer(store, filepath.Join(tmpDir, "sb"), tmpDir)
	defer srv.Shutdown()

	doReq := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("X-MyHomeIP-Token", store.Token())
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}

	recAdd1 := doReq(http.MethodPost, "/api/settings", `{"add_bypass_app":{"app_name":"","app_path":"/Applications/DemoGame.app/Contents/MacOS/DemoGame"}}`)
	if recAdd1.Code != http.StatusOK {
		t.Fatalf("add_bypass_app #1 failed (%d): %s", recAdd1.Code, recAdd1.Body.String())
	}
	recAdd2 := doReq(http.MethodPost, "/api/settings", `{"add_bypass_app":{"app_name":"","app_path":"gameclient.exe"}}`)
	if recAdd2.Code != http.StatusOK {
		t.Fatalf("add_bypass_app #2 failed (%d): %s", recAdd2.Code, recAdd2.Body.String())
	}
	if got := store.Snapshot().BypassApps; len(got) != 2 || got[0].AppPath != "/Applications/DemoGame.app" || got[1].AppName != "gameclient" {
		t.Fatalf("unexpected persisted BypassApps: %+v", got)
	}
	recRem := doReq(http.MethodPost, "/api/settings", `{"remove_bypass_app":"/Applications/DemoGame.app"}`)
	if recRem.Code != http.StatusOK {
		t.Fatalf("remove_bypass_app failed (%d): %s", recRem.Code, recRem.Body.String())
	}
	if got := store.Snapshot().BypassApps; len(got) != 1 || got[0].AppPath != "gameclient.exe" {
		t.Fatalf("expected only gameclient.exe remaining after remove, got %+v", got)
	}

	// 3. Priority-0 sing-box config generation + sing-box check + live Global/Series override verification
	selfExe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cfg := model.DefaultConfig()
	cfg.Enabled = true
	cfg.TunEnabled = true
	cfg.Proxies = []model.ResidentialProxy{
		{
			ID:          "res-us-1",
			Name:        "US Home",
			Protocol:    "socks5",
			Server:      "127.0.0.1",
			Port:        19081,
			LocalPort:   21925,
			TransitMode: model.TransitModeDirect,
		},
	}
	// Even if the same executable is ALSO pinned inside an enabled Residential Series AND Series claims api.openai.com,
	// AND Clash is in Global mode with TUN enabled, BypassApps MUST take Priority 0!
	cfg.Series = []model.Series{
		{
			ID:      "ser-work",
			Name:    "Work AI",
			ProxyID: "res-us-1",
			Enabled: true,
			Apps:    []model.SeriesApp{{AppName: "SelfTest", AppPath: selfExe}},
			Domains: []string{"openai.com"},
		},
	}
	cfg.BypassApps = []model.SeriesApp{
		{AppName: "SelfTest", AppPath: selfExe},
		{AppName: "GameBare", AppPath: "helldivers2.exe"},
	}
	parsedNodes, _, _, _, pErr := model.ParseClashSubscriptionFull(`
proxies:
  - name: "Global-Proxy"
    type: socks5
    server: 127.0.0.1
    port: 19082
`, "sub-global")
	if pErr != nil {
		t.Fatal(pErr)
	}
	cfg.Clash.Enabled = true
	cfg.Clash.Mode = "global"
	cfg.Clash.ListenPort = singbox.PickFreeLoopbackPort(24610, map[int]bool{})
	cfg.Clash.Nodes = parsedNodes

	if eff := model.EffectiveAppRules(cfg); len(eff) != 0 {
		t.Fatalf("expected BypassApps to exclude SelfTest from EffectiveAppRules, got %+v", eff)
	}

	workDir := t.TempDir()
	envSnap := netenv.EnvironmentSnapshot{PhysicalInterface: "en0"}
	sbMap, err := singbox.BuildConfigWithWorkDir(cfg, envSnap, true, 0, 0, "", "", workDir)
	if err != nil {
		t.Fatalf("BuildConfigWithWorkDir(TUN+Global+Series+BypassApps) failed: %v", err)
	}
	rawJSON, err := json.MarshalIndent(sbMap, "", "  ")
	if err != nil {
		t.Fatal(err)
	}

	// Verify DNS priority: forced-direct process rules -> dns-direct MUST precede Series dns-res-us-1!
	dnsObj := sbMap["dns"].(map[string]any)
	if dnsObj["final"] != "dns-clash" {
		t.Fatalf("expected global mode dns.final=dns-clash, got %v", dnsObj["final"])
	}
	dnsRules := dnsObj["rules"].([]map[string]any)
	bypassDNSIdx, seriesDNSIdx := -1, -1
	for i, dr := range dnsRules {
		if dr["server"] == "dns-direct" && dr["process_path_regex"] != nil {
			if bypassDNSIdx < 0 {
				bypassDNSIdx = i
			}
		}
		if dr["server"] == "dns-res-us-1" {
			if seriesDNSIdx < 0 {
				seriesDNSIdx = i
			}
		}
	}
	if bypassDNSIdx < 0 || seriesDNSIdx < 0 || bypassDNSIdx >= seriesDNSIdx {
		t.Fatalf("expected forced-direct dnsRule (idx=%d) BEFORE series dnsRule (idx=%d):\n%s", bypassDNSIdx, seriesDNSIdx, string(rawJSON))
	}

	// Verify Route priority: forced-direct process rules -> direct-nic MUST precede Series out-res-us-1 & Clash Global clash-select!
	routeObj := sbMap["route"].(map[string]any)
	routeRules := routeObj["rules"].([]map[string]any)
	bypassRouteIdx, seriesRouteIdx, clashRouteIdx := -1, -1, -1
	for i, rr := range routeRules {
		if rr["outbound"] == "direct-nic" && rr["process_path_regex"] != nil {
			b, _ := json.Marshal(rr["process_path_regex"])
			if strings.Contains(string(b), "helldivers2") {
				bypassRouteIdx = i
			}
		}
		if rr["outbound"] == "out-res-us-1" && rr["domain_suffix"] != nil && seriesRouteIdx < 0 {
			seriesRouteIdx = i
		}
		if rr["outbound"] == "clash-select" && clashRouteIdx < 0 {
			clashRouteIdx = i
		}
	}
	if bypassRouteIdx < 0 || seriesRouteIdx < 0 || clashRouteIdx < 0 || bypassRouteIdx >= seriesRouteIdx || bypassRouteIdx >= clashRouteIdx {
		t.Fatalf("expected forced-direct routeRule (idx=%d) BEFORE series (idx=%d) and clash-global (idx=%d):\n%s",
			bypassRouteIdx, seriesRouteIdx, clashRouteIdx, string(rawJSON))
	}

	if sbBin := singbox.FindBinary(""); sbBin != "" {
		chkPath := filepath.Join(workDir, "sb-forced-direct-tun.json")
		_ = os.WriteFile(chkPath, rawJSON, 0o600)
		if out, cErr := exec.Command(sbBin, "check", "-c", chkPath).CombinedOutput(); cErr != nil {
			t.Fatalf("sing-box check failed: %s (%v)\n%s", string(out), cErr, string(rawJSON))
		}
	}

	// 4. Live Dispatcher System-Proxy Verification (HTTP CONNECT, plain HTTP GET, and SOCKS5 CONNECT)
	targetLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer targetLn.Close()
	targetAddr := targetLn.Addr().String()
	_, targetPortStr, _ := net.SplitHostPort(targetAddr)
	targetPortNum, _ := strconv.Atoi(targetPortStr)

	go func() {
		for {
			c, aErr := targetLn.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
				buf := make([]byte, 512)
				n, _ := conn.Read(buf)
				reqText := string(buf[:n])
				if strings.HasPrefix(reqText, "GET ") {
					_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 14\r\nConnection: close\r\n\r\nHTTP_DIRECT_OK")
					return
				}
				_, _ = io.WriteString(conn, "TUNNEL_DIRECT_OK")
			}(c)
		}
	}()

	// Trap proxy listener — must receive ZERO connections because selfExe is in BypassApps!
	trapProxyLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer trapProxyLn.Close()
	var trapHits int
	var trapMu sync.Mutex
	go func() {
		for {
			c, aErr := trapProxyLn.Accept()
			if aErr != nil {
				return
			}
			trapMu.Lock()
			trapHits++
			trapMu.Unlock()
			_ = c.Close()
		}
	}()
	trapPort := trapProxyLn.Addr().(*net.TCPAddr).Port

	disp := intercept.NewDispatcher()
	dispPort := singbox.PickFreeLoopbackPort(24650, map[int]bool{})
	if err := disp.Start(dispPort); err != nil {
		t.Fatal(err)
	}
	defer disp.Stop()

	disp.SetBypassApps([]model.SeriesApp{{AppName: "SelfTest", AppPath: selfExe}})
	disp.SetPhysicalInterface("en0")
	disp.UpdateRouting(
		[]model.AppRule{{ID: "ser-trap", AppName: "TrapSeries", AppPath: selfExe, ProxyID: "p-trap", Enabled: true}},
		[]model.DomainRuleGroup{{SeriesID: "ser-trap", SeriesName: "TrapSeries", ProxyID: "p-trap", Full: []string{"localhost"}}},
		[]model.ResidentialProxy{{ID: "p-trap", Name: "TrapRes", LocalPort: trapPort}},
		trapPort,
		trapPort,
		false,
	)

	dispAddr := fmt.Sprintf("127.0.0.1:%d", dispPort)

	// 4a. HTTP CONNECT via Dispatcher
	{
		c, dErr := net.DialTimeout("tcp4", dispAddr, 2*time.Second)
		if dErr != nil {
			t.Fatal(dErr)
		}
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", targetAddr, targetAddr)
		br := bufio.NewReader(c)
		resp, rErr := http.ReadResponse(br, nil)
		if rErr != nil || resp.StatusCode != 200 {
			_ = c.Close()
			t.Fatalf("expected HTTP CONNECT 200 from forced-direct Dispatcher, got resp=%+v err=%v", resp, rErr)
		}
		_, _ = io.WriteString(c, "PING")
		out, _ := io.ReadAll(br)
		_ = c.Close()
		if string(out) != "TUNNEL_DIRECT_OK" {
			t.Fatalf("expected TUNNEL_DIRECT_OK over HTTP CONNECT direct bypass, got %q", string(out))
		}
	}

	// 4b. Plain HTTP Proxy GET via Dispatcher (including HTTP/1.1 Keep-Alive multi-chunk, 302 cross-host redirect, custom Host header, HEAD, and WebSocket Upgrade)
	{
		cdn1Hits := 0
		cdn2Hits := 0
		var cdnMu sync.Mutex

		var cdn1Addr, cdn2Addr string
		cdn1Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			cdnMu.Lock()
			cdn1Hits++
			cdnMu.Unlock()
			if strings.HasPrefix(r.RequestURI, "http://") || r.Header.Get("Proxy-Connection") != "" {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = io.WriteString(w, "RAW_PROXY_REQUEST_LEAKED")
				return
			}
			switch r.URL.Path {
			case "/auth":
				w.Header().Set("Content-Length", "7")
				_, _ = io.WriteString(w, "AUTH_OK")
			case "/depot/chunk1":
				http.Redirect(w, r, "http://"+cdn2Addr+"/depot/chunk1_real", http.StatusFound)
			case "/depot/chunk2":
				if r.Host != cdn1Addr {
					w.WriteHeader(http.StatusMisdirectedRequest)
					_, _ = io.WriteString(w, "BAD_HOST:"+r.Host)
					return
				}
				if r.Method == http.MethodHead {
					w.Header().Set("Content-Length", "4096")
					w.WriteHeader(http.StatusOK)
					return
				}
				payload := "CHUNK2_PAYLOAD_OK"
				w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
				_, _ = io.WriteString(w, payload)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer cdn1Srv.Close()
		cdn1Addr = cdn1Srv.Listener.Addr().String()

		cdn2Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			cdnMu.Lock()
			cdn2Hits++
			cdnMu.Unlock()
			if strings.HasPrefix(r.RequestURI, "http://") || r.Header.Get("Proxy-Connection") != "" {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = io.WriteString(w, "RAW_PROXY_REQUEST_LEAKED_CDN2")
				return
			}
			if r.URL.Path == "/depot/chunk1_real" {
				payload := "REDIRECTED_CHUNK1_OK"
				w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
				_, _ = io.WriteString(w, payload)
				return
			}
			w.WriteHeader(http.StatusNotFound)
		}))
		defer cdn2Srv.Close()
		cdn2Addr = cdn2Srv.Listener.Addr().String()

		// Reuse ONE persistent TCP connection to Dispatcher for 4 sequential HTTP/1.1 proxy requests across 2 different origin servers!
		c, dErr := net.DialTimeout("tcp4", dispAddr, 2*time.Second)
		if dErr != nil {
			t.Fatal(dErr)
		}
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		br := bufio.NewReader(c)

		// Req #1: Authenticate on CDN 1
		_, _ = fmt.Fprintf(c, "GET http://%s/auth HTTP/1.1\r\nHost: %s\r\nProxy-Connection: Keep-Alive\r\n\r\n", cdn1Addr, cdn1Addr)
		resp1, err1 := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
		if err1 != nil || resp1.StatusCode != 200 {
			_ = c.Close()
			t.Fatalf("keep-alive req #1 failed: resp=%+v err=%v", resp1, err1)
		}
		b1, _ := io.ReadAll(resp1.Body)
		_ = resp1.Body.Close()
		if string(b1) != "AUTH_OK" {
			_ = c.Close()
			t.Fatalf("unexpected req #1 body: %q", string(b1))
		}

		// Req #2 on SAME proxy socket: CDN 1 returns 302 Found pointing to CDN 2 ( proxy must return 302 as-is without breaking framing )
		_, _ = fmt.Fprintf(c, "GET http://%s/depot/chunk1 HTTP/1.1\r\nHost: %s\r\nProxy-Connection: Keep-Alive\r\n\r\n", cdn1Addr, cdn1Addr)
		resp2, err2 := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
		if err2 != nil || resp2.StatusCode != http.StatusFound {
			_ = c.Close()
			t.Fatalf("keep-alive req #2 expected 302, got resp=%+v err=%v", resp2, err2)
		}
		_, _ = io.ReadAll(resp2.Body)
		_ = resp2.Body.Close()
		loc := resp2.Header.Get("Location")

		// Req #3 on SAME proxy socket: client follows redirect to CDN 2 (different target host:port!)
		_, _ = fmt.Fprintf(c, "GET %s HTTP/1.1\r\nHost: %s\r\nProxy-Connection: Keep-Alive\r\n\r\n", loc, cdn2Addr)
		resp3, err3 := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
		if err3 != nil || resp3.StatusCode != 200 {
			_ = c.Close()
			t.Fatalf("keep-alive cross-host req #3 failed: resp=%+v err=%v", resp3, err3)
		}
		b3, _ := io.ReadAll(resp3.Body)
		_ = resp3.Body.Close()
		if string(b3) != "REDIRECTED_CHUNK1_OK" {
			_ = c.Close()
			t.Fatalf("unexpected cross-host req #3 body: %q", string(b3))
		}

		// Req #4 on SAME proxy socket: HEAD request (Content-Length: 4096 with 0-byte body), followed by Req #5 GET with Proxy-Connection: close
		_, _ = fmt.Fprintf(c, "HEAD http://%s/depot/chunk2 HTTP/1.1\r\nHost: %s\r\nProxy-Connection: Keep-Alive\r\n\r\n", cdn1Addr, cdn1Addr)
		resp4, err4 := http.ReadResponse(br, &http.Request{Method: http.MethodHead})
		if err4 != nil || resp4.StatusCode != 200 || resp4.ContentLength != 4096 {
			_ = c.Close()
			t.Fatalf("keep-alive HEAD req #4 failed: resp=%+v err=%v", resp4, err4)
		}
		_ = resp4.Body.Close()

		_, _ = fmt.Fprintf(c, "GET http://%s/depot/chunk2 HTTP/1.1\r\nHost: %s\r\nProxy-Connection: close\r\n\r\n", cdn1Addr, cdn1Addr)
		resp5, err5 := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
		if err5 != nil || resp5.StatusCode != 200 {
			_ = c.Close()
			t.Fatalf("keep-alive final req #5 failed: resp=%+v err=%v", resp5, err5)
		}
		b5, _ := io.ReadAll(resp5.Body)
		_ = resp5.Body.Close()
		_ = c.Close()
		if string(b5) != "CHUNK2_PAYLOAD_OK" {
			t.Fatalf("unexpected req #5 body: %q", string(b5))
		}

		cdnMu.Lock()
		gotC1, gotC2 := cdn1Hits, cdn2Hits
		cdnMu.Unlock()
		if gotC1 != 4 || gotC2 != 1 {
			t.Fatalf("expected cdn1Hits=4, cdn2Hits=1, got %d and %d", gotC1, gotC2)
		}

		// Also verify plain HTTP WebSocket Upgrade over forced-direct proxy
		wsLn, wErr := net.Listen("tcp4", "127.0.0.1:0")
		if wErr != nil {
			t.Fatal(wErr)
		}
		defer wsLn.Close()
		wsAddr := wsLn.Addr().String()
		go func() {
			sc, aErr := wsLn.Accept()
			if aErr != nil {
				return
			}
			defer sc.Close()
			_ = sc.SetDeadline(time.Now().Add(2 * time.Second))
			sbr := bufio.NewReader(sc)
			upReq, uErr := http.ReadRequest(sbr)
			if uErr != nil || strings.HasPrefix(upReq.RequestURI, "http://") || !strings.EqualFold(upReq.Header.Get("Upgrade"), "websocket") {
				return
			}
			_, _ = io.WriteString(sc, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
			frame := make([]byte, 7)
			if _, rErr := io.ReadFull(sbr, frame); rErr == nil && string(frame) == "WS_PING" {
				_, _ = io.WriteString(sc, "WS_PONG")
			}
		}()

		wc, wdErr := net.DialTimeout("tcp4", dispAddr, 2*time.Second)
		if wdErr != nil {
			t.Fatal(wdErr)
		}
		_ = wc.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = fmt.Fprintf(wc, "GET http://%s/cmsocket/ HTTP/1.1\r\nHost: cmp2-hkg1.steamserver.net:27025\r\nProxy-Connection: Upgrade\r\nUpgrade: websocket\r\n\r\n", wsAddr)
		wbr := bufio.NewReader(wc)
		wsResp, wrErr := http.ReadResponse(wbr, &http.Request{Method: http.MethodGet})
		if wrErr != nil || wsResp.StatusCode != http.StatusSwitchingProtocols {
			_ = wc.Close()
			t.Fatalf("expected 101 Switching Protocols for WebSocket upgrade, got resp=%+v err=%v", wsResp, wrErr)
		}
		_, _ = io.WriteString(wc, "WS_PING")
		pong := make([]byte, 7)
		_, pErr := io.ReadFull(wbr, pong)
		_ = wc.Close()
		if pErr != nil || string(pong) != "WS_PONG" {
			t.Fatalf("expected WS_PONG over upgraded WebSocket stream, got %q (%v)", string(pong), pErr)
		}
	}

	// 4c. SOCKS5 CONNECT via Dispatcher
	{
		c, dErr := net.DialTimeout("tcp4", dispAddr, 2*time.Second)
		if dErr != nil {
			t.Fatal(dErr)
		}
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = c.Write([]byte{0x05, 0x01, 0x00})
		var greet [2]byte
		if _, rErr := io.ReadFull(c, greet[:]); rErr != nil || greet != [2]byte{0x05, 0x00} {
			_ = c.Close()
			t.Fatalf("SOCKS5 greeting failed: %v %v", greet, rErr)
		}
		req := []byte{0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, byte(targetPortNum >> 8), byte(targetPortNum & 0xFF)}
		_, _ = c.Write(req)
		var reply [10]byte
		if _, rErr := io.ReadFull(c, reply[:]); rErr != nil || reply[1] != 0x00 {
			_ = c.Close()
			t.Fatalf("SOCKS5 CONNECT failed: %v %v", reply, rErr)
		}
		_, _ = io.WriteString(c, "PING")
		out, _ := io.ReadAll(c)
		_ = c.Close()
		if string(out) != "TUNNEL_DIRECT_OK" {
			t.Fatalf("expected TUNNEL_DIRECT_OK over SOCKS5 direct bypass, got %q", string(out))
		}
	}

	trapMu.Lock()
	gotTrapHits := trapHits
	trapMu.Unlock()
	if gotTrapHits != 0 {
		t.Fatalf("expected 0 hits on upstream residential/clash proxy for forced-direct process, got %d", gotTrapHits)
	}
	stats := disp.Stats()
	if stats.DirectHits < 3 || len(stats.GeneralEvents) == 0 || stats.GeneralEvents[0].SeriesName != "强制直连" {
		t.Fatalf("expected >=3 强制直连 direct hits recorded in Dispatcher stats, got %+v", stats)
	}
}

func TestTUNDNSHijackPriorityWinTunStabilityAndSteamCDNRules(t *testing.T) {
	// 1. Verify Steam Mainland China CDN domains match DefaultCNDomainSuffixes (including dl1.steam.clngaa.com,
	// xz.pphimalayanrt.com, Tencent tnkjmec.com, Alibaba steampipe, SteamChina, and 8686c static CDN),
	// while overseas Steam Store / Community domains are NOT misclassified as domestic CN.
	mustDirectSteamHosts := []string{
		"dl.steam.clngaa.com",
		"dl1.steam.clngaa.com",
		"dl2.steam.clngaa.com",
		"xz.pphimalayanrt.com",
		"st.dl.eccdnx.com",
		"st.dl.bscstorage.net",
		"steampipe.steamcontent.tnkjmec.com",
		"alibaba.cdn.steampipe.steamcontent.com",
		"cdn-ws.content.steamchina.com",
		"wmsjsteam.com",
		"steampowered.com.8686c.com",
		"steamstatic.com.8686c.com",
	}
	for _, h := range mustDirectSteamHosts {
		if !model.MatchCNDomain(h, model.DefaultCNDomainSuffixes) {
			t.Fatalf("expected domestic Steam CDN host %q to match DefaultCNDomainSuffixes", h)
		}
	}
	mustProxySteamHosts := []string{
		"store.steampowered.com",
		"steamcommunity.com",
		"api.steampowered.com",
		"akamai.cdn.steampipe.steamcontent.com",
	}
	for _, h := range mustProxySteamHosts {
		if model.MatchCNDomain(h, model.DefaultCNDomainSuffixes) {
			t.Fatalf("expected overseas Steam host %q NOT to match DefaultCNDomainSuffixes", h)
		}
	}

	// 2. Verify TUN port-53 DNS hijack rule sits strictly AHEAD of ip_is_private: true (so 198.51.100.2:53
	// never leaks out direct-nic), uses port:[53] instead of un-sniffed protocol:"dns", and keeps
	// sing-box-runtime.json byte-identical when AutoTransitNodeID / LastCountry / LatencyMs change.
	cfg := model.DefaultConfig()
	cfg.Enabled = true
	cfg.TunEnabled = true
	cfg.Proxies = []model.ResidentialProxy{
		{
			ID:          "res-us1",
			Name:        "US Home",
			Protocol:    "socks5",
			Server:      "203.0.113.55",
			Port:        10800,
			LocalPort:   24710,
			TransitMode: model.TransitModeAuto,
		},
	}
	parsedNodes, _, _, _, pErr := model.ParseClashSubscriptionFull(`
proxies:
  - name: "HK BGP 中转"
    type: socks5
    server: 198.51.100.21
    port: 1080
  - name: "US Direct 01"
    type: socks5
    server: 198.51.100.22
    port: 1080
`, "sub-v233")
	if pErr != nil {
		t.Fatal(pErr)
	}
	cfg.Clash.Enabled = true
	cfg.Clash.Mode = "rule"
	cfg.Clash.ListenPort = 24720
	cfg.Clash.Nodes = parsedNodes

	workDir := t.TempDir()
	env := netenv.EnvironmentSnapshot{
		PhysicalInterface: "WLAN 2",
		LocalSubnets:      []string{"10.0.0.0/8", "127.0.0.0/8", "192.168.0.0/16"},
	}
	sbBefore, err := singbox.BuildConfigWithWorkDir(cfg, env, true, 24701, 24703, "sec123", "MyHomeIP|198.51.100.1/30", workDir)
	if err != nil {
		t.Fatalf("BuildConfigWithWorkDir failed: %v", err)
	}
	rawBefore, err := json.MarshalIndent(sbBefore, "", "  ")
	if err != nil {
		t.Fatal(err)
	}

	routeObj := sbBefore["route"].(map[string]any)
	rules := routeObj["rules"].([]map[string]any)
	tunDNSHijackIdx := -1
	ipPrivateIdx := -1
	for i, r := range rules {
		if r["ip_is_private"] == true && ipPrivateIdx < 0 {
			ipPrivateIdx = i
		}
		if r["action"] == "hijack-dns" {
			if r["protocol"] == "dns" {
				t.Fatalf("found legacy un-sniffed protocol=dns rule at idx %d: %+v", i, r)
			}
			inbs, _ := r["inbound"].([]string)
			ports, _ := r["port"].([]int)
			_, hasProc := r["process_name"]
			if !hasProc && len(inbs) == 1 && inbs[0] == "tun-myhomeip" && len(ports) == 1 && ports[0] == 53 {
				tunDNSHijackIdx = i
			}
		}
	}
	if tunDNSHijackIdx < 0 || ipPrivateIdx < 0 || tunDNSHijackIdx >= ipPrivateIdx {
		t.Fatalf("expected tun-myhomeip port-53 hijack-dns (idx=%d) strictly BEFORE ip_is_private (idx=%d):\n%s",
			tunDNSHijackIdx, ipPrivateIdx, string(rawBefore))
	}

	inbounds := sbBefore["inbounds"].([]map[string]any)
	wantStrict := runtime.GOOS == "windows"
	if inbounds[0]["strict_route"] != wantStrict {
		t.Fatalf("expected strict_route=%v on %s without corporate VPNTunnels, got %v", wantStrict, runtime.GOOS, inbounds[0]["strict_route"])
	}

	// Mutate runtime telemetry (AutoTransitNodeID, LastCountry, LatencyMs) as background silent patrol & speed tests do;
	// generated JSON must remain byte-for-byte identical so WinTun is never destroyed/recreated!
	cfgAfter := cfg
	cfgAfter.Proxies = append([]model.ResidentialProxy(nil), cfg.Proxies...)
	cfgAfter.Proxies[0].AutoTransitNodeID = cfg.Clash.Nodes[0].ID
	cfgAfter.Proxies[0].LastCountry = "US"
	cfgAfter.Clash.Nodes = append([]model.ClashNode(nil), cfg.Clash.Nodes...)
	cfgAfter.Clash.Nodes[0].LatencyMs = 28
	cfgAfter.Clash.Nodes[1].LatencyMs = 165

	sbAfter, err := singbox.BuildConfigWithWorkDir(cfgAfter, env, true, 24701, 24703, "sec123", "MyHomeIP|198.51.100.1/30", workDir)
	if err != nil {
		t.Fatal(err)
	}
	rawAfter, err := json.MarshalIndent(sbAfter, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if string(rawBefore) != string(rawAfter) {
		t.Fatalf("expected runtime patrol/latency updates NOT to alter sing-box-runtime.json hash!\nbefore:\n%s\nafter:\n%s",
			string(rawBefore), string(rawAfter))
	}

	if sbBin := singbox.FindBinary(""); sbBin != "" {
		chkPath := filepath.Join(workDir, "sb-v233-check.json")
		_ = os.WriteFile(chkPath, rawBefore, 0o600)
		if out, cErr := exec.Command(sbBin, "check", "-c", chkPath).CombinedOutput(); cErr != nil {
			t.Fatalf("sing-box check failed: %s (%v)", string(out), cErr)
		}
	}

	// 3. Verify ClosePassthroughConnections() (called on Clash node switch) does NOT sever active forced-direct tunnels!
	selfExe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	echoLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, aErr := echoLn.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	disp := intercept.NewDispatcher()
	dispPort := singbox.PickFreeLoopbackPort(24750, map[int]bool{})
	if err := disp.Start(dispPort); err != nil {
		t.Fatal(err)
	}
	defer disp.Stop()
	disp.SetBypassApps([]model.SeriesApp{{AppName: "SelfTest", AppPath: selfExe}})

	c, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", dispPort), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	echoAddr := echoLn.Addr().String()
	_, _ = fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", echoAddr, echoAddr)
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("CONNECT failed: resp=%+v err=%v", resp, err)
	}

	// Simulate user switching Clash nodes while Steam CM / game tunnel is active
	disp.ClosePassthroughConnections()

	_, _ = io.WriteString(c, "STILL_ALIVE_AFTER_NODE_SWITCH")
	reply := make([]byte, len("STILL_ALIVE_AFTER_NODE_SWITCH"))
	if _, err := io.ReadFull(br, reply); err != nil || string(reply) != "STILL_ALIVE_AFTER_NODE_SWITCH" {
		t.Fatalf("expected forced-direct tunnel to survive ClosePassthroughConnections(), got %q (err=%v)", string(reply), err)
	}
}

func TestTUNFakeIPAndBuiltInSteamDirectServiceDomains(t *testing.T) {
	// 1. Verify steamserver.net and steamconnecttest.com are built-in direct in DefaultCNDomainSuffixes,
	// while Store & Community remain routed via proxy rules.
	for _, h := range []string{"cmp1-hkg1.steamserver.net", "ipv6check-http.steamserver.net", "steamconnecttest.com"} {
		if !model.MatchCNDomain(h, model.DefaultCNDomainSuffixes) {
			t.Fatalf("expected %q to match DefaultCNDomainSuffixes direct list", h)
		}
	}
	for _, h := range []string{"store.steampowered.com", "steamcommunity.com", "api.steampowered.com"} {
		if model.MatchCNDomain(h, model.DefaultCNDomainSuffixes) {
			t.Fatalf("expected %q NOT to match DefaultCNDomainSuffixes", h)
		}
	}

	// 2. Verify BuiltInDirectServiceDomains precedes subscription RuleChunks (even if a subscription contains
	// DOMAIN-KEYWORD,steam,PROXY) and TUN mode enables FakeIP (198.18.0.0/15 + cache_file.store_fakeip)
	// while keeping BypassApps, Corporate VPN Split-DNS, bypassDomains, and Windows NCSI ahead of dns-fakeip.
	parsedNodes, _, _, _, err := model.ParseClashSubscriptionFull(`
proxies:
  - name: "SG-Node"
    type: socks5
    server: 127.0.0.1
    port: 19091
`, "sub-fakeip")
	if err != nil {
		t.Fatal(err)
	}

	cfg := model.DefaultConfig()
	cfg.Enabled = true
	cfg.TunEnabled = true
	cfg.BypassApps = []model.SeriesApp{{AppName: "DirectGame", AppPath: "directgame.exe"}}
	cfg.Clash.Enabled = true
	cfg.Clash.Mode = "rule"
	cfg.Clash.ListenPort = 24820
	cfg.Clash.Nodes = parsedNodes
	cfg.Clash.CNDomainsCustomized = true
	cfg.Clash.CNDomains = []string{"cn"}
	cfg.Clash.RuleChunks = []model.ClashRuleChunk{
		{
			Action:  "proxy",
			Keyword: []string{"steam"},
			Suffix:  []string{"steamserver.net", "steamcommunity.com"},
		},
	}

	workDir := t.TempDir()
	env := netenv.EnvironmentSnapshot{
		PhysicalInterface: "WLAN 2",
		LocalSubnets:      []string{"10.0.0.0/8", "127.0.0.0/8", "192.168.0.0/16"},
		VPNTunnels: []netenv.VPNTunnelInfo{
			{
				Interface:  "utun7",
				Routes:     []string{"10.77.0.0/16"},
				DNSServers: []string{"10.77.0.1"},
				DNSDomains: []string{"corp.internal"},
			},
		},
	}

	sbMap, err := singbox.BuildConfigWithWorkDir(cfg, env, true, 24801, 24803, "sec456", "MyHomeIP|198.51.100.1/30", workDir)
	if err != nil {
		t.Fatalf("BuildConfigWithWorkDir failed: %v", err)
	}
	rawJSON, err := json.MarshalIndent(sbMap, "", "  ")
	if err != nil {
		t.Fatal(err)
	}

	// Check FakeIP server & experimental.cache_file.store_fakeip
	dnsObj := sbMap["dns"].(map[string]any)
	servers := dnsObj["servers"].([]map[string]any)
	hasFakeIPServer := false
	for _, s := range servers {
		if s["type"] == "fakeip" && s["tag"] == "dns-fakeip" && s["inet4_range"] == "198.18.0.0/15" {
			hasFakeIPServer = true
			break
		}
	}
	if !hasFakeIPServer {
		t.Fatalf("expected dns-fakeip server (198.18.0.0/15) in TUN config:\n%s", string(rawJSON))
	}
	expObj, _ := sbMap["experimental"].(map[string]any)
	cacheObj, _ := expObj["cache_file"].(map[string]any)
	if cacheObj == nil || cacheObj["enabled"] != true || cacheObj["store_fakeip"] != true {
		t.Fatalf("expected experimental.cache_file.store_fakeip=true, got %+v", expObj)
	}

	// Verify DNS rule precedence: myhomeipd, BypassApps, VPN Split-DNS, bypassDomains, and NCSI filter precede dns-fakeip!
	dnsRules := dnsObj["rules"].([]map[string]any)
	daemonDNSIdx, bypassAppDNSIdx, vpnDNSIdx, ncsiDNSIdx, httpsPredefIdx, fakeIPRuleIdx := -1, -1, -1, -1, -1, -1
	for i, dr := range dnsRules {
		b, _ := json.Marshal(dr)
		s := string(b)
		if strings.Contains(s, "myhomeipd") && dr["server"] == "dns-direct" && daemonDNSIdx < 0 {
			daemonDNSIdx = i
		}
		if strings.Contains(s, "directgame") && dr["server"] == "dns-direct" && bypassAppDNSIdx < 0 {
			bypassAppDNSIdx = i
		}
		if dr["server"] == "dns-vpn-utun7" && vpnDNSIdx < 0 {
			vpnDNSIdx = i
		}
		if strings.Contains(s, "msftncsi.com") && dr["server"] == "dns-direct" && ncsiDNSIdx < 0 {
			ncsiDNSIdx = i
		}
		if dr["action"] == "predefined" && strings.Contains(s, "HTTPS") && httpsPredefIdx < 0 {
			httpsPredefIdx = i
		}
		if dr["server"] == "dns-fakeip" && fakeIPRuleIdx < 0 {
			fakeIPRuleIdx = i
		}
	}
	if daemonDNSIdx < 0 || bypassAppDNSIdx < 0 || vpnDNSIdx < 0 || ncsiDNSIdx < 0 || httpsPredefIdx < 0 || fakeIPRuleIdx < 0 {
		t.Fatalf("missing expected FakeIP DNS rules (daemon=%d bypass=%d vpn=%d ncsi=%d https=%d fakeip=%d):\n%s",
			daemonDNSIdx, bypassAppDNSIdx, vpnDNSIdx, ncsiDNSIdx, httpsPredefIdx, fakeIPRuleIdx, string(rawJSON))
	}
	if !(daemonDNSIdx < fakeIPRuleIdx && bypassAppDNSIdx < fakeIPRuleIdx && vpnDNSIdx < fakeIPRuleIdx && ncsiDNSIdx < fakeIPRuleIdx && httpsPredefIdx < fakeIPRuleIdx) {
		t.Fatalf("expected direct/VPN/NCSI/HTTPS DNS rules before dns-fakeip (daemon=%d bypass=%d vpn=%d ncsi=%d https=%d fakeip=%d)",
			daemonDNSIdx, bypassAppDNSIdx, vpnDNSIdx, ncsiDNSIdx, httpsPredefIdx, fakeIPRuleIdx)
	}

	// Verify Route rule precedence: built-in steamserver.net + steamconnecttest.com -> direct-nic MUST precede subscription RuleChunks -> clash-select!
	routeRules := sbMap["route"].(map[string]any)["rules"].([]map[string]any)
	steamDirectIdx, subClashIdx := -1, -1
	for i, rr := range routeRules {
		b, _ := json.Marshal(rr)
		s := string(b)
		if rr["outbound"] == "direct-nic" && strings.Contains(s, "steamserver.net") && strings.Contains(s, "steamconnecttest.com") && steamDirectIdx < 0 {
			steamDirectIdx = i
		}
		if rr["outbound"] == "clash-select" && strings.Contains(s, "steamcommunity.com") && subClashIdx < 0 {
			subClashIdx = i
		}
	}
	if steamDirectIdx < 0 || subClashIdx < 0 || steamDirectIdx >= subClashIdx {
		t.Fatalf("expected built-in steamserver.net direct rule (idx=%d) strictly BEFORE subscription proxy rule (idx=%d):\n%s",
			steamDirectIdx, subClashIdx, string(rawJSON))
	}

	if sbBin := singbox.FindBinary(""); sbBin != "" {
		chkPath := filepath.Join(workDir, "sb-v234-fakeip-check.json")
		_ = os.WriteFile(chkPath, rawJSON, 0o600)
		if out, cErr := exec.Command(sbBin, "check", "-c", chkPath).CombinedOutput(); cErr != nil {
			t.Fatalf("sing-box check failed: %s (%v)", string(out), cErr)
		}
	}
}

func TestV235TarkovLauncherBuildBypassAndElevatedTaskXML(t *testing.T) {
	// 1. Verify WindowsAppInstallDir steps up across launcher/build/binaries/win64 without stepping into shared containers
	cases := []struct {
		in   string
		want string
	}{
		{
			in:   `H:\SteamLibrary\steamapps\common\Escape from Tarkov\launcher\BsgLauncher.exe`,
			want: `h:\steamlibrary\steamapps\common\escape from tarkov\`,
		},
		{
			in:   `H:\SteamLibrary\steamapps\common\Escape from Tarkov\build\EscapeFromTarkov.exe`,
			want: `h:\steamlibrary\steamapps\common\escape from tarkov\`,
		},
		{
			in:   `D:\Escape from Tarkov\launcher\BsgLauncher.exe`,
			want: `d:\escape from tarkov\`,
		},
		{
			in:   `H:\SteamLibrary\steamapps\common\PUBG\TslGame\Binaries\Win64\TslGame.exe`,
			want: `h:\steamlibrary\steamapps\common\pubg\tslgame\`,
		},
		{
			in:   `H:\SteamLibrary\steamapps\common\Dota 2\game\bin\win64\dota2.exe`,
			want: `h:\steamlibrary\steamapps\common\dota 2\`,
		},
		{
			in:   `H:\SteamLibrary\steamapps\common\Game\Game.exe`,
			want: `h:\steamlibrary\steamapps\common\game\`,
		},
		{
			in:   `D:\Games\Launcher\foo.exe`,
			want: `d:\games\launcher\`,
		},
		{
			in:   `C:\Users\Alice\bin\tool.exe`,
			want: `c:\users\alice\bin\`,
		},
		{
			in:   `C:\Windows\System32\curl.exe`,
			want: ``,
		},
	}
	for _, tc := range cases {
		if got := procmap.WindowsAppInstallDir(tc.in); got != tc.want {
			t.Fatalf("WindowsAppInstallDir(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	// 2. Verify selecting BsgLauncher.exe automatically bypasses EscapeFromTarkov.exe, EscapeFromTarkov_BE.exe,
	// and BEService_x64.exe in both Dispatcher (MatchesBypassApps) and sing-box TUN (process_path_regex),
	// while NOT matching sibling Steam games!
	bypass := []model.SeriesApp{
		{
			AppName: "BsgLauncher",
			AppPath: `H:\SteamLibrary\steamapps\common\Escape from Tarkov\launcher\BsgLauncher.exe`,
		},
	}
	mustMatch := []procmap.ProcessInfo{
		{ProcessName: "BsgLauncher.exe", ExecPath: `H:\SteamLibrary\steamapps\common\Escape from Tarkov\launcher\BsgLauncher.exe`},
		{ProcessName: "EscapeFromTarkov.exe", ExecPath: `H:\SteamLibrary\steamapps\common\Escape from Tarkov\build\EscapeFromTarkov.exe`},
		{ProcessName: "EscapeFromTarkov_BE.exe", ExecPath: `H:\SteamLibrary\steamapps\common\Escape from Tarkov\build\EscapeFromTarkov_BE.exe`},
		{ProcessName: "BEService_x64.exe", ExecPath: `H:\SteamLibrary\steamapps\common\Escape from Tarkov\build\BattlEye\BEService_x64.exe`},
	}
	for _, pi := range mustMatch {
		if ok, _ := procmap.MatchesBypassApps(pi, bypass); !ok {
			t.Fatalf("expected MatchesBypassApps=true for %+v", pi)
		}
	}
	mustNotMatch := []procmap.ProcessInfo{
		{ProcessName: "dota2.exe", ExecPath: `H:\SteamLibrary\steamapps\common\Dota 2\game\bin\win64\dota2.exe`},
		{ProcessName: "steam.exe", ExecPath: `C:\Program Files (x86)\Steam\steam.exe`},
	}
	for _, pi := range mustNotMatch {
		if ok, _ := procmap.MatchesBypassApps(pi, bypass); ok {
			t.Fatalf("expected MatchesBypassApps=false for sibling/unrelated app %+v", pi)
		}
	}

	parsedNodes, _, _, _, err := model.ParseClashSubscriptionFull(`
proxies:
  - name: "SG-1"
    type: socks5
    server: 198.51.100.10
    port: 1080
`, "sub-v235")
	if err != nil {
		t.Fatal(err)
	}
	cfg := model.DefaultConfig()
	cfg.Enabled = true
	cfg.TunEnabled = true
	cfg.BypassApps = bypass
	cfg.Clash.Enabled = true
	cfg.Clash.Nodes = parsedNodes
	workDir := t.TempDir()
	env := netenv.EnvironmentSnapshot{
		PhysicalInterface: "WLAN 2",
		LocalSubnets:      []string{"127.0.0.0/8", "192.168.0.0/16"},
	}
	sbMap, err := singbox.BuildConfigWithWorkDir(cfg, env, true, 24811, 24813, "sec789", "MyHomeIP|198.51.100.1/30", workDir)
	if err != nil {
		t.Fatalf("BuildConfigWithWorkDir failed: %v", err)
	}
	routeRules := sbMap["route"].(map[string]any)["rules"].([]map[string]any)
	matchedTarkovInTUN := false
	for _, rr := range routeRules {
		if rr["outbound"] != "direct-nic" {
			continue
		}
		rxs, ok := rr["process_path_regex"].([]string)
		if !ok {
			continue
		}
		for _, rx := range rxs {
			re, rErr := regexp.Compile(rx)
			if rErr != nil {
				t.Fatalf("invalid process_path_regex %q: %v", rx, rErr)
			}
			if re.MatchString(`H:\SteamLibrary\steamapps\common\Escape from Tarkov\build\EscapeFromTarkov.exe`) {
				matchedTarkovInTUN = true
			}
			if re.MatchString(`H:\SteamLibrary\steamapps\common\Dota 2\game\bin\win64\dota2.exe`) {
				t.Fatalf("process_path_regex %q unexpectedly matched sibling game Dota 2", rx)
			}
		}
	}
	if !matchedTarkovInTUN {
		t.Fatalf("expected TUN direct-nic process_path_regex to match build\\EscapeFromTarkov.exe")
	}

	// 3. Verify Windows persistent elevated Scheduled Task XML builder & <Command> parser
	exePath := `C:\Users\张三 & Admin\AppData\Local\Programs\MyHomeIP\myhomeipd.exe`
	cfgPath := `C:\Users\张三 & Admin\AppData\Roaming\MyHomeIP`
	homePath := `C:\Users\张三 & Admin`
	sbPath := `C:\Users\张三 & Admin\AppData\Local\Programs\MyHomeIP\sing-box.exe`
	xmlText := netenv.BuildWindowsElevatedTaskXML("S-1-5-21-1000-2000-3000-500", exePath, cfgPath, homePath, sbPath)
	for _, requiredFragment := range []string{
		"<RunLevel>HighestAvailable</RunLevel>",
		"<LogonType>InteractiveToken</LogonType>",
		"<MultipleInstancesPolicy>Parallel</MultipleInstancesPolicy>",
		"<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>",
		"<StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>",
		"<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>",
		"--wait-port-handoff",
	} {
		if !strings.Contains(xmlText, requiredFragment) {
			t.Fatalf("task XML missing %q:\n%s", requiredFragment, xmlText)
		}
	}
	if gotCmd := netenv.ExtractWindowsTaskXMLCommand(xmlText); gotCmd != exePath {
		t.Fatalf("ExtractWindowsTaskXMLCommand = %q, want %q", gotCmd, exePath)
	}
}

func TestV238DirectDNSUsesEncryptedDoH(t *testing.T) {
	parsedNodes, _, _, _, err := model.ParseClashSubscriptionFull(`
proxies:
  - name: "JP-01"
    type: socks5
    server: 198.51.100.10
    port: 1080
`, "sub-v238")
	if err != nil {
		t.Fatal(err)
	}
	cfg := model.DefaultConfig()
	cfg.TunEnabled = true
	cfg.Clash.Enabled = true
	cfg.Clash.Mode = "rule"
	cfg.Clash.Nodes = parsedNodes
	workDir := t.TempDir()
	sbCfg, err := singbox.BuildConfigWithWorkDir(
		cfg,
		netenv.EnvironmentSnapshot{PhysicalInterface: "Ethernet"},
		true,
		0,
		0,
		"",
		"",
		workDir,
	)
	if err != nil {
		t.Fatalf("BuildConfigWithWorkDir failed: %v", err)
	}
	dnsObj, _ := sbCfg["dns"].(map[string]any)
	servers, _ := dnsObj["servers"].([]map[string]any)
	var found bool
	for _, srv := range servers {
		if srv["tag"] != "dns-direct" {
			continue
		}
		found = true
		if srv["type"] != "https" || srv["server"] != "223.5.5.5" || srv["server_port"] != 443 || srv["path"] != "/dns-query" || srv["detour"] != "direct-nic" {
			t.Fatalf("unexpected dns-direct config: %#v", srv)
		}
	}
	if !found {
		t.Fatalf("dns-direct server not found in dns.servers")
	}

	if bin, bErr := exec.LookPath("sing-box"); bErr == nil && bin != "" {
		raw, _ := json.MarshalIndent(sbCfg, "", "  ")
		cfgFile := filepath.Join(workDir, "check-doh.json")
		if wErr := os.WriteFile(cfgFile, raw, 0o600); wErr != nil {
			t.Fatal(wErr)
		}
		out, cErr := exec.Command(bin, "check", "-c", cfgFile).CombinedOutput()
		if cErr != nil {
			t.Fatalf("sing-box check failed: %v (%s)", cErr, string(out))
		}
	}
}

func TestV239DirectDNSModesAndSanitizePhysicalDNS(t *testing.T) {
	// 1. SanitizePhysicalDNS rejects loopback, Fake-IP (198.18/15), TUN synthetic (198.51.100/24), link-local, unspecified
	gotDNS := netenv.SanitizePhysicalDNS([]string{
		"127.0.0.1, 0.0.0.0",
		"198.18.0.41",
		"198.19.12.34",
		"198.51.100.2",
		"169.254.10.1",
		"192.168.0.1; 10.10.0.53",
		"192.168.0.1",
		"114.114.114.114",
	})
	wantDNS := []string{"192.168.0.1", "10.10.0.53", "114.114.114.114"}
	if len(gotDNS) != len(wantDNS) {
		t.Fatalf("SanitizePhysicalDNS = %v, want %v", gotDNS, wantDNS)
	}
	for i := range wantDNS {
		if gotDNS[i] != wantDNS[i] {
			t.Fatalf("SanitizePhysicalDNS[%d] = %q, want %q", i, gotDNS[i], wantDNS[i])
		}
	}

	// 2. Verify ResolveDirectDNSServer & BuildConfigWithWorkDir across auto / doh / system + unreachable fallback
	parsedNodes, _, _, _, err := model.ParseClashSubscriptionFull(`
proxies:
  - name: "JP-01"
    type: socks5
    server: 198.51.100.10
    port: 1080
`, "sub-v239")
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name        string
		mode        string
		unreachable bool
		physDNS     []string
		wantType    string
		wantServer  string
		wantPort    int
		wantSummary string
	}{
		{
			name:        "auto-reachable",
			mode:        "auto",
			unreachable: false,
			physDNS:     []string{"192.168.0.1"},
			wantType:    "https",
			wantServer:  "223.5.5.5",
			wantPort:    443,
			wantSummary: "223.5.5.5 (DoH)",
		},
		{
			name:        "auto-captive-fallback-to-dhcp",
			mode:        "auto",
			unreachable: true,
			physDNS:     []string{"192.168.0.1"},
			wantType:    "udp",
			wantServer:  "192.168.0.1",
			wantPort:    53,
			wantSummary: "192.168.0.1 (系统)",
		},
		{
			name:        "doh-pinned-ignores-unreachable",
			mode:        "doh",
			unreachable: true,
			physDNS:     []string{"192.168.0.1"},
			wantType:    "https",
			wantServer:  "223.5.5.5",
			wantPort:    443,
			wantSummary: "223.5.5.5 (DoH)",
		},
		{
			name:        "system-uses-physical-dns",
			mode:        "system",
			unreachable: false,
			physDNS:     []string{"10.20.30.1"},
			wantType:    "udp",
			wantServer:  "10.20.30.1",
			wantPort:    53,
			wantSummary: "10.20.30.1 (系统)",
		},
		{
			name:        "system-empty-fallback-udp",
			mode:        "system",
			unreachable: false,
			physDNS:     nil,
			wantType:    "udp",
			wantServer:  "223.5.5.5",
			wantPort:    53,
			wantSummary: "223.5.5.5 (UDP)",
		},
	}

	workDir := t.TempDir()
	bin, _ := exec.LookPath("sing-box")

	for _, tc := range cases {
		cfg := model.DefaultConfig()
		cfg.TunEnabled = true
		cfg.DirectDNSMode = tc.mode
		cfg.Clash.Enabled = true
		cfg.Clash.Mode = "rule"
		cfg.Clash.Nodes = parsedNodes

		env := netenv.EnvironmentSnapshot{
			PhysicalInterface:    "Ethernet",
			PhysicalDNS:          tc.physDNS,
			DirectDoHUnreachable: tc.unreachable,
		}
		srv, summary := singbox.ResolveDirectDNSServer(cfg, env)
		if summary != tc.wantSummary {
			t.Fatalf("[%s] summary = %q, want %q", tc.name, summary, tc.wantSummary)
		}
		if srv["type"] != tc.wantType || srv["server"] != tc.wantServer || srv["server_port"] != tc.wantPort {
			t.Fatalf("[%s] unexpected srv = %#v", tc.name, srv)
		}

		sbCfg, bErr := singbox.BuildConfigWithWorkDir(cfg, env, true, 0, 0, "", "", workDir)
		if bErr != nil {
			t.Fatalf("[%s] BuildConfigWithWorkDir failed: %v", tc.name, bErr)
		}
		if bin != "" {
			raw, _ := json.MarshalIndent(sbCfg, "", "  ")
			cfgFile := filepath.Join(workDir, "check-"+tc.name+".json")
			if wErr := os.WriteFile(cfgFile, raw, 0o600); wErr != nil {
				t.Fatal(wErr)
			}
			if out, cErr := exec.Command(bin, "check", "-c", cfgFile).CombinedOutput(); cErr != nil {
				t.Fatalf("[%s] sing-box check failed: %v (%s)", tc.name, cErr, string(out))
			}
		}
	}

	// 3. Verify /api/settings persistence & /api/status effective_direct_dns field
	srvDir := t.TempDir()
	st, err := model.NewStore(srvDir)
	if err != nil {
		t.Fatal(err)
	}
	srv := daemon.NewServer(st, "", srvDir)
	defer srv.Shutdown()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	postBody := bytes.NewBufferString(`{"direct_dns_mode":"system"}`)
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/settings", postBody)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-MyHomeIP-Token", st.Token())
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/settings status = %d", resp.StatusCode)
	}
	if gotMode := model.EffectiveDirectDNSMode(st.Snapshot()); gotMode != model.DirectDNSModeSystem {
		t.Fatalf("persisted DirectDNSMode = %q, want %q", gotMode, model.DirectDNSModeSystem)
	}

	stReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/status", nil)
	stReq.Header.Set("X-MyHomeIP-Token", st.Token())
	stResp, err := http.DefaultClient.Do(stReq)
	if err != nil {
		t.Fatal(err)
	}
	defer stResp.Body.Close()
	var stMap map[string]any
	if err := json.NewDecoder(stResp.Body).Decode(&stMap); err != nil {
		t.Fatal(err)
	}
	effStr, _ := stMap["effective_direct_dns"].(string)
	if strings.TrimSpace(effStr) == "" || strings.Contains(effStr, "DoH") {
		t.Fatalf("expected non-DoH effective_direct_dns in system mode, got %q", effStr)
	}
}

func TestV2310TUNICMPDirectRoute(t *testing.T) {
	parsedNodes, _, _, _, err := model.ParseClashSubscriptionFull(`
proxies:
  - name: "JP-01"
    type: socks5
    server: 198.51.100.10
    port: 1080
`, "sub-v2310")
	if err != nil {
		t.Fatal(err)
	}

	for _, mode := range []string{"rule", "global"} {
		cfg := model.DefaultConfig()
		cfg.Enabled = true
		cfg.TunEnabled = true
		cfg.Clash.Enabled = true
		cfg.Clash.Mode = mode
		cfg.Clash.Nodes = parsedNodes

		workDir := t.TempDir()
		env := netenv.EnvironmentSnapshot{
			PhysicalInterface: "WLAN 2",
			LocalSubnets:      []string{"10.0.0.0/8", "127.0.0.0/8", "192.168.0.0/16"},
			VPNTunnels: []netenv.VPNTunnelInfo{
				{
					Interface: "Radmin VPN",
					Routes:    []string{"26.0.0.0/8"},
				},
			},
		}

		sbMap, err := singbox.BuildConfigWithWorkDir(cfg, env, true, 24831, 24833, "sec-icmp", "MyHomeIP|198.51.100.1/30", workDir)
		if err != nil {
			t.Fatalf("[%s] BuildConfigWithWorkDir failed: %v", mode, err)
		}
		rawJSON, err := json.MarshalIndent(sbMap, "", "  ")
		if err != nil {
			t.Fatal(err)
		}

		routeObj := sbMap["route"].(map[string]any)
		if routeObj["final"] != "clash-select" {
			t.Fatalf("[%s] expected route.final=clash-select, got %v", mode, routeObj["final"])
		}
		routeRules := routeObj["rules"].([]map[string]any)

		vpnIdx, icmpResolveIdx, icmpDirectIdx, firstProxyIdx := -1, -1, -1, -1
		for i, rr := range routeRules {
			if rr["outbound"] == "direct-vpn-Radmin VPN" && vpnIdx < 0 {
				vpnIdx = i
			}
			nets, _ := rr["network"].([]string)
			isTUN := false
			if inbs, ok := rr["inbound"].([]string); ok && len(inbs) == 1 && inbs[0] == "tun-myhomeip" {
				isTUN = true
			}
			if isTUN && len(nets) == 1 && nets[0] == "icmp" {
				if rr["action"] == "resolve" && rr["server"] == "dns-direct" && icmpResolveIdx < 0 {
					icmpResolveIdx = i
				}
				if rr["outbound"] == "direct-nic" && icmpDirectIdx < 0 {
					icmpDirectIdx = i
				}
			}
			if rr["outbound"] == "clash-select" && firstProxyIdx < 0 {
				// Ignore in-delay-probe auth_user rules, which target cnode-* rather than clash-select
				firstProxyIdx = i
			}
		}

		if vpnIdx < 0 || icmpResolveIdx < 0 || icmpDirectIdx < 0 || firstProxyIdx < 0 {
			t.Fatalf("[%s] missing expected route rules (vpn=%d icmpResolve=%d icmpDirect=%d firstProxy=%d):\n%s",
				mode, vpnIdx, icmpResolveIdx, icmpDirectIdx, firstProxyIdx, string(rawJSON))
		}
		if !(vpnIdx < icmpResolveIdx && icmpResolveIdx < icmpDirectIdx && icmpDirectIdx < firstProxyIdx) {
			t.Fatalf("[%s] unexpected ICMP rule ordering: vpn=%d icmpResolve=%d icmpDirect=%d firstProxy=%d",
				mode, vpnIdx, icmpResolveIdx, icmpDirectIdx, firstProxyIdx)
		}

		if sbBin := singbox.FindBinary(""); sbBin != "" {
			chkPath := filepath.Join(workDir, "sb-v2310-icmp-"+mode+".json")
			if wErr := os.WriteFile(chkPath, rawJSON, 0o600); wErr != nil {
				t.Fatal(wErr)
			}
			if out, cErr := exec.Command(sbBin, "check", "-c", chkPath).CombinedOutput(); cErr != nil {
				t.Fatalf("[%s] sing-box check failed: %s (%v)", mode, string(out), cErr)
			}
		}
	}
}

func TestResidentialPurityFailoverKillSwitchSimulateAndTrayState(t *testing.T) {
	// 1A: Residential IP Purity Classification
	if ipType, grade, _ := singbox.ClassifyASNAndOrg("AS7922", "Comcast Cable Communications", "Comcast Cable", "isp", false, false, false); ipType != "isp" || grade != "clean" {
		t.Fatalf("expected Comcast -> isp/clean, got %s/%s", ipType, grade)
	}
	if ipType, grade, _ := singbox.ClassifyASNAndOrg("AS21928", "T-Mobile USA", "T-Mobile USA, Inc.", "", false, false, true); ipType != "cellular" || grade != "clean" {
		t.Fatalf("expected T-Mobile -> cellular/clean, got %s/%s", ipType, grade)
	}
	if ipType, grade, _ := singbox.ClassifyASNAndOrg("AS14061", "DigitalOcean", "DigitalOcean, LLC", "hosting", true, false, false); ipType != "hosting" || grade != "risk" {
		t.Fatalf("expected DigitalOcean -> hosting/risk, got %s/%s", ipType, grade)
	}
	if ipType, grade, _ := singbox.ClassifyASNAndOrg("AS20473", "The Constant Company", "Vultr Holdings, LLC", "", false, false, false); ipType != "hosting" || grade != "risk" {
		t.Fatalf("expected Vultr heuristic -> hosting/risk, got %s/%s", ipType, grade)
	}

	// 1B: Primary-Sticky Failover + Strict Leak-Proof Kill Switch in Dispatcher (HTTP CONNECT & SOCKS5)
	// Primary mock: returns HTTP 502 Bad Gateway on HTTP CONNECT, or SOCKS5 0x01 failure on SOCKS5 CONNECT
	primaryLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer primaryLn.Close()
	go func() {
		for {
			c, err := primaryLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				b := make([]byte, 256)
				n, rErr := conn.Read(b)
				if rErr != nil || n == 0 {
					return
				}
				if b[0] == 0x05 {
					// SOCKS5 greeting -> no auth, then read CONNECT and reply 0x01 general failure
					_, _ = conn.Write([]byte{0x05, 0x00})
					_, _ = conn.Read(b)
					_, _ = conn.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
					return
				}
				_, _ = io.WriteString(conn, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
			}(c)
		}
	}()

	var backupAlive atomic.Bool
	backupAlive.Store(true)
	backupLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backupLn.Close()
	go func() {
		for {
			c, err := backupLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				b := make([]byte, 256)
				n, rErr := conn.Read(b)
				if rErr != nil || n == 0 {
					return
				}
				if !backupAlive.Load() {
					if b[0] == 0x05 {
						_, _ = conn.Write([]byte{0x05, 0x00})
						_, _ = conn.Read(b)
						_, _ = conn.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
						return
					}
					_, _ = io.WriteString(conn, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
					return
				}
				if b[0] == 0x05 {
					_, _ = conn.Write([]byte{0x05, 0x00})
					_, _ = conn.Read(b)
					_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x00, 0x50})
					_, _ = io.WriteString(conn, "BACKUP_RESIDENTIAL_SOCKS5_OK")
					return
				}
				_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\nBACKUP_RESIDENTIAL_HTTP_OK")
			}(c)
		}
	}()

	var clashHits atomic.Int32
	clashTrapLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer clashTrapLn.Close()
	go func() {
		for {
			c, err := clashTrapLn.Accept()
			if err != nil {
				return
			}
			clashHits.Add(1)
			go func(conn net.Conn) {
				defer conn.Close()
				b := make([]byte, 256)
				_, _ = conn.Read(b)
				_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\nFALLBACK_CLASH_OK")
			}(c)
		}
	}()

	dispLn, _ := net.Listen("tcp4", "127.0.0.1:0")
	dispPort := dispLn.Addr().(*net.TCPAddr).Port
	_ = dispLn.Close()

	disp := intercept.NewDispatcher()
	if err := disp.Start(dispPort); err != nil {
		t.Fatal(err)
	}
	defer disp.Stop()

	primPort := primaryLn.Addr().(*net.TCPAddr).Port
	backPort := backupLn.Addr().(*net.TCPAddr).Port
	clashPort := clashTrapLn.Addr().(*net.TCPAddr).Port

	proxies := []model.ResidentialProxy{
		{ID: "res-primary", Name: "US Primary", LocalPort: primPort},
		{ID: "res-backup", Name: "US Backup", LocalPort: backPort},
	}
	strictSeries := []model.Series{
		{
			ID:            "ser-claude",
			Name:          "Claude 模板",
			ProxyID:       "res-primary",
			BackupProxyID: "res-backup",
			FailMode:      model.SeriesFailModeStrict,
			Enabled:       true,
			Domains:       []string{"claude.ai"},
		},
	}
	cfgSnap := model.DefaultConfig()
	cfgSnap.Proxies = proxies
	cfgSnap.Series = strictSeries
	disp.UpdateRouting(nil, model.EffectiveDomainRules(cfgSnap), proxies, clashPort, clashPort, true)

	// Test 1B-a: HTTP CONNECT fails over from Primary -> Backup transparently on the very first request
	doHTTPConnect := func(host string) string {
		c, dErr := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", dispPort), 3*time.Second)
		if dErr != nil {
			t.Fatal(dErr)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		_, _ = fmt.Fprintf(c, "CONNECT %s:443 HTTP/1.1\r\nHost: %s:443\r\n\r\n", host, host)
		out, _ := io.ReadAll(c)
		return string(out)
	}
	gotHTTP := doHTTPConnect("claude.ai")
	if !strings.Contains(gotHTTP, "BACKUP_RESIDENTIAL_HTTP_OK") {
		t.Fatalf("expected transparent HTTP CONNECT failover to backup residential proxy, got %q", gotHTTP)
	}
	if !disp.IsProxyUnhealthy("res-primary") {
		t.Fatal("expected res-primary marked unhealthy after 502 failure")
	}

	// Test 1B-b: Reset unhealthy state and verify SOCKS5 CONNECT also fails over Primary -> Backup transparently
	disp.ClearProxyUnhealthy("res-primary")
	doSOCKS5Connect := func(host string) (byte, string) {
		c, dErr := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", dispPort), 3*time.Second)
		if dErr != nil {
			t.Fatal(dErr)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		_, _ = c.Write([]byte{0x05, 0x01, 0x00})
		greet := make([]byte, 2)
		if _, rErr := io.ReadFull(c, greet); rErr != nil {
			t.Fatal(rErr)
		}
		req := []byte{0x05, 0x01, 0x00, 0x03, byte(len(host))}
		req = append(req, []byte(host)...)
		req = append(req, 0x01, 0xbb)
		_, _ = c.Write(req)
		hdr := make([]byte, 4)
		if _, rErr := io.ReadFull(c, hdr); rErr != nil {
			t.Fatal(rErr)
		}
		// Drain bound addr (IPv4 4 bytes + 2 port bytes)
		drain := make([]byte, 6)
		_, _ = io.ReadFull(c, drain)
		rest, _ := io.ReadAll(c)
		return hdr[1], string(rest)
	}
	repCode, gotS5 := doSOCKS5Connect("claude.ai")
	if repCode != 0x00 || gotS5 != "BACKUP_RESIDENTIAL_SOCKS5_OK" {
		t.Fatalf("expected SOCKS5 failover to backup (0x00), got code=0x%02x payload=%q", repCode, gotS5)
	}

	// Test 1B-c: Strict Kill Switch when BOTH Primary and Backup fail -> MUST block (502 / 0x05) and NEVER touch Clash trap!
	backupAlive.Store(false)
	gotBlocked := doHTTPConnect("claude.ai")
	if !strings.Contains(gotBlocked, "502") || clashHits.Load() != 0 {
		t.Fatalf("expected strict kill switch 502 with 0 clash hits, got resp=%q clashHits=%d", gotBlocked, clashHits.Load())
	}
	repBlocked, _ := doSOCKS5Connect("claude.ai")
	if repBlocked == 0x00 || clashHits.Load() != 0 {
		t.Fatalf("expected strict kill switch SOCKS5 rejection with 0 clash hits, got code=0x%02x clashHits=%d", repBlocked, clashHits.Load())
	}
	foundKillSwitchEvent := false
	for _, ev := range disp.Stats().RecentEvents {
		if strings.Contains(ev.ProxyName, "防泄漏熔断阻断") {
			foundKillSwitchEvent = true
			break
		}
	}
	if !foundKillSwitchEvent {
		t.Fatalf("expected 防泄漏熔断阻断 event recorded in Dispatcher RecentEvents, got %+v", disp.Stats().RecentEvents)
	}

	// Test 1B-d: Optional fallback_proxy policy falls back to Clash when residential nodes fail
	cfgSnap.Series[0].FailMode = model.SeriesFailModeFallbackProxy
	disp.UpdateRouting(nil, model.EffectiveDomainRules(cfgSnap), proxies, clashPort, clashPort, true)
	gotFallback := doHTTPConnect("claude.ai")
	if !strings.Contains(gotFallback, "FALLBACK_CLASH_OK") || clashHits.Load() == 0 {
		t.Fatalf("expected fallback_proxy mode to route via Clash on residential failure, got resp=%q clashHits=%d", gotFallback, clashHits.Load())
	}

	// Test 1B-e: sing-box config generation with BackupProxyID selector + strict missing-proxy Kill Switch passes `sing-box check`
	if sbBin := singbox.FindBinary(""); sbBin != "" {
		workDir := t.TempDir()
		sbCfgModel := model.DefaultConfig()
		sbCfgModel.Enabled = true
		sbCfgModel.TunEnabled = true
		sbCfgModel.Proxies = []model.ResidentialProxy{
			{ID: "res-p", Name: "US Primary", Protocol: "socks5", Server: "198.51.100.10", Port: 10800, LocalPort: 24911},
			{ID: "res-b", Name: "US Backup", Protocol: "socks5", Server: "198.51.100.11", Port: 10800, LocalPort: 24912},
		}
		sbCfgModel.Series = []model.Series{
			{
				ID:            "ser-ha",
				Name:          "HA Template",
				ProxyID:       "res-p",
				BackupProxyID: "res-b",
				FailMode:      model.SeriesFailModeStrict,
				Enabled:       true,
				Domains:       []string{"claude.ai"},
			},
			{
				ID:       "ser-dead-strict",
				Name:     "Broken Strict Template",
				ProxyID:  "res-deleted",
				FailMode: model.SeriesFailModeStrict,
				Enabled:  true,
				Domains:  []string{"strict-locked.example.org"},
			},
		}
		env := netenv.EnvironmentSnapshot{
			PhysicalInterface: "en0",
			LocalSubnets:      []string{"127.0.0.0/8", "192.168.0.0/16"},
		}
		sbMap, bErr := singbox.BuildConfigWithWorkDir(sbCfgModel, env, true, 24901, 24903, "sec-ha", "", workDir)
		if bErr != nil {
			t.Fatalf("BuildConfigWithWorkDir(HA + KillSwitch) failed: %v", bErr)
		}
		rawSB, _ := json.MarshalIndent(sbMap, "", "  ")
		if !strings.Contains(string(rawSB), `"out-ser-ser-ha"`) || !strings.Contains(string(rawSB), `"dns-ser-ser-ha"`) {
			t.Fatalf("expected out-ser-ser-ha selector and dns-ser-ser-ha DNS server in config:\n%s", string(rawSB))
		}
		chkFile := filepath.Join(workDir, "sb-ha-killswitch.json")
		if wErr := os.WriteFile(chkFile, rawSB, 0o600); wErr != nil {
			t.Fatal(wErr)
		}
		if out, cErr := exec.Command(sbBin, "check", "-c", chkFile).CombinedOutput(); cErr != nil {
			t.Fatalf("sing-box check failed for HA + KillSwitch config: %s (%v)", string(out), cErr)
		}
	}

	// 3A & 3B: /api/simulate Full-Chain Route Simulator + /api/tray-state Fast Status Endpoint
	tmpDir := t.TempDir()
	store, err := model.NewStore(tmpDir)
	if err != nil {
		t.Fatal(err)
	}
	dLn2, _ := net.Listen("tcp4", "127.0.0.1:0")
	dPort2 := dLn2.Addr().(*net.TCPAddr).Port
	_ = dLn2.Close()

	simNodes, _, _, err := model.ParseClashSubscriptionContent("vless://00000000-0000-4000-8000-000000000001@203.0.113.88:443?security=tls#HK-BGP-01", "sub-sim")
	if err != nil || len(simNodes) == 0 {
		t.Fatalf("ParseClashSubscriptionContent failed: %v", err)
	}

	_, err = store.Update(func(c *model.AppConfig) error {
		c.Enabled = true
		c.DispatcherPort = dPort2
		c.BypassApps = []model.SeriesApp{
			{AppName: "WeChat", AppPath: "/Applications/WeChat.app"},
		}
		c.Clash.Enabled = true
		c.Clash.Mode = "rule"
		c.Clash.SelectedNodeID = simNodes[0].ID
		c.Clash.Nodes = simNodes
		c.Proxies = []model.ResidentialProxy{
			{ID: "res-us1", Name: "US ATT Home", Protocol: "socks5", Server: "198.51.100.21", Port: 10800, LocalPort: 24921, TransitMode: model.TransitModeClash},
			{ID: "res-us2", Name: "US Verizon Backup", Protocol: "socks5", Server: "198.51.100.22", Port: 10800, LocalPort: 24922},
		}
		c.Series = []model.Series{
			{
				ID:            "ser-ai",
				Name:          "Anthropic 模板",
				ProxyID:       "res-us1",
				BackupProxyID: "res-us2",
				FailMode:      model.SeriesFailModeStrict,
				Enabled:       true,
				Domains:       []string{"claude.ai", "anthropic.com"},
			},
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	sbBin := singbox.FindBinary("")
	if sbBin == "" {
		sbBin = "/nonexistent-singbox"
	}
	srv := daemon.NewServer(store, sbBin, tmpDir)
	defer srv.Shutdown()
	handler := srv.Handler()

	callAPI := func(method, path string, payload any) (int, map[string]any, time.Duration) {
		var bodyReader io.Reader
		if payload != nil {
			b, _ := json.Marshal(payload)
			bodyReader = bytes.NewReader(b)
		}
		req := httptest.NewRequest(method, path, bodyReader)
		req.Header.Set("X-MyHomeIP-Token", store.Token())
		rec := httptest.NewRecorder()
		t0 := time.Now()
		handler.ServeHTTP(rec, req)
		elapsed := time.Since(t0)
		var res map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &res)
		return rec.Code, res, elapsed
	}

	// 3B: /api/tray-state sub-millisecond snapshot
	code, trayRes, trayElapsed := callAPI(http.MethodGet, "/api/tray-state", nil)
	if code != http.StatusOK {
		t.Fatalf("GET /api/tray-state failed (%d): %+v", code, trayRes)
	}
	if trayElapsed > 50*time.Millisecond {
		t.Fatalf("expected /api/tray-state < 50ms, took %v", trayElapsed)
	}
	if trayRes["res_enabled"] != true || trayRes["clash_enabled"] != true || trayRes["clash_mode"] != "rule" || int(trayRes["enabled_series_count"].(float64)) != 1 {
		t.Fatalf("unexpected /api/tray-state snapshot: %+v", trayRes)
	}

	// 3A-1: Priority 0b Forced-Direct App bypasses even residential template domains
	code, simBypass, _ := callAPI(http.MethodPost, "/api/simulate", map[string]any{
		"target":   "https://claude.ai/chats",
		"app_path": "/Applications/WeChat.app",
	})
	if code != http.StatusOK || simBypass["category"] != "direct" {
		t.Fatalf("expected WeChat forced-direct category=direct, got (%d) %+v", code, simBypass)
	}

	// 3A-2: Priority 1b Residential Template domain -> residential with transit + backup + strict kill-switch hops
	code, simRes, _ := callAPI(http.MethodPost, "/api/simulate", map[string]any{
		"target": "https://api.claude.ai/v1/messages",
	})
	if code != http.StatusOK || simRes["category"] != "residential" || !strings.Contains(fmt.Sprint(simRes["matched_rule"]), "Anthropic 模板") {
		t.Fatalf("expected api.claude.ai -> residential (Anthropic 模板), got (%d) %+v", code, simRes)
	}
	if !strings.Contains(fmt.Sprint(simRes["fail_policy"]), "US Verizon Backup") || !strings.Contains(fmt.Sprint(simRes["fail_policy"]), "防泄漏熔断") {
		t.Fatalf("expected fail_policy to mention US Verizon Backup and 防泄漏熔断, got %+v", simRes)
	}

	// 3A-3: Domestic domain -> direct
	code, simCN, _ := callAPI(http.MethodPost, "/api/simulate", map[string]any{
		"target": "www.douyin.com",
	})
	if code != http.StatusOK || simCN["category"] != "direct" {
		t.Fatalf("expected www.douyin.com -> direct, got (%d) %+v", code, simCN)
	}

	// 3A-4: Overseas domain -> general proxy
	code, simOverseas, _ := callAPI(http.MethodPost, "/api/simulate", map[string]any{
		"target": "en.wikipedia.org",
	})
	if code != http.StatusOK || simOverseas["category"] != "proxy" {
		t.Fatalf("expected en.wikipedia.org -> proxy, got (%d) %+v", code, simOverseas)
	}
}

func TestClashYAMLNullShortIDSelfHealAndTuicAnyTLSSingBoxCheck(t *testing.T) {
	// 1. Inline flow-map + multi-line YAML with YAML null scalars (flow: null, short-id: null, short-id: ~, odd-length hex),
	// plus tuic (alpn inline & multiline) and anytls protocols.
	subYAML := `
proxies:
  - { name: JP-VLESS-NullShortID, type: vless, server: 198.51.100.13, port: 11133, uuid: 00000000-0000-4000-8000-000000000001, alterId: 0, cipher: auto, udp: true, flow: null, encryption: none, tls: true, skip-cert-verify: true, servername: ocsp2.apple.com, reality-opts: { public-key: m1f5L7K4jR9x2Q8vN3pW6tY0zA1bC4dE7fG8hI9jK0A, short-id: null }, client-fingerprint: edge, network: tcp }
  - { name: JP-VLESS-OddShortID, type: vless, server: 198.51.100.14, port: 11134, uuid: 00000000-0000-4000-8000-000000000002, flow: ~, tls: true, servername: example.com, reality-opts: { public-key: m1f5L7K4jR9x2Q8vN3pW6tY0zA1bC4dE7fG8hI9jK0A, short-id: a }, client-fingerprint: chrome, network: tcp }
  - { name: JP-TUIC-Inline, type: tuic, server: 198.51.100.15, port: 11131, udp: true, uuid: 00000000-0000-4000-8000-000000000003, password: 00000000-0000-4000-8000-000000000003, skip-cert-verify: true, sni: swdist.apple.com, alpn: [h3, h2, http/1.1], congestion-controller: bbr, udp-relay-mode: native }
  - name: US-TUIC-Multiline
    type: tuic
    server: 198.51.100.16
    port: 443
    alpn:
      - h3
      - h2
    uuid: 00000000-0000-4000-8000-000000000004
    password: tuic-secret
    sni: example.com
    congestion-controller: bbr_meta_v2
    udp-relay-mode: quic
  - { name: HK-AnyTLS-01, type: anytls, server: 198.51.100.17, port: 21121, password: 00000000-0000-4000-8000-000000000005, udp: true, sni: gw.example.com }
  - { name: JP-HY2-NullUpDown, server: 198.51.100.18, port: 20858, sni: hy2.example.com, up: null, down: null, skip-cert-verify: false, ports: 20000-22000, hop-interval: 60, type: hysteria2, password: 00000000-0000-4000-8000-000000000006, obfs: salamander, obfs-password: null }
`
	nodes, _, _, _, err := model.ParseClashSubscriptionFull(subYAML, "sub-null-fix")
	if err != nil {
		t.Fatalf("ParseClashSubscriptionFull failed: %v", err)
	}
	if len(nodes) != 6 {
		t.Fatalf("expected all 6 nodes (vless x2, tuic x2, anytls x1, hysteria2 x1), got %d: %+v", len(nodes), nodes)
	}

	// Verify URI round-trip for every node including tuic:// and anytls://
	carriers := daemon.ExtractCarriersFromClashYAML(subYAML)
	if len(carriers) != 6 {
		t.Fatalf("expected 6 transit carriers extracted, got %d", len(carriers))
	}
	for i, c := range carriers {
		ob, bErr := model.BuildTransitOutbound(c.URI, fmt.Sprintf("tr-%d", i), "en0")
		if bErr != nil || ob == nil {
			t.Fatalf("BuildTransitOutbound(%q) failed: %v", c.URI, bErr)
		}
	}

	// 2. Simulate an already-persisted legacy dirty node on disk ("flow": "null", "short_id": "null", "fingerprint": "null")
	dirtyNode := model.ClashNode{
		ID:       "cnode-legacy-dirty",
		SubID:    "sub-null-fix",
		Name:     "Legacy-Dirty-VLESS",
		Protocol: "vless",
		Server:   "198.51.100.99",
		Port:     443,
		Outbound: map[string]any{
			"type":        "vless",
			"server":      "198.51.100.99",
			"server_port": 443,
			"uuid":        "00000000-0000-4000-8000-000000000099",
			"flow":        "null",
			"tls": map[string]any{
				"enabled":     true,
				"server_name": "null",
				"utls":        map[string]any{"enabled": true, "fingerprint": "null"},
				"reality": map[string]any{
					"enabled":    true,
					"public_key": "m1f5L7K4jR9x2Q8vN3pW6tY0zA1bC4dE7fG8hI9jK0A",
					"short_id":   "null",
				},
			},
		},
	}

	cfg := model.DefaultConfig()
	cfg.Enabled = true
	cfg.TunEnabled = true
	cfg.Clash.Enabled = true
	cfg.Clash.Mode = "rule"
	cfg.Clash.ActiveSubID = "sub-null-fix"
	allNodes := append(append([]model.ClashNode(nil), nodes...), dirtyNode)
	cfg.Clash.Nodes = allNodes
	cfg.Clash.Subscriptions = []model.ClashSubscription{
		{ID: "sub-null-fix", Name: "TestSub", Nodes: allNodes, NodeCount: len(allNodes)},
	}
	model.NormalizeClashConfig(&cfg.Clash)

	// Verify dirty node was self-healed in place
	healed := cfg.Clash.Nodes[len(cfg.Clash.Nodes)-1].Outbound
	if _, hasFlow := healed["flow"]; hasFlow {
		t.Fatalf("expected dirty flow=\"null\" removed, got %+v", healed)
	}
	healedTLS := healed["tls"].(map[string]any)
	if healedTLS["server_name"] != "198.51.100.99" {
		t.Fatalf("expected dirty server_name=\"null\" replaced with server host, got %v", healedTLS["server_name"])
	}
	if utlsMap, ok := healedTLS["utls"].(map[string]any); !ok || utlsMap["fingerprint"] != "chrome" {
		t.Fatalf("expected dirty Reality utls fingerprint=\"null\" healed to \"chrome\", got %+v", healedTLS)
	}
	if sid := healedTLS["reality"].(map[string]any)["short_id"]; sid != "" {
		t.Fatalf("expected dirty reality short_id=\"null\" normalized to empty string, got %q", sid)
	}

	if sbBin := singbox.FindBinary(""); sbBin != "" {
		workDir := t.TempDir()
		env := netenv.EnvironmentSnapshot{
			PhysicalInterface: "en0",
			LocalSubnets:      []string{"127.0.0.0/8", "192.168.0.0/16"},
		}
		sbMap, bErr := singbox.BuildConfigWithWorkDir(cfg, env, true, 24951, 24953, "sec-null", "", workDir)
		if bErr != nil {
			t.Fatalf("BuildConfigWithWorkDir failed: %v", bErr)
		}
		rawJSON, _ := json.MarshalIndent(sbMap, "", "  ")
		chkPath := filepath.Join(workDir, "sb-null-tuic-anytls.json")
		if wErr := os.WriteFile(chkPath, rawJSON, 0o600); wErr != nil {
			t.Fatal(wErr)
		}
		if out, cErr := exec.Command(sbBin, "--disable-color", "check", "-c", chkPath).CombinedOutput(); cErr != nil {
			t.Fatalf("sing-box check failed: %s (%v)", string(out), cErr)
		}
	}
}

func TestSmartClashAutoHTTPSProbeAndFailover(t *testing.T) {
	// 1. Real TLS 1.2/1.3 + HTTP/1.1 Keep-Alive SOCKS5 unified-delay probe & TLS-reset rejection
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(20 * time.Millisecond)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer tlsSrv.Close()
	tlsAddr := tlsSrv.Listener.Addr().(*net.TCPAddr)

	socksLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socksLn.Close()

	go func() {
		for {
			client, aErr := socksLn.Accept()
			if aErr != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				var greet [3]byte
				if _, rErr := io.ReadFull(c, greet[:]); rErr != nil || greet[0] != 0x05 {
					return
				}
				_, _ = c.Write([]byte{0x05, 0x02})
				var verULen [2]byte
				if _, rErr := io.ReadFull(c, verULen[:]); rErr != nil {
					return
				}
				uBuf := make([]byte, verULen[1])
				_, _ = io.ReadFull(c, uBuf)
				var pLen [1]byte
				_, _ = io.ReadFull(c, pLen[:])
				pBuf := make([]byte, pLen[0])
				_, _ = io.ReadFull(c, pBuf)
				if string(pBuf) != "sec-https" {
					_, _ = c.Write([]byte{0x01, 0x01})
					return
				}
				_, _ = c.Write([]byte{0x01, 0x00})

				// Read SOCKS5 CONNECT header
				var hdr [4]byte
				if _, rErr := io.ReadFull(c, hdr[:]); rErr != nil {
					return
				}
				switch hdr[3] {
				case 0x01:
					var skip [6]byte
					_, _ = io.ReadFull(c, skip[:])
				case 0x03:
					var dlen [1]byte
					_, _ = io.ReadFull(c, dlen[:])
					skip := make([]byte, int(dlen[0])+2)
					_, _ = io.ReadFull(c, skip)
				default:
					return
				}

				user := string(uBuf)
				if user == "cnode-hk-reset" {
					// Simulate broken HK relay that accepts SOCKS5/TCP but resets mid-TLS handshake
					_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 1, 187})
					var clientHello [16]byte
					_, _ = c.Read(clientHello[:])
					return
				}

				// Healthy node: simulate 120ms outer tunnel cold setup, then forward TLS bytes cleanly
				time.Sleep(120 * time.Millisecond)
				up, dErr := net.Dial("tcp4", fmt.Sprintf("127.0.0.1:%d", tlsAddr.Port))
				if dErr != nil {
					return
				}
				defer up.Close()
				_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 1, 187})

				done := make(chan struct{}, 2)
				go func() { _, _ = io.Copy(up, c); done <- struct{}{} }()
				go func() { _, _ = io.Copy(c, up); done <- struct{}{} }()
				<-done
			}(client)
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	clientTLS := &tls.Config{InsecureSkipVerify: true}

	if _, _, ok := singbox.ProbeHTTPSDelaySOCKS5Target(ctx, socksLn.Addr().String(), "cnode-hk-reset", "sec-https", "cp.cloudflare.com", tlsAddr.Port, "/generate_204", clientTLS); ok {
		t.Fatal("expected TLS-resetting HK node to be rejected by ProbeHTTPSDelaySOCKS5Target")
	}

	warmMs, coldMs, ok := singbox.ProbeHTTPSDelaySOCKS5Target(ctx, socksLn.Addr().String(), "cnode-us01", "sec-https", "cp.cloudflare.com", tlsAddr.Port, "/generate_204", clientTLS)
	if !ok || warmMs < 12 || warmMs > 110 || coldMs < 120 {
		t.Fatalf("expected healthy HTTPS warm RTT ~20ms and cold >=120ms, got ok=%v warm=%dms cold=%dms", ok, warmMs, coldMs)
	}

	// 2. Dual-HTTPS scoring, fake-alive rejection, cold-stall penalty, quarantine & anti-flap hysteresis
	nodes := []model.ClashNode{
		{ID: "cnode-banner", Name: "剩余流量：88.5 GB", Protocol: "vless", Server: "info.example.com", Port: 443},
		{ID: "cnode-hk1", Name: "🇭🇰香港高速01|BGP", Protocol: "vless", Server: "hk1.example.com", Port: 443, LatencyMs: 48},
		{ID: "cnode-hk-lossy", Name: "🇭🇰香港高速02|丢包", Protocol: "vless", Server: "hk2.example.com", Port: 443, LatencyMs: 55},
		{ID: "cnode-sg1", Name: "🇸🇬新加坡高速01", Protocol: "vless", Server: "sg-shared.example.com", Port: 443, LatencyMs: 70},
		{ID: "cnode-sg2-dup", Name: "🇸🇬新加坡高速02", Protocol: "vless", Server: "sg-shared.example.com", Port: 443, LatencyMs: 72},
		{ID: "cnode-us1", Name: "🇺🇸美国01|流媒体|0.1x", Protocol: "hysteria2", Server: "us1.example.com", Port: 443, LatencyMs: 175},
	}

	mockProber := func(_ context.Context, n model.ClashNode, stage int) (int64, int64, bool) {
		switch n.ID {
		case "cnode-hk1":
			// Fake-alive node: fails Cloudflare HTTPS (stage 0), would have passed Google (stage 1)
			if stage == 0 {
				return -1, -1, false
			}
			return 45, 120, true
		case "cnode-hk-lossy":
			// Packet-lossy node: 55ms warm RTT, but 2800ms cold TCP/TLS retransmission stall (+500ms penalty)
			return 55, 2800, true
		case "cnode-sg1", "cnode-sg2-dup":
			return 72, 260, true
		case "cnode-us1":
			return 165, 380, true
		default:
			return -1, -1, false
		}
	}

	dec, err := singbox.EvaluateOptimalClashNodeWithProber(ctx, "cnode-hk1", nodes, nil, 28, mockProber)
	if err != nil || !dec.Success {
		t.Fatalf("EvaluateOptimalClashNodeWithProber failed: %v / %+v", err, dec)
	}
	if dec.WinnerNode.ID != "cnode-sg1" && dec.WinnerNode.ID != "cnode-sg2-dup" {
		t.Fatalf("expected clean SG node to beat fake-alive HK1 and cold-stalled HK2, got winner=%+v", dec.WinnerNode)
	}
	if dec.Latencies["cnode-hk1"] != -1 {
		t.Fatalf("expected fake-alive cnode-hk1 latency=-1, got %d", dec.Latencies["cnode-hk1"])
	}
	if len(dec.Backups) == 0 || dec.Backups[0].ID != "cnode-us1" {
		t.Fatalf("expected clean cnode-us1 ranked #1 in warm Backups ahead of cold-stalled HK2, got %+v", dec.Backups)
	}

	// Anti-flap hysteresis: healthy incumbent cnode-sg1 (72ms) should NOT switch to a marginal 60ms node (<35ms diff)
	nodesWithMarginal := append(append([]model.ClashNode(nil), nodes...), model.ClashNode{
		ID: "cnode-tw1", Name: "🇨🇳台湾高速01", Protocol: "vless", Server: "tw1.example.com", Port: 443,
	})
	decHyst, err := singbox.EvaluateOptimalClashNodeWithProber(ctx, dec.WinnerNode.ID, nodesWithMarginal, nil, 28, func(c context.Context, n model.ClashNode, stage int) (int64, int64, bool) {
		if n.ID == "cnode-tw1" {
			return 60, 240, true
		}
		return mockProber(c, n, stage)
	})
	if err != nil || !decHyst.Success || decHyst.Switched || decHyst.WinnerNode.ID != dec.WinnerNode.ID {
		t.Fatalf("expected hysteresis to keep incumbent %s over marginal 60ms challenger, got %+v", dec.WinnerNode.ID, decHyst)
	}

	// 3. Server gateway quarantine (isolates both cnode-sg1 AND sibling cnode-sg2-dup sharing sg-shared.example.com:443)
	store, err := model.NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	srv := daemon.NewServer(store, "", t.TempDir())
	srv.QuarantineClashNode("cnode-sg1", nodes)
	if qCnt := srv.ActiveClashQuarantinedNodeCount(nodes, time.Now().Unix()); qCnt != 2 {
		t.Fatalf("expected quarantining cnode-sg1 to isolate both sibling nodes on sg-shared.example.com:443 (count=2), got %d", qCnt)
	}
	qMap := srv.ActiveClashQuarantineMap(time.Now().Unix())
	decAfterQ, err := singbox.EvaluateOptimalClashNodeWithProber(ctx, "cnode-sg1", nodes, qMap, 28, mockProber)
	if err != nil || !decAfterQ.Success || decAfterQ.WinnerNode.ID != "cnode-us1" {
		t.Fatalf("expected quarantine on sg-shared.example.com:443 to fail over cleanly to cnode-us1, got %+v (err=%v)", decAfterQ, err)
	}

	// Safety valve: if ALL nodes are temporarily quarantined (e.g. brief local Wi-Fi drop), candidates are still probed
	srv.QuarantineClashNode("cnode-hk1", nodes)
	srv.QuarantineClashNode("cnode-hk-lossy", nodes)
	srv.QuarantineClashNode("cnode-us1", nodes)
	allQ := srv.ActiveClashQuarantineMap(time.Now().Unix())
	candsSafety := singbox.SelectClashAutoCandidates("", nodes, allQ, 28)
	if len(candsSafety) == 0 {
		t.Fatal("expected safety fallback to lift quarantine when 100% of gateways were quarantined")
	}

	// 4. Verify mutating AutoNodeID / AutoNodeName / AutoLatencyMs keeps sing-box-runtime.json byte-identical
	cfg := model.DefaultConfig()
	cfg.Clash.Enabled = true
	cfg.Clash.Mode = "rule"
	cfg.Clash.SelectedNodeID = model.ClashAutoNodeID
	parsed, _, _, _, pErr := model.ParseClashSubscriptionFull(`
proxies:
  - name: "SG-01"
    type: socks5
    server: 198.51.100.31
    port: 1080
  - name: "US-01"
    type: socks5
    server: 198.51.100.32
    port: 1080
`, "sub-smart")
	if pErr != nil {
		t.Fatal(pErr)
	}
	cfg.Clash.Nodes = parsed
	workDir := t.TempDir()
	env := netenv.EnvironmentSnapshot{PhysicalInterface: "en0"}
	sb1, err := singbox.BuildConfigWithWorkDir(cfg, env, false, 24801, 24803, "sec-smart", "", workDir)
	if err != nil {
		t.Fatal(err)
	}
	raw1, _ := json.MarshalIndent(sb1, "", "  ")

	cfg2 := cfg
	cfg2.Clash.AutoNodeID = parsed[1].ID
	cfg2.Clash.AutoNodeName = parsed[1].Name
	cfg2.Clash.AutoLatencyMs = 165
	cfg2.Clash.AutoCheckedAt = "16:35:00"
	sb2, err := singbox.BuildConfigWithWorkDir(cfg2, env, false, 24801, 24803, "sec-smart", "", workDir)
	if err != nil {
		t.Fatal(err)
	}
	raw2, _ := json.MarshalIndent(sb2, "", "  ")
	if string(raw1) != string(raw2) {
		t.Fatal("expected AutoNodeID/AutoLatencyMs updates NOT to alter sing-box-runtime.json hash")
	}

	// 5. Verify surgical Clash connection severing spares independent residential transits, direct traffic, and VPN
	if !singbox.ShouldSeverOnClashSwitch([]string{"cnode-hk1", "clash-select"}, "cnode-hk1") {
		t.Fatal("expected clash-select connection to be severed on Clash failover")
	}
	if !singbox.ShouldSeverOnClashSwitch([]string{"cnode-hk1", "res-transit-p1"}, "cnode-hk1") {
		t.Fatal("expected residential transit pinned to the failed cnode-hk1 gateway to be severed")
	}
	if singbox.ShouldSeverOnClashSwitch([]string{"cnode-us1", "res-transit-p1", "out-p1"}, "cnode-hk1") {
		t.Fatal("expected residential connection on healthy independent transit cnode-us1 NOT to be severed")
	}
	if singbox.ShouldSeverOnClashSwitch([]string{"direct-nic", "out-p2"}, "cnode-hk1") ||
		singbox.ShouldSeverOnClashSwitch([]string{"direct-vpn-utun5"}, "cnode-hk1") {
		t.Fatal("expected direct-nic and VPN connections NOT to be severed on Clash failover")
	}

	// 6. Verify anytls protocol receives modern multiplexed candidate priority ahead of plain socks/http
	anytlsVsSocks := []model.ClashNode{
		{ID: "cnode-socks", Name: "HK-SOCKS", Protocol: "socks", Server: "198.51.100.41", Port: 1080},
		{ID: "cnode-anytls", Name: "HK-AnyTLS", Protocol: "anytls", Server: "198.51.100.42", Port: 443},
	}
	rankedCands := singbox.SelectClashAutoCandidates("", anytlsVsSocks, nil, 1)
	if len(rankedCands) != 1 || rankedCands[0].ID != "cnode-anytls" {
		t.Fatalf("expected anytls node ranked ahead of plain socks node, got %+v", rankedCands)
	}
}

func TestWindowsLockFreeCoreSwitchAndLegacyWinTunDetection(t *testing.T) {
	// 1. Legacy traffic-box v1.0.0..v1.0.3 static WinTun GUID + deterministic sing-tun GUIDs must be recognized,
	// while unrelated third-party WinTun adapters (Tailscale/Clash/WireGuard) remain untouched.
	if !singbox.IsMyHomeIPWinTunDevice(`SWD\WINTUN\{74726166-6669-6362-6F78-000120260300}`, "Wintun", "Unknown Adapter", "Wintun Userspace Tunnel") {
		t.Fatal("expected legacy traffic-box WinTun GUID to be recognized for stale cleanup")
	}
	detGUID := singbox.ComputeSingTunWindowsGUID("MyHomeIP")
	if !singbox.IsMyHomeIPWinTunDevice(`SWD\WINTUN\`+detGUID, "Wintun", "", "Wintun Userspace Tunnel") {
		t.Fatalf("expected deterministic MyHomeIP WinTun GUID %s to be recognized", detGUID)
	}
	if singbox.IsMyHomeIPWinTunDevice(`SWD\WINTUN\{11111111-2222-3333-4444-555555555555}`, "Wintun", "Tailscale", "Wintun Userspace Tunnel") {
		t.Fatal("expected third-party Tailscale WinTun adapter NOT to be matched")
	}

	if runtime.GOOS == "windows" {
		return
	}

	// 2. Verify Manager status/tray getters are completely lock-free while Apply() holds m.mu waiting on a slow child,
	// and PreemptForCoreSwitch immediately interrupts the stalled startup so kernel switching never freezes.
	binDir := t.TempDir()
	workDir := t.TempDir()
	tbMock := filepath.Join(binDir, "traffic-box")
	sbMock := filepath.Join(binDir, "sing-box")
	tbScript := "#!/bin/sh\nif [ \"$1\" = \"version\" ]; then echo \"traffic-box version 1.0.4\"; exit 0; fi\nfor arg in \"$@\"; do if [ \"$arg\" = \"check\" ]; then exit 0; fi; done\nsleep 15\n"
	sbScript := "#!/bin/sh\nif [ \"$1\" = \"version\" ]; then echo \"sing-box version 1.13.19\"; exit 0; fi\nexit 0\n"
	if err := os.WriteFile(tbMock, []byte(tbScript), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sbMock, []byte(sbScript), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TRAFFIC_BOX_BIN", tbMock)
	t.Setenv("SING_BOX_BIN", sbMock)

	mgr := singbox.NewManagerWithHint(tbMock, tbMock, workDir, false)
	defer mgr.Stop()

	cfg := model.DefaultConfig()
	cfg.EngineCore = model.EngineCoreTrafficBox
	cfg.Clash.Enabled = true
	cfg.Clash.ListenPort = 0
	cfg.Clash.Nodes = []model.ClashNode{
		{ID: "cnode-1", Name: "HK-1", Protocol: "socks", Server: "127.0.0.1", Port: 1080},
	}
	env := netenv.EnvironmentSnapshot{PhysicalInterface: "en0"}

	applyDone := make(chan error, 1)
	go func() {
		applyDone <- mgr.Apply(cfg, env, 0)
	}()

	time.Sleep(250 * time.Millisecond)

	getterStart := time.Now()
	_ = mgr.Running()
	_ = mgr.TUNRunning()
	_ = mgr.TUNWarning()
	_ = mgr.BinPath()
	_ = mgr.HintBinPath()
	_ = mgr.ActiveCore()
	_ = mgr.ActiveVersion()
	_ = mgr.MemoryBytes()
	_ = mgr.ResolveClashTrafficBytes()
	_ = mgr.ResolveActiveClashName(cfg.Clash.Nodes)
	if elapsed := time.Since(getterStart); elapsed > 150*time.Millisecond {
		t.Fatalf("expected lock-free Manager getters to finish under 150ms while Apply holds m.mu, took %v", elapsed)
	}

	preemptStart := time.Now()
	mgr.PreemptForCoreSwitch(model.EngineCoreSingBox)
	select {
	case <-applyDone:
		if elapsed := time.Since(preemptStart); elapsed > 1200*time.Millisecond {
			t.Fatalf("expected PreemptForCoreSwitch to release Apply within 1.2s, took %v", elapsed)
		}
	case <-time.After(1500 * time.Millisecond):
		t.Fatal("timed out waiting for PreemptForCoreSwitch to unblock stalled Manager.Apply")
	}
}
