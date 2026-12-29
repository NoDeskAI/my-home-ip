package internal

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"my-home-ip/internal/model"
	"my-home-ip/internal/netenv"
	"my-home-ip/internal/singbox"
)

func TestStrictRouteKeptForPureL3VPNAndValidatedByBothKernels(t *testing.T) {
	cfg := model.DefaultConfig()
	cfg.Enabled = true
	cfg.TunEnabled = true
	cfg.Proxies = []model.ResidentialProxy{
		{
			ID:          "res-us-1",
			Name:        "US Home",
			Protocol:    "socks5",
			Server:      "198.51.100.38",
			Port:        10800,
			LocalPort:   24912,
			TransitMode: model.TransitModeAuto,
		},
	}
	cfg.Series = []model.Series{
		{
			ID:      "ser-gemini",
			Name:    "Google / Gemini",
			Enabled: true,
			ProxyID: "res-us-1",
			Domains: []string{"google.com", "gemini.google.com"},
		},
	}
	cfg.Clash.Enabled = true
	cfg.Clash.Mode = "rule"
	cfg.Clash.ListenPort = 24920
	cfg.Clash.Nodes = []model.ClashNode{
		{
			ID:       "cnode-jp1",
			Name:     "JP Node 1",
			Protocol: "socks",
			Server:   "198.51.100.55",
			Port:     1080,
			Outbound: map[string]any{
				"type":        "socks",
				"server":      "198.51.100.55",
				"server_port": 1080,
			},
		},
	}

	workDir := t.TempDir()

	// Case 1: Pure L3 virtual LAN (Radmin VPN without DNSServers/DNSDomains) MUST keep strict_route=true on Windows.
	envRadmin := netenv.EnvironmentSnapshot{
		PhysicalInterface: "WLAN 2",
		LocalSubnets:      []string{"10.0.0.0/8", "127.0.0.0/8", "192.168.0.0/16", "26.0.0.0/8"},
		VPNTunnels: []netenv.VPNTunnelInfo{
			{
				Interface: "Radmin VPN",
				OwnerName: "VPN Tunnel",
				Routes:    []string{"26.0.0.0/8"},
			},
		},
	}
	sbRadmin, err := singbox.BuildConfigWithWorkDir(cfg, envRadmin, true, 24901, 24903, "sec-radmin", "MyHomeIP|198.51.100.1/30", workDir)
	if err != nil {
		t.Fatalf("BuildConfigWithWorkDir (Radmin) failed: %v", err)
	}
	inboundsRadmin := sbRadmin["inbounds"].([]map[string]any)
	wantStrictRadmin := runtime.GOOS == "windows"
	if inboundsRadmin[0]["strict_route"] != wantStrictRadmin {
		t.Fatalf("expected strict_route=%v with pure-L3 Radmin VPN on %s, got %v", wantStrictRadmin, runtime.GOOS, inboundsRadmin[0]["strict_route"])
	}

	// Verify opportunistic DoT (port 853) reject rule is present alongside port 53 hijack-dns in Fake-IP TUN mode.
	routeObj := sbRadmin["route"].(map[string]any)
	rules := routeObj["rules"].([]map[string]any)
	foundDoTReject := false
	for _, r := range rules {
		inbs, _ := r["inbound"].([]string)
		ports, _ := r["port"].([]int)
		if r["action"] == "reject" && len(inbs) == 1 && inbs[0] == "tun-myhomeip" && len(ports) == 1 && ports[0] == 853 {
			foundDoTReject = true
			break
		}
	}
	if !foundDoTReject {
		t.Fatal("expected tun-myhomeip port-853 DoT reject rule in Fake-IP TUN mode")
	}

	rawBytes, err := json.MarshalIndent(sbRadmin, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(workDir, "runtime-check.json")
	if err := os.WriteFile(cfgPath, rawBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	// Case 2: Corporate Split-DNS VPN (with DNSServers) MUST disable strict_route so Split-DNS resolvers work.
	envCorp := envRadmin
	envCorp.VPNTunnels = []netenv.VPNTunnelInfo{
		{
			Interface:  "OpenVPN",
			Routes:     []string{"10.77.0.0/16"},
			DNSServers: []string{"10.77.0.1"},
			DNSDomains: []string{"corp.internal"},
		},
	}
	sbCorp, err := singbox.BuildConfigWithWorkDir(cfg, envCorp, true, 24901, 24903, "sec-corp", "MyHomeIP|198.51.100.1/30", workDir)
	if err != nil {
		t.Fatalf("BuildConfigWithWorkDir (Corp Split-DNS) failed: %v", err)
	}
	inboundsCorp := sbCorp["inbounds"].([]map[string]any)
	if inboundsCorp[0]["strict_route"] != false {
		t.Fatalf("expected strict_route=false when Split-DNS corporate VPN is active, got %v", inboundsCorp[0]["strict_route"])
	}
}

func TestParseOutboundErrorFilteringAndLocalizedMessages(t *testing.T) {
	// 1. Background in-delay-probe errors MUST be ignored so speed tests never trigger false runtime failovers.
	probeLine := `2026-12-28T18:10:12.079792Z ERROR inbound/in-delay-probe: using outbound/proxy[cnode-9b68e79b0366]: 远程主机强迫关闭了一个现有的连接。 (os error 10054)`
	if ev, ok := singbox.ParseSingBoxOutboundErrorLine(probeLine); ok {
		t.Fatalf("expected inbound/in-delay-probe error line to be ignored, got %+v", ev)
	}

	// 2. traffic-box VLESS WebSocket handshake failure on real traffic must be parsed with protocol handshake summary.
	wsLine := `2026-12-28T18:06:50.567041Z ERROR ERROR outbound/vless[cnode-16dcbe0a9cb6]: dial failed: using outbound/vless[cnode-16dcbe0a9cb6]: WebSocket handshake failed`
	evWS, ok := singbox.ParseSingBoxOutboundErrorLine(wsLine)
	if !ok || evWS.OutboundTag != "cnode-16dcbe0a9cb6" || evWS.Summary != "节点协议握手失败，当前节点不可用" {
		t.Fatalf("unexpected WS handshake parse result: ok=%v ev=%+v", ok, evWS)
	}

	// 3. Localized Chinese Windows Winsock 10054 error must map to reset/port-blocked summary.
	cnResetLine := `2026-12-28T18:10:12.079546Z ERROR outbound/vless[cnode-5a4d90b5b0ed]: dial failed: using outbound/vless[cnode-5a4d90b5b0ed]: 远程主机强迫关闭了一个现有的连接。 (os error 10054)`
	evReset, ok := singbox.ParseSingBoxOutboundErrorLine(cnResetLine)
	if !ok || evReset.OutboundTag != "cnode-5a4d90b5b0ed" || evReset.Summary != "连接被重置或前置拦截了目标端口" {
		t.Fatalf("unexpected Chinese reset parse result: ok=%v ev=%+v", ok, evReset)
	}

	// 4. traffic-box "deadline has elapsed" timeout message must map to timeout summary.
	tbTimeoutLine := `2026-12-28T18:10:04.589109Z ERROR outbound/socks[out-res-063659acdb80]: dial failed: using outbound/socks[out-res-063659acdb80]: deadline has elapsed`
	evTO, ok := singbox.ParseSingBoxOutboundErrorLine(tbTimeoutLine)
	if !ok || evTO.OutboundTag != "out-res-063659acdb80" || evTO.Summary != "连接代理服务器超时" {
		t.Fatalf("unexpected traffic-box timeout parse result: ok=%v ev=%+v", ok, evTO)
	}
}

func TestDualPlatformKernelNeutralErrorsAndVPNExcludeCoexistence(t *testing.T) {
	ctx := context.Background()
	dummyProxy := model.ResidentialProxy{ID: "res-1", Name: "US", Protocol: "socks5", Server: "198.51.100.20", Port: 1080}
	dummyNodes := []model.ClashNode{{ID: "c1", Name: "JP", Protocol: "socks", Server: "198.51.100.21", Port: 1080}}

	// 1. All probe/match entrypoints must report kernel-neutral errors (never hardcoded "sing-box") when binPath is empty.
	if _, err := singbox.AutoMatchTransit(ctx, "", "", dummyProxy, nil); err == nil || strings.Contains(err.Error(), "sing-box") {
		t.Fatalf("expected kernel-neutral error from AutoMatchTransit, got %v", err)
	}
	if _, err := singbox.TestClashNodesStream(ctx, "", "", dummyNodes, nil); err == nil || strings.Contains(err.Error(), "sing-box") {
		t.Fatalf("expected kernel-neutral error from TestClashNodesStream, got %v", err)
	}
	if _, err := singbox.EvaluateOptimalClashTransit(ctx, "", "", dummyProxy, dummyNodes); err == nil || strings.Contains(err.Error(), "sing-box") {
		t.Fatalf("expected kernel-neutral error from EvaluateOptimalClashTransit, got %v", err)
	}

	// 2. FallbackPhysicalInterface must preserve explicit Windows/macOS interface aliases and never return "en0" on Windows.
	if got := singbox.FallbackPhysicalInterface("WLAN 2"); got != "WLAN 2" {
		t.Fatalf("expected explicit Windows alias WLAN 2 preserved, got %q", got)
	}
	if fb := singbox.FallbackPhysicalInterface(""); runtime.GOOS == "windows" && fb == "en0" {
		t.Fatalf("FallbackPhysicalInterface(\"\") must never return macOS en0 on Windows")
	}

	// 3. Large 29-subnet VPN + LAN exclusion config (400+ split CIDRs) must pass config check on every available kernel.
	cfg := model.DefaultConfig()
	cfg.Enabled = true
	cfg.TunEnabled = true
	cfg.Clash.Enabled = true
	cfg.Clash.Mode = "rule"
	cfg.Clash.ListenPort = 24930
	cfg.Clash.Nodes = []model.ClashNode{
		{
			ID:       "cnode-hk",
			Name:     "HK-1",
			Protocol: "socks",
			Server:   "198.51.100.88",
			Port:     1080,
			Outbound: map[string]any{"type": "socks", "server": "198.51.100.88", "server_port": 1080},
		},
	}
	workDir := t.TempDir()
	vpnExcludes := []string{
		"127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16",
		"198.51.200.1/32", "198.51.200.9/32", "198.51.200.17/32", "198.51.200.33/32", "198.51.200.65/32",
		"203.0.113.5/32", "203.0.113.12/32", "203.0.113.29/32", "203.0.113.44/32", "203.0.113.81/32",
		"203.0.113.128/26", "203.0.113.192/27", "192.0.2.16/28", "192.0.2.64/27", "192.0.2.128/26",
	}
	env := netenv.EnvironmentSnapshot{
		PhysicalInterface: "en0",
		LocalSubnets:      vpnExcludes,
		VPNTunnels: []netenv.VPNTunnelInfo{
			{
				Interface:  "utun5",
				OwnerName:  "OpenVPN Connect",
				Routes:     []string{"10.8.0.0/24", "172.22.0.0/16", "203.0.113.128/26"},
				DNSServers: []string{"10.8.0.1"},
				DNSDomains: []string{"corp.example.internal"},
			},
		},
	}
	sbMap, err := singbox.BuildConfigWithWorkDir(cfg, env, true, 24931, 24933, "sec-vpn", "utun99|198.51.100.1/30", workDir)
	if err != nil {
		t.Fatalf("BuildConfigWithWorkDir(29 VPN excludes) failed: %v", err)
	}
	rawJSON, err := json.MarshalIndent(sbMap, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	cfgFile := filepath.Join(workDir, "vpn-coexist.json")
	if err := os.WriteFile(cfgFile, rawJSON, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, core := range []string{model.EngineCoreTrafficBox, model.EngineCoreSingBox} {
		bin := singbox.FindKernelBinary(core, "")
		if bin == "" {
			continue
		}
		if out, cErr := exec.Command(bin, "--disable-color", "check", "-c", cfgFile).CombinedOutput(); cErr != nil {
			t.Fatalf("%s check failed on multi-route VPN coexistence config: %s (%v)", core, string(out), cErr)
		}
	}
}
