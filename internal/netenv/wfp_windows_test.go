//go:build windows

package netenv

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestHasSplitDNSVPNTunnels(t *testing.T) {
	if HasSplitDNSVPNTunnels(nil) {
		t.Fatal("expected nil tunnels to report false")
	}
	radminOnly := []VPNTunnelInfo{
		{
			Interface: "Radmin VPN",
			OwnerName: "VPN Tunnel",
			Routes:    []string{"26.0.0.0/8"},
		},
	}
	if HasSplitDNSVPNTunnels(radminOnly) {
		t.Fatal("expected Radmin VPN without DNSServers/DNSDomains to report false")
	}
	corpSplit := []VPNTunnelInfo{
		radminOnly[0],
		{
			Interface:  "OpenVPN",
			Routes:     []string{"10.77.0.0/16"},
			DNSServers: []string{"10.77.0.1"},
		},
	}
	if !HasSplitDNSVPNTunnels(corpSplit) {
		t.Fatal("expected corporate VPN with DNSServers to report true")
	}
	domainOnlySplit := []VPNTunnelInfo{
		{
			Interface:  "WireGuard",
			DNSDomains: []string{"corp.example.internal"},
		},
	}
	if !HasSplitDNSVPNTunnels(domainOnlySplit) {
		t.Fatal("expected corporate VPN with DNSDomains to report true")
	}
}

func TestExpandAllowedExecutablesAndLUID(t *testing.T) {
	tmp := t.TempDir()
	nested := filepath.Join(tmp, "sub", "bin")
	if err := os.MkdirAll(nested, 0o755); err != nil {
		t.Fatal(err)
	}
	fakeExe := filepath.Join(nested, "game_client.exe")
	if err := os.WriteFile(fakeExe, []byte("MZ"), 0o644); err != nil {
		t.Fatal(err)
	}
	got := expandAllowedExecutables([]string{tmp})
	found := false
	for _, p := range got {
		if strings.EqualFold(filepath.Clean(p), filepath.Clean(fakeExe)) {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected expandAllowedExecutables to discover %s, got %v", fakeExe, got)
	}

	env := Detect(21899, 21999, "")
	if env.PhysicalInterface != "" {
		if ifi, err := net.InterfaceByName(env.PhysicalInterface); err == nil && ifi != nil && ifi.Index > 0 {
			luid, lErr := interfaceIndexToLUID(ifi.Index)
			if lErr != nil || luid == 0 {
				t.Fatalf("expected valid NET_LUID for %s (idx=%d), got luid=%d err=%v", env.PhysicalInterface, ifi.Index, luid, lErr)
			}
		}
	}
	for _, vt := range env.VPNTunnels {
		if strings.EqualFold(vt.Interface, "Radmin VPN") && len(vt.DNSServers) > 0 {
			t.Fatalf("expected Radmin VPN not to report bogus Split-DNS servers, got %+v", vt)
		}
	}
}

func TestWindowsTUNLeakGuardLiveWFP(t *testing.T) {
	if !IsPrivileged() {
		t.Skip("skipping live WFP transaction test without Administrator token")
	}

	// Pick an active non-physical or TUN interface to serve as the synthetic permitted interface for the test,
	// preferring "MyHomeIP" if currently up so we never interfere with active TUN traffic.
	targetIf := ""
	if ifi, err := net.InterfaceByName("MyHomeIP"); err == nil && ifi != nil && (ifi.Flags&net.FlagUp) != 0 {
		targetIf = ifi.Name
	} else {
		ifaces, _ := net.Interfaces()
		for _, cand := range ifaces {
			if (cand.Flags&net.FlagUp) != 0 && (cand.Flags&net.FlagLoopback) == 0 {
				targetIf = cand.Name
				break
			}
		}
	}
	if targetIf == "" {
		t.Skip("no active non-loopback network interface found")
	}

	localAppData := os.Getenv("LOCALAPPDATA")
	var allowed []string
	if localAppData != "" {
		for _, bin := range []string{"sing-box.exe", "traffic-box.exe", "myhomeipd.exe"} {
			cand := filepath.Join(localAppData, "Programs", "MyHomeIP", bin)
			if _, err := os.Stat(cand); err == nil {
				allowed = append(allowed, cand)
			}
		}
	}

	guard, err := OpenTUNLeakGuard(TUNLeakGuardOptions{
		TUNInterfaceName:  targetIf,
		AllowedAppPaths:   allowed,
		AllowedDNSServers: []string{"10.254.254.53"},
	})
	if err != nil {
		t.Fatalf("OpenTUNLeakGuard(%q) failed: %v", targetIf, err)
	}
	defer func() {
		if cErr := guard.Close(); cErr != nil {
			t.Fatalf("guard.Close() failed: %v", cErr)
		}
	}()

	// If "MyHomeIP" TUN is the permitted interface, verify an unexempt child process (powershell.exe)
	// is blocked immediately (WSAEACCES / SocketException) when trying to send direct UDP:53 to 192.168.0.1
	// or TCP:443 to global IPv6 [2001:4860:4860::8888], while loopback 127.0.0.1 remains permitted.
	if strings.EqualFold(targetIf, "MyHomeIP") {
		ln, lErr := net.Listen("tcp4", "127.0.0.1:0")
		if lErr != nil {
			t.Fatal(lErr)
		}
		defer ln.Close()
		go func() {
			if c, aErr := ln.Accept(); aErr == nil {
				_ = c.Close()
			}
		}()

		loopPort := ln.Addr().(*net.TCPAddr).Port
		psScript := `
$res = @{}
try {
  $tc = New-Object System.Net.Sockets.TcpClient('127.0.0.1', ` + itoaTest(loopPort) + `)
  $tc.Close()
  $res['loopback'] = 'OK'
} catch {
  $res['loopback'] = $_.Exception.Message
}
try {
  $u = New-Object System.Net.Sockets.UdpClient
  $u.Connect('192.168.0.1', 53)
  [void]$u.Send([byte[]]@(1,2,3,4), 4)
  $u.Close()
  $res['lan_dns'] = 'SENT'
} catch {
  $res['lan_dns'] = 'BLOCKED:' + $_.Exception.InnerException.NativeErrorCode
}
try {
  $v6 = New-Object System.Net.Sockets.TcpClient([System.Net.Sockets.AddressFamily]::InterNetworkV6)
  $ar = $v6.BeginConnect('2001:4860:4860::8888', 443, $null, $null)
  if ($ar.AsyncWaitHandle.WaitOne(600)) {
    $v6.EndConnect($ar)
    $res['ipv6'] = 'CONNECTED'
  } else {
    $res['ipv6'] = 'TIMEOUT'
  }
  $v6.Close()
} catch {
  $code = ''
  if ($_.Exception.InnerException) { $code = $_.Exception.InnerException.NativeErrorCode }
  $res['ipv6'] = 'BLOCKED:' + $code
}
$res | ConvertTo-Json -Compress
`
		cmd := exec.Command("powershell.exe", "-NoProfile", "-Command", psScript)
		start := time.Now()
		out, pErr := cmd.CombinedOutput()
		elapsed := time.Since(start)
		text := strings.TrimSpace(string(out))
		t.Logf("child probe under WFP guard (%v): %s (err=%v)", elapsed, text, pErr)
		if !strings.Contains(text, `"loopback":"OK"`) {
			t.Fatalf("expected loopback to remain permitted under WFP guard, got: %s", text)
		}
		if !strings.Contains(text, `"lan_dns":"BLOCKED:`) {
			t.Fatalf("expected non-TUN 192.168.0.1:53 UDP leak to be blocked by WFP guard, got: %s", text)
		}
		if strings.Contains(text, `"ipv6":"TIMEOUT"`) || strings.Contains(text, `"ipv6":"CONNECTED"`) {
			t.Fatalf("expected non-TUN global IPv6 [2001:4860:4860::8888]:443 to fail fast (not timeout/connect), got: %s", text)
		}
	}

	// Explicitly close and verify idempotent double-Close
	if err := guard.Close(); err != nil {
		t.Fatalf("first Close failed: %v", err)
	}
	if err := guard.Close(); err != nil {
		t.Fatalf("second Close failed: %v", err)
	}
}

func itoaTest(v int) string {
	if v == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	return string(buf[i:])
}
