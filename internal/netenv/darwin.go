//go:build darwin

package netenv

import (
	"bufio"
	"context"
	"fmt"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// IsPrivileged reports whether the current process runs as root on macOS.
func IsPrivileged() bool {
	return os.Geteuid() == 0
}

// DefaultConfigDir returns the default application support directory on macOS.
func DefaultConfigDir(userHome string) string {
	if userHome == "" {
		userHome, _ = os.UserHomeDir()
	}
	return filepath.Join(userHome, "Library", "Application Support", "MyHomeIP")
}

// HideSubprocessWindow is a no-op on macOS.
func HideSubprocessWindow(_ *exec.Cmd) {}

// FlushSystemDNSCache flushes the macOS DNS resolver cache after TUN transitions.
func FlushSystemDNSCache() {
	if os.Geteuid() == 0 {
		_ = exec.Command("/usr/bin/dscacheutil", "-flushcache").Run()
		_ = exec.Command("/usr/bin/killall", "-HUP", "mDNSResponder").Run()
	}
}

// ListInstalledApps discovers installed macOS .app bundles across /Applications, ~/Applications
// (including nested vendor/JetBrains Toolbox folders up to depth 3), and Spotlight index.
func ListInstalledApps(userHome string) []DiscoveredApp {
	dirs := []string{"/Applications"}
	if userHome != "" {
		dirs = append(dirs,
			filepath.Join(userHome, "Applications"),
			filepath.Join(userHome, "Applications", "JetBrains Toolbox"),
		)
	}
	seen := map[string]bool{}
	var apps []DiscoveredApp
	addApp := func(fullPath string) {
		clean := filepath.Clean(fullPath)
		lower := strings.ToLower(clean)
		if !strings.HasSuffix(lower, ".app") {
			return
		}
		// Skip nested helper .app bundles inside another .app/Contents/ or Xcode SDKs/Simulators
		if strings.Contains(lower, ".app/contents/") ||
			strings.Contains(lower, "/library/developer/") ||
			strings.Contains(lower, "/system/library/") ||
			strings.Contains(clean, "MyHomeIP") {
			return
		}
		if seen[lower] {
			return
		}
		if st, err := os.Stat(clean); err != nil || !st.IsDir() {
			return
		}
		seen[lower] = true
		base := filepath.Base(clean)
		apps = append(apps, DiscoveredApp{
			Name: strings.TrimSuffix(base, filepath.Ext(base)),
			Path: clean,
		})
	}

	for _, d := range dirs {
		cleanRoot := filepath.Clean(d)
		baseDepth := strings.Count(cleanRoot, "/")
		_ = filepath.WalkDir(cleanRoot, func(p string, entry fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if !entry.IsDir() {
				return nil
			}
			if strings.HasSuffix(strings.ToLower(entry.Name()), ".app") {
				addApp(p)
				return filepath.SkipDir
			}
			depth := strings.Count(filepath.Clean(p), "/") - baseDepth
			if depth >= 2 {
				return filepath.SkipDir
			}
			return nil
		})
	}

	// Fast Spotlight query catches .app bundles installed in custom folders or external volumes
	ctx, cancel := context.WithTimeout(context.Background(), 900*time.Millisecond)
	defer cancel()
	if out, err := exec.CommandContext(ctx, "/usr/bin/mdfind", `kMDItemContentType == "com.apple.application-bundle"`).Output(); err == nil {
		sc := bufio.NewScanner(strings.NewReader(string(out)))
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" {
				continue
			}
			if strings.HasPrefix(line, "/Applications/") ||
				(userHome != "" && strings.HasPrefix(line, userHome+"/")) ||
				strings.HasPrefix(line, "/Volumes/") ||
				strings.HasPrefix(line, "/opt/homebrew/") {
				addApp(line)
			}
		}
	}

	sort.Slice(apps, func(i, j int) bool {
		return strings.ToLower(apps[i].Name) < strings.ToLower(apps[j].Name)
	})
	return apps
}

func detectOS(ownPortMin, ownPortMax int, userHome string) EnvironmentSnapshot {
	otherTUN := detectOtherProxyTUN()
	physNIC := detectPhysicalNIC()
	localSubnets, vpnTunnels, tunnelProcPaths := detectSubnetsAndVPNTunnels(otherTUN, physNIC, userHome)
	snap := EnvironmentSnapshot{
		PhysicalInterface:  physNIC,
		PhysicalIPv4:       interfacePrimaryIPv4(physNIC),
		PhysicalDNS:        detectPhysicalDNSDarwin(physNIC),
		LocalSubnets:       localSubnets,
		VPNTunnels:         vpnTunnels,
		TunnelProcessPaths: tunnelProcPaths,
		SystemProxy:        detectSystemProxy(ownPortMin, ownPortMax),
		ClashMixedPort:     detectClashMixedPort(userHome, ownPortMin, ownPortMax),
		OtherProxyTUN:      otherTUN,
	}
	if userHome != "" {
		snap.ShellProxyWarning = detectShellProxyOverride(userHome)
	}
	return snap
}

func detectPhysicalNIC() string {
	if out, err := exec.Command("/sbin/route", "-n", "get", "default").Output(); err == nil {
		for _, line := range strings.Split(string(out), "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "interface:") {
				iface := strings.TrimSpace(strings.TrimPrefix(line, "interface:"))
				if strings.HasPrefix(iface, "en") && interfaceHasIPv4(iface) {
					return iface
				}
			}
		}
	}
	if out, err := exec.Command("/usr/sbin/scutil", "--nwi").Output(); err == nil {
		re := regexp.MustCompile(`\b(en[0-9]+)\b`)
		for _, m := range re.FindAllStringSubmatch(string(out), -1) {
			if interfaceHasIPv4(m[1]) {
				return m[1]
			}
		}
	}
	for i := 0; i <= 8; i++ {
		name := "en" + strconv.Itoa(i)
		if interfaceHasIPv4(name) {
			return name
		}
	}
	return "en0"
}

func detectSubnetsAndVPNTunnels(otherProxyTUN, physNIC, userHome string) ([]string, []VPNTunnelInfo, []string) {
	seen := map[string]bool{}
	var res []string
	add := func(cidr string) {
		if cidr != "" && !seen[cidr] {
			seen[cidr] = true
			res = append(res, cidr)
		}
	}
	for _, base := range []string{
		"10.0.0.0/8",
		"100.64.0.0/10",
		"127.0.0.0/8",
		"169.254.0.0/16",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"224.0.0.0/4",
		"255.255.255.255/32",
	} {
		add(base)
	}

	var netstatRaw string
	if out, err := exec.Command("/usr/sbin/netstat", "-rn", "-f", "inet").Output(); err == nil {
		netstatRaw = string(out)
	}

	for _, epCIDR := range detectVPNEndpointCIDRsWithRoutes(userHome, physNIC, netstatRaw) {
		add(epCIDR)
	}

	hwDevices := detectHardwarePortDevicesCached()
	ifaceOwners, tunnelProcPaths := detectKernelTunnelOwners(otherProxyTUN)

	candidateTunnels := map[string]bool{}
	vpnIfaces := map[string]bool{}
	vpnRouteMap := map[string][]string{}
	vpnRouteSeen := map[string]map[string]bool{}
	addVPNRoute := func(iface, cidr string) {
		if iface == "" || cidr == "" {
			return
		}
		add(cidr)
		if vpnRouteSeen[iface] == nil {
			vpnRouteSeen[iface] = map[string]bool{}
		}
		if !vpnRouteSeen[iface][cidr] {
			vpnRouteSeen[iface][cidr] = true
			vpnRouteMap[iface] = append(vpnRouteMap[iface], cidr)
		}
	}

	ifaces, err := net.Interfaces()
	if err != nil {
		return res, nil, tunnelProcPaths
	}
	for _, ifi := range ifaces {
		if (ifi.Flags & net.FlagUp) == 0 {
			continue
		}
		if ifi.Name == "utun99" || ifi.Name == "utun1024" || (otherProxyTUN != "" && ifi.Name == otherProxyTUN) {
			continue
		}
		isTunnel := IsCandidateVPNTunnelInterface(ifi.Name, ifi.Flags, hwDevices)
		if isTunnel {
			candidateTunnels[ifi.Name] = true
		}
		addrs, err := ifi.Addrs()
		if err != nil {
			continue
		}
		hasTunnelIPv4 := false
		for _, a := range addrs {
			ipnet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip4 := ipnet.IP.To4()
			if ip4 == nil || isReservedProxyTunIP(ip4) {
				continue
			}
			if isTunnel && (ip4.IsLoopback() || ip4.IsLinkLocalUnicast() || ip4.IsMulticast()) {
				continue
			}
			hasTunnelIPv4 = true
			ones, bits := ipnet.Mask.Size()
			if bits == 32 && ones >= 8 && ones <= 32 {
				masked := ip4.Mask(ipnet.Mask)
				cidr := (&net.IPNet{IP: masked, Mask: ipnet.Mask}).String()
				if isTunnel {
					addVPNRoute(ifi.Name, cidr)
				} else {
					add(cidr)
				}
			}
		}
		if isTunnel && hasTunnelIPv4 {
			vpnIfaces[ifi.Name] = true
		}
	}

	if len(candidateTunnels) > 0 && netstatRaw != "" {
		sc := bufio.NewScanner(strings.NewReader(netstatRaw))
		for sc.Scan() {
			fields := strings.Fields(sc.Text())
			if len(fields) < 4 {
				continue
			}
			dst := fields[0]
			netif := fields[len(fields)-1]
			matchedIface := ""
			if candidateTunnels[netif] {
				matchedIface = netif
			} else if len(fields) >= 5 && candidateTunnels[fields[3]] {
				matchedIface = fields[3]
			}
			if matchedIface == "" {
				continue
			}
			cidr := parseVPNRouteDestination(dst)
			if cidr == "" || isTrivialNonTunnelCIDR(cidr) {
				continue
			}
			vpnIfaces[matchedIface] = true
			addVPNRoute(matchedIface, cidr)
		}
	}

	var tunnels []VPNTunnelInfo
	if len(vpnIfaces) > 0 {
		dnsByIface := detectVPNSplitDNS(vpnIfaces, vpnRouteMap)
		ifaceNames := make([]string, 0, len(vpnIfaces))
		for iface := range vpnIfaces {
			ifaceNames = append(ifaceNames, iface)
		}
		sort.Strings(ifaceNames)
		for _, iface := range ifaceNames {
			ti := VPNTunnelInfo{
				Interface: iface,
				Routes:    vpnRouteMap[iface],
			}
			if owner, ok := ifaceOwners[iface]; ok {
				ti.OwnerName = owner.name
				ti.OwnerPath = owner.path
			} else if strings.HasPrefix(iface, "ppp") {
				ti.OwnerName = "PPP / L2TP"
			} else if strings.HasPrefix(iface, "feth") {
				ti.OwnerName = "ZeroTier / SD-WAN"
			}
			if d, ok := dnsByIface[iface]; ok {
				ti.DNSServers = d.servers
				ti.DNSDomains = d.domains
			}
			tunnels = append(tunnels, ti)
		}
	}
	return res, tunnels, tunnelProcPaths
}

var (
	hwPortMu        sync.Mutex
	hwPortCached    map[string]bool
	hwPortFetchedAt time.Time
)

func detectHardwarePortDevicesCached() map[string]bool {
	hwPortMu.Lock()
	if hwPortCached != nil && time.Since(hwPortFetchedAt) < 30*time.Second {
		cp := make(map[string]bool, len(hwPortCached))
		for k, v := range hwPortCached {
			cp[k] = v
		}
		hwPortMu.Unlock()
		return cp
	}
	hwPortMu.Unlock()

	devs := map[string]bool{}
	if out, err := exec.Command("/usr/sbin/networksetup", "-listallhardwareports").Output(); err == nil {
		sc := bufio.NewScanner(strings.NewReader(string(out)))
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if strings.HasPrefix(line, "Device:") {
				d := strings.TrimSpace(strings.TrimPrefix(line, "Device:"))
				if d != "" {
					devs[d] = true
				}
			}
		}
	}

	hwPortMu.Lock()
	hwPortCached = devs
	hwPortFetchedAt = time.Now()
	cp := make(map[string]bool, len(devs))
	for k, v := range devs {
		cp[k] = v
	}
	hwPortMu.Unlock()
	return cp
}

type tunnelOwner struct {
	name string
	path string
}

func detectKernelTunnelOwners(otherProxyTUN string) (map[string]tunnelOwner, []string) {
	ifaceOwners := map[string]tunnelOwner{}
	out, err := exec.Command("/usr/sbin/netstat", "-anv", "-f", "systm").Output()
	if err != nil {
		return ifaceOwners, nil
	}
	ifacePIDs := ParseSysCtlTunnelPIDs(string(out))
	if len(ifacePIDs) == 0 {
		return ifaceOwners, nil
	}
	pidSet := map[int]bool{}
	var pidArgs []string
	for _, pid := range ifacePIDs {
		if pid > 0 && !pidSet[pid] {
			pidSet[pid] = true
			pidArgs = append(pidArgs, strconv.Itoa(pid))
		}
	}
	if len(pidArgs) == 0 {
		return ifaceOwners, nil
	}
	psOut, err := exec.Command("/bin/ps", "-ww", "-p", strings.Join(pidArgs, ","), "-o", "pid=,comm=").Output()
	if err != nil {
		return ifaceOwners, nil
	}
	pidPaths := ParsePSPIDPaths(string(psOut))
	procPathSet := map[string]bool{}
	for iface, pid := range ifacePIDs {
		fullPath := pidPaths[pid]
		if fullPath == "" {
			continue
		}
		if iface != "utun99" && iface != "utun1024" {
			ifaceOwners[iface] = tunnelOwner{
				name: FriendlyTunnelOwnerName(fullPath, iface),
				path: fullPath,
			}
		}
		if shouldBypassTunnelDaemonPath(iface, fullPath, otherProxyTUN) {
			procPathSet[fullPath] = true
		}
	}
	procPaths := make([]string, 0, len(procPathSet))
	for p := range procPathSet {
		procPaths = append(procPaths, p)
	}
	sort.Strings(procPaths)
	return ifaceOwners, procPaths
}

func shouldBypassTunnelDaemonPath(iface, fullPath, otherProxyTUN string) bool {
	if iface == "utun99" || iface == "utun1024" || fullPath == "" || !strings.HasPrefix(fullPath, "/") {
		return false
	}
	if strings.Contains(fullPath, "/MyHomeIP.app/") {
		return false
	}
	switch fullPath {
	case "/usr/libexec/nesessionmanager", "/usr/libexec/neagent", "/usr/sbin/pppd", "/usr/sbin/racoon":
		return true
	}
	if strings.HasPrefix(fullPath, "/System/Library/") ||
		strings.HasPrefix(fullPath, "/usr/libexec/") ||
		strings.HasPrefix(fullPath, "/usr/sbin/") ||
		strings.HasPrefix(fullPath, "/usr/bin/") {
		return false
	}
	return true
}

func detectVPNEndpointCIDRsWithRoutes(userHome, physNIC, netstatRaw string) []string {
	var dirs []string
	if userHome != "" {
		dirs = append(dirs,
			filepath.Join(userHome, "Library/Application Support/OpenVPN Connect/profiles"),
			filepath.Join(userHome, "Library/Application Support/OpenVPN Connect"),
			filepath.Join(userHome, "Library/Application Support/Tunnelblick/Configurations"),
			filepath.Join(userHome, "Library/Application Support/Viscosity/OpenVPN"),
		)
	}
	dirs = append(dirs,
		"/Library/Application Support/OpenVPN",
		"/Library/Application Support/Tunnelblick/Shared",
		"/etc/openvpn",
		"/opt/homebrew/etc/openvpn",
		"/usr/local/etc/openvpn",
		"/etc/wireguard",
		"/opt/homebrew/etc/wireguard",
	)
	seen := map[string]bool{}
	var out []string
	add := func(cidr string) {
		if cidr != "" && !seen[cidr] {
			seen[cidr] = true
			out = append(out, cidr)
		}
	}
	for _, c := range ExtractVPNEndpointCIDRsFromDirs(dirs) {
		add(c)
	}

	if physNIC != "" {
		if netstatRaw == "" {
			if raw, err := exec.Command("/usr/sbin/netstat", "-rn", "-f", "inet").Output(); err == nil {
				netstatRaw = string(raw)
			}
		}
		for _, c := range ParsePhysNICStaticGatewayRoutes(netstatRaw, physNIC) {
			add(c)
		}
	}
	return out
}

type vpnSplitDNS struct {
	servers []string
	domains []string
}

func detectVPNSplitDNS(vpnUtuns map[string]bool, vpnRouteMap map[string][]string) map[string]vpnSplitDNS {
	out, err := exec.Command("/usr/sbin/scutil", "--dns").Output()
	if err != nil {
		return nil
	}
	parsedRoutes := map[string][]*net.IPNet{}
	for iface, cidrs := range vpnRouteMap {
		for _, c := range cidrs {
			if _, ipnet, pErr := net.ParseCIDR(c); pErr == nil {
				parsedRoutes[iface] = append(parsedRoutes[iface], ipnet)
			}
		}
	}

	type resolverBlock struct {
		domains []string
		servers []string
		ifName  string
	}
	var blocks []resolverBlock
	var cur *resolverBlock
	flush := func() {
		if cur != nil && len(cur.servers) > 0 && (len(cur.domains) > 0 || cur.ifName != "") {
			blocks = append(blocks, *cur)
		}
		cur = nil
	}
	sc := bufio.NewScanner(strings.NewReader(string(out)))
	for sc.Scan() {
		trimmed := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(trimmed, "resolver #") {
			flush()
			cur = &resolverBlock{}
			continue
		}
		if cur == nil {
			continue
		}
		k, v, ok := strings.Cut(trimmed, ":")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		switch {
		case k == "domain" || strings.HasPrefix(k, "search domain["):
			dom := strings.ToLower(strings.TrimSuffix(v, "."))
			if dom == "" || dom == "local" || strings.HasSuffix(dom, ".arpa") {
				continue
			}
			cur.domains = append(cur.domains, dom)
		case strings.HasPrefix(k, "nameserver["):
			if ip := net.ParseIP(v).To4(); ip != nil {
				cur.servers = append(cur.servers, ip.String())
			}
		case k == "if_index":
			if open := strings.IndexByte(v, '('); open >= 0 {
				if closeIdx := strings.IndexByte(v[open+1:], ')'); closeIdx > 0 {
					cur.ifName = strings.TrimSpace(v[open+1 : open+1+closeIdx])
				}
			}
		}
	}
	flush()

	res := map[string]vpnSplitDNS{}
	for _, b := range blocks {
		if len(b.domains) == 0 {
			continue
		}
		targetIface := ""
		if b.ifName != "" && vpnUtuns[b.ifName] {
			targetIface = b.ifName
		} else {
			for _, srv := range b.servers {
				ip := net.ParseIP(srv).To4()
				if ip == nil {
					continue
				}
				for iface, nets := range parsedRoutes {
					for _, n := range nets {
						if n.Contains(ip) {
							targetIface = iface
							break
						}
					}
					if targetIface != "" {
						break
					}
				}
				if targetIface != "" {
					break
				}
			}
		}
		if targetIface == "" {
			continue
		}
		entry := res[targetIface]
		for _, srv := range b.servers {
			if !containsString(entry.servers, srv) {
				entry.servers = append(entry.servers, srv)
			}
		}
		for _, dom := range b.domains {
			if !containsString(entry.domains, dom) {
				entry.domains = append(entry.domains, dom)
			}
		}
		res[targetIface] = entry
	}
	return res
}

func detectSystemProxy(ownPortMin, ownPortMax int) SystemProxyState {
	out, err := exec.Command("/usr/sbin/scutil", "--proxy").Output()
	if err != nil {
		return SystemProxyState{}
	}
	kv := map[string]string{}
	sc := bufio.NewScanner(strings.NewReader(string(out)))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		parts := strings.SplitN(line, ":", 2)
		if len(parts) == 2 {
			kv[strings.TrimSpace(parts[0])] = strings.TrimSpace(parts[1])
		}
	}
	var st SystemProxyState
	if kv["HTTPEnable"] == "1" {
		p, _ := strconv.Atoi(kv["HTTPPort"])
		h := kv["HTTPProxy"]
		if isLocalHost(h) && (p < ownPortMin || p > ownPortMax) && p > 0 {
			st.Enabled = true
			st.HTTPHost = h
			st.HTTPPort = p
		}
	}
	if !st.Enabled && kv["HTTPSEnable"] == "1" {
		p, _ := strconv.Atoi(kv["HTTPSPort"])
		h := kv["HTTPSProxy"]
		if isLocalHost(h) && (p < ownPortMin || p > ownPortMax) && p > 0 {
			st.Enabled = true
			st.HTTPHost = h
			st.HTTPPort = p
		}
	}
	if kv["SOCKSEnable"] == "1" {
		p, _ := strconv.Atoi(kv["SOCKSPort"])
		h := kv["SOCKSProxy"]
		if isLocalHost(h) && (p < ownPortMin || p > ownPortMax) && p > 0 {
			st.Enabled = true
			st.SOCKSHost = h
			st.SOCKSPort = p
		}
	}
	return st
}

func detectOtherProxyTUN() string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	for _, ifi := range ifaces {
		if (ifi.Flags&net.FlagUp) == 0 || ifi.Name == "utun99" || !strings.HasPrefix(ifi.Name, "utun") {
			continue
		}
		if ifi.Name == "utun1024" {
			return ifi.Name
		}
		addrs, _ := ifi.Addrs()
		for _, a := range addrs {
			if ipnet, ok := a.(*net.IPNet); ok {
				ip4 := ipnet.IP.To4()
				if ip4 != nil && ip4[0] == 198 && (ip4[1] == 18 || ip4[1] == 19) {
					return ifi.Name
				}
			}
		}
	}
	return ""
}

func detectClashMixedPort(userHome string, ownPortMin, ownPortMax int) int {
	if userHome == "" {
		return 0
	}
	return detectClashMixedPortFromPaths([]string{
		filepath.Join(userHome, "Library/Application Support/io.github.clash-verge-rev.clash-verge-rev/clash-verge.yaml"),
		filepath.Join(userHome, ".config/clash/config.yaml"),
		filepath.Join(userHome, ".config/mihomo/config.yaml"),
	}, ownPortMin, ownPortMax)
}

func detectShellProxyOverride(home string) string {
	for _, name := range []string{".zshenv", ".zshrc", ".zlogin", ".zprofile"} {
		p := filepath.Join(home, name)
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		s := string(b)
		if strings.Contains(s, "ANTIGRAVITY_RESOLVING_ENVIRONMENT") && (strings.Contains(s, "HTTP_PROXY") || strings.Contains(s, "HTTPS_PROXY")) {
			return p + " 中仍保留旧的 ANTIGRAVITY_RESOLVING_ENVIRONMENT 代理注入，建议清理以免覆盖透明接管"
		}
	}
	return ""
}

func isSystemProxyInRangeOS(portMin, portMax int) (bool, int) {
	out, err := exec.Command("/usr/sbin/scutil", "--proxy").Output()
	if err != nil {
		return false, 0
	}
	kv := map[string]string{}
	sc := bufio.NewScanner(strings.NewReader(string(out)))
	for sc.Scan() {
		parts := strings.SplitN(strings.TrimSpace(sc.Text()), ":", 2)
		if len(parts) == 2 {
			kv[strings.TrimSpace(parts[0])] = strings.TrimSpace(parts[1])
		}
	}
	if kv["HTTPEnable"] == "1" && isLocalHost(kv["HTTPProxy"]) {
		if p, err := strconv.Atoi(kv["HTTPPort"]); err == nil && p >= portMin && p <= portMax {
			return true, p
		}
	}
	if kv["HTTPSEnable"] == "1" && isLocalHost(kv["HTTPSProxy"]) {
		if p, err := strconv.Atoi(kv["HTTPSPort"]); err == nil && p >= portMin && p <= portMax {
			return true, p
		}
	}
	if kv["SOCKSEnable"] == "1" && isLocalHost(kv["SOCKSProxy"]) {
		if p, err := strconv.Atoi(kv["SOCKSPort"]); err == nil && p >= portMin && p <= portMax {
			return true, p
		}
	}
	return false, 0
}

func parseScutilExceptionsList(scutilOut string) []string {
	var out []string
	inArr := false
	sc := bufio.NewScanner(strings.NewReader(scutilOut))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "ExceptionsList") && strings.Contains(line, "<array>") {
			inArr = true
			continue
		}
		if inArr {
			if strings.HasPrefix(line, "}") {
				break
			}
			if idx := strings.Index(line, ":"); idx >= 0 {
				val := strings.TrimSpace(line[idx+1:])
				if val != "" {
					out = append(out, val)
				}
			}
		}
	}
	return out
}

func isAllSystemProxyExact(host string, port int, expectedBypass []string) bool {
	out, err := exec.Command("/usr/sbin/scutil", "--proxy").Output()
	if err != nil {
		return false
	}
	raw := string(out)
	kv := map[string]string{}
	sc := bufio.NewScanner(strings.NewReader(raw))
	for sc.Scan() {
		parts := strings.SplitN(strings.TrimSpace(sc.Text()), ":", 2)
		if len(parts) == 2 {
			kv[strings.TrimSpace(parts[0])] = strings.TrimSpace(parts[1])
		}
	}
	portStr := strconv.Itoa(port)
	if kv["HTTPEnable"] != "1" || kv["HTTPProxy"] != host || kv["HTTPPort"] != portStr ||
		kv["HTTPSEnable"] != "1" || kv["HTTPSProxy"] != host || kv["HTTPSPort"] != portStr ||
		kv["SOCKSEnable"] != "1" || kv["SOCKSProxy"] != host || kv["SOCKSPort"] != portStr {
		return false
	}
	gotExceptions := parseScutilExceptionsList(raw)
	if len(gotExceptions) != len(expectedBypass) {
		return false
	}
	for i := range expectedBypass {
		if gotExceptions[i] != expectedBypass[i] {
			return false
		}
	}
	return true
}

func listActiveNetworkServices(onlyConnected bool) []string {
	out, err := exec.Command("/usr/sbin/networksetup", "-listallnetworkservices").Output()
	if err != nil {
		return nil
	}
	var all []string
	var active []string
	for _, line := range strings.Split(string(out), "\n") {
		svc := strings.TrimSpace(line)
		if svc == "" || strings.HasPrefix(svc, "*") || strings.HasPrefix(svc, "An asterisk") {
			continue
		}
		all = append(all, svc)
		if !onlyConnected {
			continue
		}
		info, err := exec.Command("/usr/sbin/networksetup", "-getinfo", svc).Output()
		if err != nil {
			continue
		}
		infoStr := string(info)
		hasIP := false
		hasRouter := false
		for _, il := range strings.Split(infoStr, "\n") {
			trimmed := strings.TrimSpace(il)
			if strings.HasPrefix(trimmed, "IP address:") {
				v := strings.TrimSpace(strings.TrimPrefix(trimmed, "IP address:"))
				if v != "" && !strings.EqualFold(v, "none") {
					hasIP = true
				}
			}
			if strings.HasPrefix(trimmed, "Router:") {
				v := strings.TrimSpace(strings.TrimPrefix(trimmed, "Router:"))
				if v != "" && !strings.EqualFold(v, "none") {
					hasRouter = true
				}
			}
		}
		if hasIP && hasRouter {
			active = append(active, svc)
		}
	}
	if onlyConnected && len(active) > 0 {
		return active
	}
	return all
}

func setSystemProxyOS(enable bool, host string, port int, customBypass ...string) error {
	if host == "" {
		host = "127.0.0.1"
	}
	if enable {
		if port <= 0 {
			return fmt.Errorf("无效的系统代理端口: %d", port)
		}
		bypassList := defaultProxyBypassDomains
		if len(customBypass) > 0 {
			bypassList = customBypass
		}
		if isAllSystemProxyExact(host, port, bypassList) {
			return nil
		}
		services := listActiveNetworkServices(true)
		if len(services) == 0 {
			services = []string{"Wi-Fi"}
		}
		portStr := strconv.Itoa(port)
		var lastErr error
		for _, svc := range services {
			bypassCmd := append([]string{"-setproxybypassdomains", svc}, bypassList...)
			cmds := [][]string{
				bypassCmd,
				{"-setwebproxy", svc, host, portStr},
				{"-setsecurewebproxy", svc, host, portStr},
				{"-setsocksfirewallproxy", svc, host, portStr},
				{"-setwebproxystate", svc, "on"},
				{"-setsecurewebproxystate", svc, "on"},
				{"-setsocksfirewallproxystate", svc, "on"},
			}
			for _, args := range cmds {
				if out, err := exec.Command("/usr/sbin/networksetup", args...).CombinedOutput(); err != nil {
					lastErr = fmt.Errorf("networksetup %v: %s (%w)", args, strings.TrimSpace(string(out)), err)
				}
			}
		}
		return lastErr
	}

	for _, svc := range listActiveNetworkServices(false) {
		shouldClear := false
		for _, getter := range []string{"-getwebproxy", "-getsecurewebproxy", "-getsocksfirewallproxy"} {
			out, err := exec.Command("/usr/sbin/networksetup", getter, svc).Output()
			if err != nil {
				continue
			}
			var enabled, local bool
			var p int
			for _, line := range strings.Split(string(out), "\n") {
				k, v, ok := strings.Cut(line, ":")
				if !ok {
					continue
				}
				k = strings.TrimSpace(k)
				v = strings.TrimSpace(v)
				switch k {
				case "Enabled":
					enabled = strings.EqualFold(v, "Yes")
				case "Server":
					local = isLocalHost(v)
				case "Port":
					p, _ = strconv.Atoi(v)
				}
			}
			if enabled && local && p >= 21899 && p <= 21999 {
				shouldClear = true
				break
			}
		}
		if !shouldClear {
			continue
		}
		for _, args := range [][]string{
			{"-setwebproxystate", svc, "off"},
			{"-setsecurewebproxystate", svc, "off"},
			{"-setsocksfirewallproxystate", svc, "off"},
		} {
			_ = exec.Command("/usr/sbin/networksetup", args...).Run()
		}
	}
	return nil
}

// UnregisterWindowsElevatedDaemonTask is a no-op on non-Windows platforms.
func UnregisterWindowsElevatedDaemonTask() error {
	return nil
}

func detectPhysicalDNSDarwin(physNIC string) []string {
	var candidates []string
	if physNIC != "" {
		if out, err := exec.Command("/usr/sbin/ipconfig", "getoption", physNIC, "domain_name_server").Output(); err == nil {
			candidates = append(candidates, strings.TrimSpace(string(out)))
		}
	}
	if out, err := exec.Command("/usr/sbin/scutil", "--dns").Output(); err == nil {
		var curServers []string
		var curIf string
		var fallbackServers []string
		flush := func() {
			if len(curServers) > 0 {
				if physNIC != "" && curIf == physNIC {
					candidates = append(candidates, curServers...)
				} else if curIf == "" && !strings.HasPrefix(curIf, "utun") {
					fallbackServers = append(fallbackServers, curServers...)
				}
			}
			curServers = nil
			curIf = ""
		}
		sc := bufio.NewScanner(strings.NewReader(string(out)))
		for sc.Scan() {
			trimmed := strings.TrimSpace(sc.Text())
			if strings.HasPrefix(trimmed, "resolver #") {
				flush()
				continue
			}
			k, v, ok := strings.Cut(trimmed, ":")
			if !ok {
				continue
			}
			k = strings.TrimSpace(k)
			v = strings.TrimSpace(v)
			if strings.HasPrefix(k, "nameserver[") {
				curServers = append(curServers, v)
			} else if k == "if_index" {
				if open := strings.IndexByte(v, '('); open >= 0 {
					if closeIdx := strings.IndexByte(v[open+1:], ')'); closeIdx > 0 {
						curIf = strings.TrimSpace(v[open+1 : open+1+closeIdx])
					}
				}
			}
		}
		flush()
		if len(candidates) == 0 {
			candidates = append(candidates, fallbackServers...)
		}
	}
	return SanitizePhysicalDNS(candidates)
}

func bindSocketToInterfaceControl(physNIC string) func(network, address string, c syscall.RawConn) error {
	clean := strings.TrimSpace(physNIC)
	if clean == "" {
		return nil
	}
	ifi, err := net.InterfaceByName(clean)
	if err != nil || ifi.Index <= 0 {
		return nil
	}
	const darwinIPBoundIf = 25 // IP_BOUND_IF on macOS
	return func(_, _ string, c syscall.RawConn) error {
		var sockErr error
		if cErr := c.Control(func(fd uintptr) {
			sockErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, darwinIPBoundIf, ifi.Index)
		}); cErr != nil {
			return cErr
		}
		return sockErr
	}
}
