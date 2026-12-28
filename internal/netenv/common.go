package netenv

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf16"
)

type SystemProxyState struct {
	Enabled   bool   `json:"enabled"`
	HTTPHost  string `json:"http_host,omitempty"`
	HTTPPort  int    `json:"http_port,omitempty"`
	SOCKSHost string `json:"socks_host,omitempty"`
	SOCKSPort int    `json:"socks_port,omitempty"`
}

// VPNTunnelInfo describes an active corporate/third-party VPN or SD-WAN tunnel interface
// along with its owner process/adapter name, routes, and Split-DNS.
type VPNTunnelInfo struct {
	Interface  string   `json:"interface"`
	OwnerName  string   `json:"owner_name,omitempty"`
	OwnerPath  string   `json:"owner_path,omitempty"`
	Routes     []string `json:"routes,omitempty"`
	DNSServers []string `json:"dns_servers,omitempty"`
	DNSDomains []string `json:"dns_domains,omitempty"`
}

type EnvironmentSnapshot struct {
	PhysicalInterface    string           `json:"physical_interface"`
	PhysicalIPv4         string           `json:"physical_ipv4,omitempty"`
	PhysicalDNS          []string         `json:"physical_dns,omitempty"`
	DirectDoHUnreachable bool             `json:"direct_doh_unreachable,omitempty"`
	LocalSubnets         []string         `json:"local_subnets"`
	VPNTunnels           []VPNTunnelInfo  `json:"vpn_tunnels,omitempty"`
	TunnelProcessPaths   []string         `json:"tunnel_process_paths,omitempty"`
	SystemProxy          SystemProxyState `json:"system_proxy"`
	ClashMixedPort       int              `json:"clash_mixed_port,omitempty"`
	OtherProxyTUN        string           `json:"other_proxy_tun,omitempty"`
	ShellProxyWarning    string           `json:"shell_proxy_warning,omitempty"`
}

// DiscoveredApp represents an installed desktop application discovered on the host OS.
type DiscoveredApp struct {
	Name string
	Path string
}

// HasSplitDNSVPNTunnels reports whether any active VPN tunnel configures its own DNS servers
// or search domains (requiring Split-DNS exemptions). Pure L3 virtual LAN adapters without DNS
// (such as Radmin VPN, ZeroTier, or Hamachi) return false so strict DNS/IPv6 leak protection stays active.
func HasSplitDNSVPNTunnels(tunnels []VPNTunnelInfo) bool {
	for _, vt := range tunnels {
		for _, s := range vt.DNSServers {
			if strings.TrimSpace(s) != "" {
				return true
			}
		}
		for _, d := range vt.DNSDomains {
			if strings.TrimSpace(d) != "" {
				return true
			}
		}
	}
	return false
}

// TUNLeakGuardOptions configures dynamic OS-level DNS & IPv6 leak protection while an IPv4 TUN adapter is active.
type TUNLeakGuardOptions struct {
	TUNInterfaceName  string
	AllowedAppPaths   []string
	AllowedInterfaces []string
	AllowedDNSServers []string
}

// TUNLeakGuard holds an active dynamic OS firewall/WFP session that prevents non-TUN DNS and IPv6 leaks.
type TUNLeakGuard interface {
	Close() error
}

func readUTF16ZAt(buf []byte, off int) string {
	if off < 0 || off+2 > len(buf) {
		return ""
	}
	var u16 []uint16
	for i := off; i+1 < len(buf) && len(u16) < 1024; i += 2 {
		v := binary.LittleEndian.Uint16(buf[i : i+2])
		if v == 0 {
			break
		}
		u16 = append(u16, v)
	}
	return string(utf16.Decode(u16))
}

func readASCIIZAt(buf []byte, off int) string {
	if off < 0 || off >= len(buf) {
		return ""
	}
	end := bytes.IndexByte(buf[off:], 0)
	if end < 0 {
		end = len(buf) - off
	}
	if end > 1024 {
		end = 1024
	}
	s := buf[off : off+end]
	for _, b := range s {
		if b >= 0x80 {
			return ""
		}
	}
	return string(s)
}

// ParseWindowsLnkTarget parses the target .exe path from a Windows Shell Link (.lnk, MS-SHLLINK)
// binary file using pure byte parsing without registry or COM calls.
func ParseWindowsLnkTarget(data []byte) string {
	if len(data) < 76 || binary.LittleEndian.Uint32(data[0:4]) != 0x4C {
		return ""
	}
	// CLSID prefix 00021401-0000-0000-...
	if data[4] != 0x01 || data[5] != 0x14 || data[6] != 0x02 || data[7] != 0x00 {
		return ""
	}
	flags := binary.LittleEndian.Uint32(data[20:24])
	pos := 76
	if (flags & 0x01) != 0 { // HasLinkTargetIDList
		if pos+2 > len(data) {
			return ""
		}
		idLen := int(binary.LittleEndian.Uint16(data[pos : pos+2]))
		pos += 2 + idLen
	}
	if (flags&0x02) != 0 && pos+28 <= len(data) { // HasLinkInfo
		infoSize := int(binary.LittleEndian.Uint32(data[pos : pos+4]))
		hdrSize := int(binary.LittleEndian.Uint32(data[pos+4 : pos+8]))
		infoFlags := binary.LittleEndian.Uint32(data[pos+8 : pos+12])
		if infoSize >= 28 && pos+infoSize <= len(data) && (infoFlags&0x01) != 0 {
			if hdrSize >= 0x24 && pos+36 <= len(data) {
				uBase := int(binary.LittleEndian.Uint32(data[pos+28 : pos+32]))
				uSuf := int(binary.LittleEndian.Uint32(data[pos+32 : pos+36]))
				if uBase > 0 && pos+uBase < pos+infoSize {
					full := readUTF16ZAt(data[:pos+infoSize], pos+uBase)
					if uSuf > 0 && pos+uSuf < pos+infoSize {
						full += readUTF16ZAt(data[:pos+infoSize], pos+uSuf)
					}
					if strings.HasSuffix(strings.ToLower(strings.TrimSpace(full)), ".exe") {
						return strings.TrimSpace(full)
					}
				}
			}
			aBase := int(binary.LittleEndian.Uint32(data[pos+16 : pos+20]))
			aSuf := int(binary.LittleEndian.Uint32(data[pos+24 : pos+28]))
			if aBase > 0 && pos+aBase < pos+infoSize {
				full := readASCIIZAt(data[:pos+infoSize], pos+aBase)
				if aSuf > 0 && pos+aSuf < pos+infoSize {
					full += readASCIIZAt(data[:pos+infoSize], pos+aSuf)
				}
				if strings.HasSuffix(strings.ToLower(strings.TrimSpace(full)), ".exe") {
					return strings.TrimSpace(full)
				}
			}
		}
	}
	// Fallback: check EnvironmentVariableDataBlock (signature 0xA0000001, size 0x00000314 = 788)
	for i := 76; i+788 <= len(data); i += 2 {
		if binary.LittleEndian.Uint32(data[i:i+4]) == 0x314 && binary.LittleEndian.Uint32(data[i+4:i+8]) == 0xA0000001 {
			if uPath := strings.TrimSpace(readUTF16ZAt(data[:i+788], i+268)); strings.HasSuffix(strings.ToLower(uPath), ".exe") {
				return uPath
			}
			if aPath := strings.TrimSpace(readASCIIZAt(data[:i+268], i+8)); strings.HasSuffix(strings.ToLower(aPath), ".exe") {
				return aPath
			}
		}
	}
	return ""
}

// ClashFallbackPort returns the best local Clash port (preferring SOCKS5/mixed port so both TCP and UDP work).
func (e EnvironmentSnapshot) ClashFallbackPort() (port int, isSocks bool) {
	if e.SystemProxy.SOCKSPort > 0 {
		return e.SystemProxy.SOCKSPort, true
	}
	if e.ClashMixedPort > 0 {
		return e.ClashMixedPort, true
	}
	if e.SystemProxy.HTTPPort > 0 {
		return e.SystemProxy.HTTPPort, false
	}
	return 0, false
}

// Detect inspects physical NIC, system proxy, third-party TUNs, corporate VPN tunnels, and shell conflicts.
func Detect(ownPortMin, ownPortMax int, userHome string) EnvironmentSnapshot {
	return detectOS(ownPortMin, ownPortMax, userHome)
}

// IsSystemProxyInRange reports whether the OS system proxy currently points to 127.0.0.1 in [portMin, portMax].
func IsSystemProxyInRange(portMin, portMax int) (bool, int) {
	return isSystemProxyInRangeOS(portMin, portMax)
}

// SetSystemProxy configures or disables OS system proxy settings cleanly.
func SetSystemProxy(enable bool, host string, port int, customBypass ...string) error {
	return setSystemProxyOS(enable, host, port, customBypass...)
}

// SetMacOSSystemProxy is retained as a cross-platform alias for SetSystemProxy.
func SetMacOSSystemProxy(enable bool, host string, port int, customBypass ...string) error {
	return setSystemProxyOS(enable, host, port, customBypass...)
}

var defaultProxyBypassDomains = []string{
	"127.0.0.1",
	"localhost",
	"*.local",
	"10.0.0.0/8",
	"172.16.0.0/12",
	"192.168.0.0/16",
	"100.64.0.0/10",
}

// FormatWindowsProxyOverride converts bypass domains, IPs, and CIDRs into a Windows WinINet/Chromium
// semicolon-separated ProxyOverride string (converting /8, /12, /16, /24 CIDRs into Windows wildcard octets).
func FormatWindowsProxyOverride(entries []string) string {
	if len(entries) == 0 {
		entries = defaultProxyBypassDomains
	}
	seen := map[string]bool{}
	var out []string
	add := func(tok string) {
		tok = strings.TrimSpace(tok)
		if tok != "" && !seen[strings.ToLower(tok)] {
			seen[strings.ToLower(tok)] = true
			out = append(out, tok)
		}
	}
	for _, raw := range entries {
		e := strings.TrimSpace(raw)
		if e == "" {
			continue
		}
		switch e {
		case "127.0.0.1", "127.0.0.0/8":
			add("127.0.0.1")
			add("127.*")
			continue
		case "10.0.0.0/8":
			add("10.*")
			continue
		case "192.168.0.0/16":
			add("192.168.*")
			continue
		case "172.16.0.0/12":
			for second := 16; second <= 31; second++ {
				add(fmt.Sprintf("172.%d.*", second))
			}
			continue
		case "100.64.0.0/10":
			add("100.64.*")
			continue
		}
		if ip, ipnet, err := net.ParseCIDR(e); err == nil && ipnet != nil {
			ip4 := ip.Mask(ipnet.Mask).To4()
			if ip4 != nil {
				ones, _ := ipnet.Mask.Size()
				switch {
				case ones == 32:
					add(ip4.String())
				case ones >= 24:
					add(fmt.Sprintf("%d.%d.%d.*", ip4[0], ip4[1], ip4[2]))
				case ones >= 16:
					add(fmt.Sprintf("%d.%d.*", ip4[0], ip4[1]))
				case ones >= 8:
					add(fmt.Sprintf("%d.*", ip4[0]))
				}
			}
			continue
		}
		add(e)
	}
	add("<local>")
	return strings.Join(out, ";")
}

func interfacePrimaryIPv4(name string) string {
	ifi, err := net.InterfaceByName(name)
	if err != nil || (ifi.Flags&net.FlagUp) == 0 {
		return ""
	}
	addrs, err := ifi.Addrs()
	if err != nil {
		return ""
	}
	for _, a := range addrs {
		if ipnet, ok := a.(*net.IPNet); ok {
			if ip4 := ipnet.IP.To4(); ip4 != nil && !ip4.IsLinkLocalUnicast() && !ip4.IsLoopback() {
				return ip4.String()
			}
		}
	}
	return ""
}

func interfaceHasIPv4(name string) bool {
	ifi, err := net.InterfaceByName(name)
	if err != nil || (ifi.Flags&net.FlagUp) == 0 || (ifi.Flags&net.FlagLoopback) != 0 {
		return false
	}
	addrs, err := ifi.Addrs()
	if err != nil {
		return false
	}
	for _, a := range addrs {
		if ipnet, ok := a.(*net.IPNet); ok && ipnet.IP.To4() != nil && !ipnet.IP.IsLinkLocalUnicast() {
			return true
		}
	}
	return false
}

// IsCandidateVPNTunnelInterface classifies macOS network interfaces by excluding hardware NICs,
// local hypervisor/bridge interfaces, loopback, and Apple local peer-to-peer interfaces.
func IsCandidateVPNTunnelInterface(name string, flags net.Flags, hwDevices map[string]bool) bool {
	if name == "" || name == "utun99" || name == "utun1024" {
		return false
	}
	if (flags & net.FlagLoopback) != 0 {
		return false
	}
	if hwDevices[name] {
		return false
	}
	for _, nonVPNPrefix := range []string{
		"lo",
		"en",
		"bridge",
		"awdl",
		"llw",
		"ap",
		"anpi",
		"gif",
		"stf",
		"pktap",
		"iptap",
		"XHC",
		"vlan",
		"bond",
		"vmenet",
		"vmnet",
		"vboxnet",
	} {
		if strings.HasPrefix(name, nonVPNPrefix) {
			return false
		}
	}
	return true
}

func isTrivialNonTunnelCIDR(cidr string) bool {
	if cidr == "255.255.255.255/32" || strings.HasPrefix(cidr, "127.") || strings.HasPrefix(cidr, "169.254.") {
		return true
	}
	ipStr, _, _ := strings.Cut(cidr, "/")
	if ip4 := net.ParseIP(ipStr).To4(); ip4 != nil && ip4.IsMulticast() {
		return true
	}
	return false
}

// ParseSysCtlTunnelPIDs parses `netstat -anv -f systm` output and maps utunX / ipsecX interfaces
// (unit - 1) to the PID holding their XNU kernel control socket.
func ParseSysCtlTunnelPIDs(raw string) map[string]int {
	res := map[string]int{}
	sc := bufio.NewScanner(strings.NewReader(raw))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		n := len(fields)
		if n < 6 || fields[0] != "kctl" {
			continue
		}
		ctlName := fields[n-1]
		prefix := ""
		switch ctlName {
		case "com.apple.net.utun_control":
			prefix = "utun"
		case "com.apple.net.ipsec_control":
			prefix = "ipsec"
		default:
			continue
		}
		unit, err := strconv.Atoi(fields[n-3])
		if err != nil || unit < 1 {
			continue
		}
		pid := 0
		for i := n - 4; i >= 1; i-- {
			tok := fields[i]
			colonIdx := strings.LastIndexByte(tok, ':')
			if colonIdx < 0 || colonIdx+1 >= len(tok) {
				continue
			}
			if p, pErr := strconv.Atoi(tok[colonIdx+1:]); pErr == nil && p > 0 {
				pid = p
				break
			}
		}
		if pid > 0 {
			res[prefix+strconv.Itoa(unit-1)] = pid
		}
	}
	return res
}

// ParsePSPIDPaths parses `ps -ww -p ... -o pid=,comm=` output into PID -> full executable path.
func ParsePSPIDPaths(raw string) map[int]string {
	res := map[int]string{}
	sc := bufio.NewScanner(strings.NewReader(raw))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		spaceIdx := strings.IndexAny(line, " \t")
		if spaceIdx <= 0 {
			continue
		}
		pid, err := strconv.Atoi(line[:spaceIdx])
		if err != nil || pid <= 0 {
			continue
		}
		p := strings.TrimSpace(line[spaceIdx+1:])
		if strings.HasPrefix(p, "/") {
			res[pid] = p
		}
	}
	return res
}

var bundleDisplayNameCache sync.Map

// FriendlyTunnelOwnerName derives a clean human-readable client name from an executable path.
func FriendlyTunnelOwnerName(fullPath, iface string) string {
	switch fullPath {
	case "/usr/libexec/nesessionmanager", "/usr/libexec/neagent", "/usr/sbin/racoon":
		return "macOS 系统 VPN"
	case "/usr/sbin/pppd":
		return "PPP / L2TP"
	}
	if idx := strings.Index(fullPath, ".app/"); idx > 0 {
		prefix := fullPath[:idx]
		if name := filepath.Base(prefix); name != "" && name != "." && name != "/" {
			return name
		}
	}
	for _, ext := range []string{".systemextension/", ".appex/"} {
		if idx := strings.Index(fullPath, ext); idx > 0 {
			bundleDir := fullPath[:idx+len(ext)-1]
			if cached, ok := bundleDisplayNameCache.Load(bundleDir); ok {
				if s, _ := cached.(string); s != "" {
					return s
				}
			}
			if name := resolveExtensionBundleName(bundleDir); name != "" {
				bundleDisplayNameCache.Store(bundleDir, name)
				return name
			}
		}
	}
	base := filepath.Base(fullPath)
	if base != "" && base != "." && base != "/" {
		return base
	}
	if strings.HasPrefix(iface, "ppp") {
		return "PPP / L2TP"
	}
	return ""
}

func resolveExtensionBundleName(bundleDir string) string {
	plistPath := filepath.Join(bundleDir, "Contents", "Info.plist")
	for _, key := range []string{"CFBundleDisplayName", "CFBundleName"} {
		if out, err := exec.Command("/usr/bin/plutil", "-extract", key, "raw", "-o", "-", plistPath).Output(); err == nil {
			val := cleanExtensionDisplayName(strings.TrimSpace(string(out)))
			if val != "" && !strings.Contains(val, ".") {
				return val
			}
		}
	}
	rawBase := strings.TrimSuffix(strings.TrimSuffix(filepath.Base(bundleDir), ".systemextension"), ".appex")
	parts := strings.Split(rawBase, ".")
	if len(parts) >= 2 && len(parts[1]) >= 2 {
		p := parts[1]
		return strings.ToUpper(p[:1]) + p[1:]
	}
	return cleanExtensionDisplayName(rawBase)
}

func cleanExtensionDisplayName(s string) string {
	for _, suffix := range []string{
		" Network Extension",
		" Packet Tunnel",
		" VPN Extension",
		" System Extension",
		" Tunnel Extension",
	} {
		if strings.HasSuffix(s, suffix) {
			s = strings.TrimSpace(strings.TrimSuffix(s, suffix))
		}
	}
	return s
}

// ExtractVPNEndpointCIDRsFromDirs parses OpenVPN (.ovpn/.conf) and WireGuard (.conf) profiles in the given
// directories and returns deduplicated /32 IPv4 CIDRs for remote VPN server endpoints.
func ExtractVPNEndpointCIDRsFromDirs(dirs []string) []string {
	seen := map[string]bool{}
	var out []string
	addIP := func(ip net.IP) {
		ip4 := ip.To4()
		if ip4 == nil || ip4.IsLoopback() || ip4.IsMulticast() || ip4.IsUnspecified() || isMyHomeTunIP(ip4) {
			return
		}
		cidr := ip4.String() + "/32"
		if !seen[cidr] {
			seen[cidr] = true
			out = append(out, cidr)
		}
	}

	var hosts []string
	hostSeen := map[string]bool{}
	for _, dir := range dirs {
		dir = strings.TrimSpace(dir)
		if dir == "" {
			continue
		}
		st, err := os.Stat(dir)
		if err != nil || !st.IsDir() {
			continue
		}
		baseDepth := strings.Count(filepath.Clean(dir), string(filepath.Separator))
		_ = filepath.WalkDir(dir, func(path string, d fs.DirEntry, wErr error) error {
			if wErr != nil {
				return nil
			}
			if d.IsDir() {
				depth := strings.Count(filepath.Clean(path), string(filepath.Separator)) - baseDepth
				if depth > 3 {
					return filepath.SkipDir
				}
				return nil
			}
			ext := strings.ToLower(filepath.Ext(d.Name()))
			if ext != ".ovpn" && ext != ".conf" {
				return nil
			}
			info, err := d.Info()
			if err != nil || info.Size() > 512*1024 {
				return nil
			}
			b, err := os.ReadFile(path)
			if err != nil {
				return nil
			}
			for _, host := range extractVPNHostsFromConfig(string(b)) {
				if ip := net.ParseIP(host); ip != nil {
					addIP(ip)
				} else if !hostSeen[host] {
					hostSeen[host] = true
					hosts = append(hosts, host)
				}
			}
			return nil
		})
	}

	resolver := &net.Resolver{}
	for _, h := range hosts {
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		ips, err := resolver.LookupIP(ctx, "ip4", h)
		cancel()
		if err == nil {
			for _, ip := range ips {
				addIP(ip)
			}
		}
	}
	return out
}

func extractVPNHostsFromConfig(content string) []string {
	var hosts []string
	seen := map[string]bool{}
	sc := bufio.NewScanner(strings.NewReader(content))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && strings.EqualFold(fields[0], "remote") {
			h := strings.Trim(fields[1], `"'[]`)
			if h != "" && !seen[h] {
				seen[h] = true
				hosts = append(hosts, h)
			}
			continue
		}
		if eqIdx := strings.IndexByte(line, '='); eqIdx > 0 {
			k := strings.TrimSpace(line[:eqIdx])
			if strings.EqualFold(k, "Endpoint") {
				v := strings.TrimSpace(line[eqIdx+1:])
				if host, _, err := net.SplitHostPort(v); err == nil {
					host = strings.Trim(host, `"'[]`)
					if host != "" && !seen[host] {
						seen[host] = true
						hosts = append(hosts, host)
					}
				}
			}
		}
	}
	return hosts
}

// ParsePhysNICStaticGatewayRoutes extracts static gateway bypass routes installed on physNIC (e.g. en0).
func ParsePhysNICStaticGatewayRoutes(netstatRaw, physNIC string) []string {
	if netstatRaw == "" || physNIC == "" {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	sc := bufio.NewScanner(strings.NewReader(netstatRaw))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 4 {
			continue
		}
		dst := fields[0]
		if dst == "default" || dst == "0.0.0.0/0" || dst == "0/1" || dst == "128.0/1" || dst == "128/1" {
			continue
		}
		netif := fields[len(fields)-1]
		if netif != physNIC {
			continue
		}
		flags := fields[2]
		if !strings.Contains(flags, "U") || !strings.Contains(flags, "G") || !strings.Contains(flags, "S") ||
			strings.Contains(flags, "W") || strings.Contains(flags, "m") {
			continue
		}
		gw := net.ParseIP(fields[1]).To4()
		if gw == nil || gw.IsLoopback() {
			continue
		}
		cidr := parseBSDRouteDestinationWithFilter(dst, isReservedProxyTunIP)
		if cidr == "" {
			continue
		}
		_, ipnet, err := net.ParseCIDR(cidr)
		if err != nil {
			continue
		}
		ones, bits := ipnet.Mask.Size()
		if bits != 32 || ones < 16 {
			continue
		}
		ip4 := ipnet.IP.To4()
		if ip4 == nil || ip4.IsPrivate() || ip4.IsLoopback() || ip4.IsMulticast() || ip4.IsLinkLocalUnicast() || isMyHomeTunIP(ip4) {
			continue
		}
		if !seen[cidr] {
			seen[cidr] = true
			out = append(out, cidr)
		}
	}
	return out
}

func containsString(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}

func isMyHomeTunIP(ip4 net.IP) bool {
	return ip4 != nil && ip4[0] == 198 && ip4[1] == 51 && ip4[2] == 100
}

func isReservedProxyTunIP(ip4 net.IP) bool {
	if ip4 == nil {
		return false
	}
	if ip4[0] == 198 && (ip4[1] == 18 || ip4[1] == 19) {
		return true
	}
	return isMyHomeTunIP(ip4)
}

func parseVPNRouteDestination(dst string) string {
	return parseBSDRouteDestinationWithFilter(dst, isMyHomeTunIP)
}

func parseBSDRouteDestination(dst string) string {
	return parseBSDRouteDestinationWithFilter(dst, isReservedProxyTunIP)
}

func parseBSDRouteDestinationWithFilter(dst string, skipIP func(net.IP) bool) string {
	if dst == "" || dst == "default" || dst == "Destination" {
		return ""
	}
	hostPart := dst
	prefixLen := -1
	if strings.Contains(dst, "/") {
		h, pStr, _ := strings.Cut(dst, "/")
		p, err := strconv.Atoi(pStr)
		if err != nil || p < 8 || p > 32 {
			return ""
		}
		hostPart = h
		prefixLen = p
	}
	octets := strings.Split(hostPart, ".")
	if len(octets) == 0 || len(octets) > 4 {
		return ""
	}
	var b [4]byte
	for i, oc := range octets {
		v, err := strconv.Atoi(oc)
		if err != nil || v < 0 || v > 255 {
			return ""
		}
		b[i] = byte(v)
	}
	if prefixLen < 0 {
		if len(octets) == 4 {
			prefixLen = 32
		} else {
			prefixLen = len(octets) * 8
		}
	}
	if prefixLen < 8 || prefixLen > 32 {
		return ""
	}
	ip := net.IPv4(b[0], b[1], b[2], b[3]).To4()
	if skipIP != nil && skipIP(ip) {
		return ""
	}
	if prefixLen == 32 && (ip.IsLoopback() || ip.IsMulticast()) {
		return ""
	}
	mask := net.CIDRMask(prefixLen, 32)
	return (&net.IPNet{IP: ip.Mask(mask), Mask: mask}).String()
}

func isLocalHost(h string) bool {
	return h == "127.0.0.1" || strings.EqualFold(h, "localhost")
}

func detectClashMixedPortFromPaths(candidates []string, ownPortMin, ownPortMax int) int {
	re := regexp.MustCompile(`(?m)^(?:mixed-port|socks-port)\s*:\s*([0-9]+)\s*$`)
	for _, p := range candidates {
		if p == "" {
			continue
		}
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		m := re.FindStringSubmatch(string(b))
		if len(m) != 2 {
			continue
		}
		port, err := strconv.Atoi(m[1])
		if err != nil || port <= 0 || port > 65535 || (port >= ownPortMin && port <= ownPortMax) {
			continue
		}
		if c, err := net.DialTimeout("tcp4", "127.0.0.1:"+strconv.Itoa(port), 80*time.Millisecond); err == nil {
			_ = c.Close()
			return port
		}
	}
	return 0
}

// WindowsElevatedDaemonTaskName is the Windows Task Scheduler task name used to persist
// one-time UAC Administrator authorization across future MyHomeIP launches without UAC prompts.
const WindowsElevatedDaemonTaskName = "MyHomeIP_ElevatedDaemon"

var winTaskXMLEscaper = strings.NewReplacer(
	"&", "&amp;",
	"<", "&lt;",
	">", "&gt;",
	`"`, "&quot;",
	"'", "&apos;",
)

var winTaskXMLUnescaper = strings.NewReplacer(
	"&quot;", `"`,
	"&apos;", "'",
	"&lt;", "<",
	"&gt;", ">",
	"&amp;", "&",
)

// EscapeWindowsCmdArg quotes a command-line argument following Windows CommandLineToArgvW rules.
func EscapeWindowsCmdArg(s string) string {
	if len(s) == 0 {
		return `""`
	}
	needsQuote := false
	for i := 0; i < len(s); i++ {
		if s[i] == ' ' || s[i] == '\t' || s[i] == '"' {
			needsQuote = true
			break
		}
	}
	if !needsQuote {
		return s
	}
	var b strings.Builder
	b.Grow(len(s) + 8)
	b.WriteByte('"')
	slashes := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			slashes++
		case '"':
			for ; slashes > 0; slashes-- {
				b.WriteString(`\\`)
			}
			b.WriteString(`\"`)
		default:
			for ; slashes > 0; slashes-- {
				b.WriteByte('\\')
			}
			b.WriteByte(s[i])
		}
	}
	for ; slashes > 0; slashes-- {
		b.WriteString(`\\`)
	}
	b.WriteByte('"')
	return b.String()
}

// BuildWindowsElevatedTaskXML constructs a Windows Task Scheduler 1.2 XML definition that runs
// myhomeipd.exe in the interactive user's session with HighestAvailable privileges on demand.
func BuildWindowsElevatedTaskXML(userID, daemonExe, configDir, userHome, singboxBin string) string {
	var argParts []string
	argParts = append(argParts, "--wait-port-handoff")
	if strings.TrimSpace(configDir) != "" {
		argParts = append(argParts, "--config-dir", EscapeWindowsCmdArg(strings.TrimSpace(configDir)))
	}
	if strings.TrimSpace(userHome) != "" {
		argParts = append(argParts, "--user-home", EscapeWindowsCmdArg(strings.TrimSpace(userHome)))
	}
	if strings.TrimSpace(singboxBin) != "" {
		argParts = append(argParts, "--singbox-bin", EscapeWindowsCmdArg(strings.TrimSpace(singboxBin)))
	}
	argsStr := strings.Join(argParts, " ")

	cleanExe := strings.TrimSpace(daemonExe)
	workDir := ""
	if idx := strings.LastIndexAny(cleanExe, `\/`); idx > 0 {
		workDir = cleanExe[:idx]
		if len(workDir) == 2 && workDir[1] == ':' {
			workDir += `\`
		}
	}

	var workDirTag string
	if workDir != "" {
		workDirTag = "\n      <WorkingDirectory>" + winTaskXMLEscaper.Replace(workDir) + "</WorkingDirectory>"
	}

	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>MyHomeIP Elevated Daemon</Description>
    <URI>\%s</URI>
  </RegistrationInfo>
  <Principals>
    <Principal id="Author">
      <UserId>%s</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>Parallel</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>false</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>7</Priority>
  </Settings>
  <Triggers />
  <Actions Context="Author">
    <Exec>
      <Command>%s</Command>
      <Arguments>%s</Arguments>%s
    </Exec>
  </Actions>
</Task>`,
		WindowsElevatedDaemonTaskName,
		winTaskXMLEscaper.Replace(strings.TrimSpace(userID)),
		winTaskXMLEscaper.Replace(cleanExe),
		winTaskXMLEscaper.Replace(argsStr),
		workDirTag,
	)
}

// ExtractWindowsTaskXMLCommand extracts and unescapes the <Command> executable path from schtasks XML output.
func ExtractWindowsTaskXMLCommand(xmlText string) string {
	lower := strings.ToLower(xmlText)
	start := strings.Index(lower, "<command>")
	if start < 0 {
		return ""
	}
	start += len("<command>")
	endRel := strings.Index(lower[start:], "</command>")
	if endRel < 0 {
		return ""
	}
	rawCmd := strings.TrimSpace(xmlText[start : start+endRel])
	rawCmd = winTaskXMLUnescaper.Replace(rawCmd)
	return strings.Trim(strings.TrimSpace(rawCmd), `"`)
}

// SanitizePhysicalDNS filters candidate DNS server strings down to clean, non-loopback,
// non-FakeIP (198.18.0.0/15), non-TUN-synthetic (198.51.100.0/24) IPv4 unicast addresses.
func SanitizePhysicalDNS(candidates []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, raw := range candidates {
		for _, tok := range strings.FieldsFunc(raw, func(r rune) bool {
			return r == ',' || r == ';' || r == ' ' || r == '\t' || r == '\r' || r == '\n'
		}) {
			ip := net.ParseIP(strings.TrimSpace(tok))
			if ip == nil {
				continue
			}
			ip4 := ip.To4()
			if ip4 == nil || ip4.IsUnspecified() || ip4.IsLoopback() || ip4.IsLinkLocalUnicast() || ip4.IsMulticast() {
				continue
			}
			if ip4[0] == 255 {
				continue
			}
			// Reject RFC 2544 Fake-IP range (198.18.0.0/15) and RFC 5737 synthetic TUN subnet (198.51.100.0/24)
			if ip4[0] == 198 && (ip4[1] == 18 || ip4[1] == 19 || (ip4[1] == 51 && ip4[2] == 100)) {
				continue
			}
			s := ip4.String()
			if !seen[s] {
				seen[s] = true
				out = append(out, s)
			}
		}
	}
	return out
}

// rfc8484ProbeQuery is a 28-byte DNS wire query (ID=0, RD=1, QNAME=taobao.com, QTYPE=A, QCLASS=IN).
var rfc8484ProbeQuery = []byte{
	0x00, 0x00, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x06, 't', 'a', 'o', 'b', 'a', 'o', 0x03, 'c', 'o', 'm', 0x00,
	0x00, 0x01, 0x00, 0x01,
}

// ProbeDirectDoH verifies whether encrypted DoH (https://223.5.5.5/dns-query) is genuinely reachable
// directly over the specified physical network interface (bypassing TUN routes and detecting Captive Portal
// or enterprise firewall TLS interception/blocking).
func ProbeDirectDoH(ctx context.Context, physNIC string) bool {
	probeCtx, cancel := context.WithTimeout(ctx, 1600*time.Millisecond)
	defer cancel()

	dialer := &net.Dialer{
		Timeout: 1300 * time.Millisecond,
		Control: bindSocketToInterfaceControl(physNIC),
	}
	tr := &http.Transport{
		Proxy:               nil,
		DialContext:         dialer.DialContext,
		DisableKeepAlives:   true,
		ForceAttemptHTTP2:   true,
		TLSHandshakeTimeout: 1300 * time.Millisecond,
		TLSClientConfig: &tls.Config{
			ServerName: "223.5.5.5",
			MinVersion: tls.VersionTLS12,
		},
	}
	defer tr.CloseIdleConnections()

	req, err := http.NewRequestWithContext(probeCtx, http.MethodPost, "https://223.5.5.5/dns-query", bytes.NewReader(rfc8484ProbeQuery))
	if err != nil {
		return false
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")

	cl := &http.Client{
		Transport: tr,
		Timeout:   1600 * time.Millisecond,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := cl.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false
	}
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	if !strings.Contains(ct, "application/dns-message") {
		return false
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 512))
	if err != nil || len(body) < 12 {
		return false
	}
	// QR bit must be 1 (response) and RCODE must be 0 (NOERROR)
	return (body[2]&0x80) != 0 && (body[3]&0x0F) == 0
}

// NewPhysicalInterfaceDialer creates a net.Dialer whose TCP/UDP sockets and DNS lookups
// are bound directly to physNIC (IP_UNICAST_IF on Windows, IP_BOUND_IF on macOS), bypassing
// any active or wedged TUN virtual adapter routes and synthetic TUN DNS servers.
func NewPhysicalInterfaceDialer(physNIC string, timeout time.Duration, physicalDNS []string) *net.Dialer {
	if timeout <= 0 {
		timeout = 6 * time.Second
	}
	ctrl := bindSocketToInterfaceControl(physNIC)
	dnsList := make([]string, 0, len(physicalDNS)+3)
	for _, ip := range SanitizePhysicalDNS(physicalDNS) {
		if parsed := net.ParseIP(ip); parsed != nil && parsed.To4() != nil {
			dnsList = append(dnsList, net.JoinHostPort(ip, "53"))
		}
	}
	dnsList = append(dnsList, "223.5.5.5:53", "119.29.29.29:53", "1.1.1.1:53")

	var idxMu sync.Mutex
	dnsIdx := 0
	dnsDialer := &net.Dialer{
		Timeout: 2500 * time.Millisecond,
		Control: ctrl,
	}
	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			idxMu.Lock()
			target := dnsList[dnsIdx%len(dnsList)]
			dnsIdx++
			idxMu.Unlock()
			if strings.HasPrefix(network, "tcp") {
				return dnsDialer.DialContext(ctx, "tcp4", target)
			}
			return dnsDialer.DialContext(ctx, "udp4", target)
		},
	}
	return &net.Dialer{
		Timeout:  timeout,
		Control:  ctrl,
		Resolver: resolver,
	}
}
