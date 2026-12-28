//go:build windows

package netenv

import (
	"context"
	"encoding/binary"
	"fmt"
	"io/fs"
	"math"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf16"
	"unicode/utf8"
	"unsafe"
)

const (
	hkeyCurrentUser               = uintptr(0x80000001)
	keyQueryValue                 = 0x0001
	keySetValue                   = 0x0002
	regSZ                         = 1
	regDWORD                      = 4
	internetOptionSettingsChanged = 39
	internetOptionRefresh         = 37
	tokenQuery                    = 0x0008
	tokenElevationClass           = 20
	errorInsufficientBuffer       = 122
	mibIPRouteTypeIndirect        = 4
)

const internetSettingsSubKey = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`

var (
	modAdvapi32              = syscall.NewLazyDLL("advapi32.dll")
	procOpenProcessToken     = modAdvapi32.NewProc("OpenProcessToken")
	procGetTokenInformation  = modAdvapi32.NewProc("GetTokenInformation")
	procRegOpenKeyExW        = modAdvapi32.NewProc("RegOpenKeyExW")
	procRegQueryValueExW     = modAdvapi32.NewProc("RegQueryValueExW")
	procRegSetValueExW       = modAdvapi32.NewProc("RegSetValueExW")
	procRegCloseKey          = modAdvapi32.NewProc("RegCloseKey")

	modKernel32              = syscall.NewLazyDLL("kernel32.dll")
	procGetCurrentProcess    = modKernel32.NewProc("GetCurrentProcess")
	procCloseHandle          = modKernel32.NewProc("CloseHandle")
	procMultiByteToWideChar  = modKernel32.NewProc("MultiByteToWideChar")

	modWininet               = syscall.NewLazyDLL("wininet.dll")
	procInternetSetOptionW   = modWininet.NewProc("InternetSetOptionW")

	modIPHlpAPI           = syscall.NewLazyDLL("iphlpapi.dll")
	procGetIpForwardTable = modIPHlpAPI.NewProc("GetIpForwardTable")
	procGetPerAdapterInfo = modIPHlpAPI.NewProc("GetPerAdapterInfo")

	modDnsAPI                 = syscall.NewLazyDLL("dnsapi.dll")
	procDnsFlushResolverCache = modDnsAPI.NewProc("DnsFlushResolverCache")
)

type mibIPForwardRow struct {
	ForwardDest      uint32
	ForwardMask      uint32
	ForwardPolicy    uint32
	ForwardNextHop   uint32
	ForwardIfIndex   uint32
	ForwardType      uint32
	ForwardProto     uint32
	ForwardAge       uint32
	ForwardNextHopAS uint32
	ForwardMetric1   uint32
	ForwardMetric2   uint32
	ForwardMetric3   uint32
	ForwardMetric4   uint32
	ForwardMetric5   uint32
}

// IsPrivileged reports whether the current process holds an elevated Administrator token on Windows.
func IsPrivileged() bool {
	curProc, _, _ := procGetCurrentProcess.Call()
	var token syscall.Handle
	r1, _, _ := procOpenProcessToken.Call(curProc, tokenQuery, uintptr(unsafe.Pointer(&token)))
	if r1 == 0 || token == 0 {
		return false
	}
	defer procCloseHandle.Call(uintptr(token))

	var elevated uint32
	var retLen uint32
	r2, _, _ := procGetTokenInformation.Call(
		uintptr(token),
		tokenElevationClass,
		uintptr(unsafe.Pointer(&elevated)),
		unsafe.Sizeof(elevated),
		uintptr(unsafe.Pointer(&retLen)),
	)
	return r2 != 0 && elevated != 0
}

// DefaultConfigDir returns %APPDATA%\MyHomeIP on Windows.
func DefaultConfigDir(userHome string) string {
	if userHome != "" {
		cand := filepath.Join(userHome, "AppData", "Roaming", "MyHomeIP")
		if _, err := os.Stat(filepath.Dir(cand)); err == nil {
			return cand
		}
	}
	if appData := os.Getenv("APPDATA"); appData != "" {
		return filepath.Join(appData, "MyHomeIP")
	}
	if userHome == "" {
		userHome, _ = os.UserHomeDir()
	}
	return filepath.Join(userHome, "AppData", "Roaming", "MyHomeIP")
}

const winCreateNoWindow = 0x08000000

// HideSubprocessWindow suppresses console window creation when spawning helper CLI processes on Windows.
func HideSubprocessWindow(cmd *exec.Cmd) {
	if cmd != nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{
			HideWindow:    true,
			CreationFlags: winCreateNoWindow,
		}
	}
}

// FlushSystemDNSCache flushes the Windows DNS client cache via dnsapi.dll without spawning subprocesses.
func FlushSystemDNSCache() {
	if procDnsFlushResolverCache.Find() == nil {
		_, _, _ = procDnsFlushResolverCache.Call()
	}
}

func expandWindowsEnvVars(raw string, userHome string) string {
	if !strings.Contains(raw, "%") {
		return raw
	}
	repl := func(key string) string {
		if v := os.Getenv(key); v != "" {
			return v
		}
		if userHome != "" {
			switch strings.ToUpper(key) {
			case "USERPROFILE":
				return userHome
			case "LOCALAPPDATA":
				return filepath.Join(userHome, "AppData", "Local")
			case "APPDATA":
				return filepath.Join(userHome, "AppData", "Roaming")
			}
		}
		return "%" + key + "%"
	}
	var out strings.Builder
	for i := 0; i < len(raw); {
		if raw[i] == '%' {
			if end := strings.IndexByte(raw[i+1:], '%'); end > 0 {
				key := raw[i+1 : i+1+end]
				out.WriteString(repl(key))
				i += end + 2
				continue
			}
		}
		out.WriteByte(raw[i])
		i++
	}
	return out.String()
}

// ListInstalledApps discovers installed desktop .exe applications using Start Menu / Desktop .lnk shortcuts,
// known vendor layouts, WindowsApps aliases, and standard Program Files / Local Programs directories.
func ListInstalledApps(userHome string) []DiscoveredApp {
	var roots []string
	seenRoot := map[string]bool{}
	addRoot := func(dir string) {
		dir = strings.TrimSpace(dir)
		if dir == "" {
			return
		}
		clean := filepath.Clean(dir)
		key := strings.ToLower(clean)
		if seenRoot[key] {
			return
		}
		if st, err := os.Stat(clean); err == nil && st.IsDir() {
			seenRoot[key] = true
			roots = append(roots, clean)
		}
	}

	var localAppRoot string
	var roamingAppRoot string
	if userHome != "" {
		localAppRoot = filepath.Join(userHome, "AppData", "Local")
		roamingAppRoot = filepath.Join(userHome, "AppData", "Roaming")
	} else {
		localAppRoot = os.Getenv("LOCALAPPDATA")
		roamingAppRoot = os.Getenv("APPDATA")
	}
	if localAppRoot != "" {
		addRoot(filepath.Join(localAppRoot, "Programs"))
	}
	for _, envName := range []string{"ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"} {
		if v := os.Getenv(envName); v != "" {
			addRoot(v)
		}
	}

	sysRootLower := strings.ToLower(strings.TrimSpace(os.Getenv("SystemRoot")))
	if sysRootLower != "" {
		sysRootLower = strings.TrimRight(filepath.Clean(sysRootLower), `\`) + `\`
	}

	isSystemPath := func(p string) bool {
		if sysRootLower == "" {
			return false
		}
		lp := strings.ToLower(filepath.Clean(p))
		return strings.HasPrefix(lp, sysRootLower)
	}

	skipNames := []string{
		"unins", "setup", "update", "crashpad", "crashreporter",
		"squirrel", "helper", "vc_redist", "dxsetup", "myhomeip", "sing-box", "traffic-box",
		"createdump", "nacl64",
	}
	isNoiseExe := func(baseLower string) bool {
		for _, kw := range skipNames {
			if strings.Contains(baseLower, kw) {
				return true
			}
		}
		return false
	}

	seenDir := map[string]bool{}
	seenPath := map[string]bool{}
	var apps []DiscoveredApp

	addDiscovered := func(name, exePath, dirKey string) {
		exePath = filepath.Clean(exePath)
		if isSystemPath(exePath) {
			return
		}
		pathKey := strings.ToLower(exePath)
		if seenPath[pathKey] {
			return
		}
		if dirKey != "" {
			dk := strings.ToLower(filepath.Clean(dirKey))
			if seenDir[dk] {
				return
			}
			seenDir[dk] = true
		}
		name = strings.TrimSpace(name)
		if name == "" {
			base := filepath.Base(exePath)
			name = strings.TrimSuffix(base, filepath.Ext(base))
		}
		seenPath[pathKey] = true
		apps = append(apps, DiscoveredApp{Name: name, Path: exePath})
	}

	// 1. Parse Start Menu & Desktop .lnk shortcuts first (discovers apps on D:\, E:\, etc. and learns custom software roots)
	customSoftFolderNames := map[string]bool{
		"program files":       true,
		"program files (x86)": true,
		"programs":            true,
		"software":            true,
		"apps":                true,
	}
	var shortcutDirs []string
	if pd := os.Getenv("ProgramData"); pd != "" {
		shortcutDirs = append(shortcutDirs, filepath.Join(pd, "Microsoft", "Windows", "Start Menu", "Programs"))
	}
	if roamingAppRoot != "" {
		shortcutDirs = append(shortcutDirs, filepath.Join(roamingAppRoot, "Microsoft", "Windows", "Start Menu", "Programs"))
	}
	if userHome != "" {
		shortcutDirs = append(shortcutDirs, filepath.Join(userHome, "Desktop"))
	}
	for _, sDir := range shortcutDirs {
		cleanSDir := filepath.Clean(sDir)
		baseDepth := strings.Count(cleanSDir, `\`)
		_ = filepath.WalkDir(cleanSDir, func(p string, d fs.DirEntry, wErr error) error {
			if wErr != nil {
				return nil
			}
			depth := strings.Count(filepath.Clean(p), `\`) - baseDepth
			if d.IsDir() {
				if depth > 3 {
					return filepath.SkipDir
				}
				dl := strings.ToLower(d.Name())
				if strings.HasPrefix(dl, "windows ") || dl == "accessibility" || dl == "maintenance" {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(strings.ToLower(d.Name()), ".lnk") {
				return nil
			}
			lnkTitle := strings.TrimSpace(d.Name()[:len(d.Name())-4])
			ltLower := strings.ToLower(lnkTitle)
			if strings.Contains(ltLower, "unins") || strings.Contains(ltLower, "卸载") ||
				strings.Contains(ltLower, "myhomeip") {
				return nil
			}
			info, iErr := d.Info()
			if iErr != nil || info.Size() <= 76 || info.Size() > 131072 {
				return nil
			}
			raw, rErr := os.ReadFile(p)
			if rErr != nil {
				return nil
			}
			target := expandWindowsEnvVars(ParseWindowsLnkTarget(raw), userHome)
			if target == "" || isSystemPath(target) || isNoiseExe(strings.ToLower(filepath.Base(target))) {
				return nil
			}
			if st, sErr := os.Stat(target); sErr == nil && !st.IsDir() {
				appDir := filepath.Dir(target)
				addDiscovered(lnkTitle, target, appDir)
				for cur := filepath.Dir(appDir); len(cur) > 3; {
					base := strings.ToLower(filepath.Base(cur))
					if customSoftFolderNames[base] {
						addRoot(cur)
						break
					}
					next := filepath.Dir(cur)
					if next == cur {
						break
					}
					cur = next
				}
			}
			return nil
		})
	}

	// 2. Exact known multi-depth vendor layouts across discovered software roots
	type vendorGlob struct {
		name    string
		pattern string
	}
	var knownGlobs []vendorGlob
	for _, r := range roots {
		knownGlobs = append(knownGlobs,
			vendorGlob{"Google Drive", filepath.Join(r, "Google", "Drive File Stream", "*", "GoogleDriveFS.exe")},
			vendorGlob{"Google Earth Pro", filepath.Join(r, "Google", "Google Earth Pro", "client", "googleearth.exe")},
			vendorGlob{"Android Studio", filepath.Join(r, "Android", "Android Studio", "bin", "studio64.exe")},
			vendorGlob{"Android Studio", filepath.Join(r, "Android Studio", "bin", "studio64.exe")},
		)
	}
	if localAppRoot != "" {
		knownGlobs = append(knownGlobs,
			vendorGlob{"Android Studio", filepath.Join(localAppRoot, "JetBrains", "Toolbox", "apps", "AndroidStudio", "*", "*", "bin", "studio64.exe")},
			vendorGlob{"Android Studio", filepath.Join(localAppRoot, "JetBrains", "Toolbox", "apps", "AndroidStudio", "*", "bin", "studio64.exe")},
			vendorGlob{"Claude", filepath.Join(localAppRoot, "AnthropicClaude", "claude.exe")},
			vendorGlob{"Claude", filepath.Join(localAppRoot, "AnthropicClaude", "app-*", "claude.exe")},
			vendorGlob{"CapCut", filepath.Join(localAppRoot, "CapCut", "Apps", "CapCut.exe")},
			vendorGlob{"CapCut", filepath.Join(localAppRoot, "CapCut", "Apps", "*", "CapCut.exe")},
			vendorGlob{"TikTok LIVE Studio", filepath.Join(localAppRoot, "TikTok LIVE Studio", "*", "TikTok LIVE Studio.exe")},
		)
	}
	for _, kg := range knownGlobs {
		matches, _ := filepath.Glob(kg.pattern)
		if len(matches) == 0 {
			continue
		}
		sort.Strings(matches)
		pick := matches[len(matches)-1]
		if st, sErr := os.Stat(pick); sErr == nil && !st.IsDir() {
			addDiscovered(kg.name, pick, filepath.Dir(pick))
		}
	}

	// 3. Microsoft Store / MSIX desktop app execution aliases (%LOCALAPPDATA%\Microsoft\WindowsApps\*.exe)
	if localAppRoot != "" {
		winAppsAliasDir := filepath.Join(localAppRoot, "Microsoft", "WindowsApps")
		if aliasEntries, aErr := os.ReadDir(winAppsAliasDir); aErr == nil {
			skipStoreCLI := []string{
				"python", "pip", "idle", "ubuntu", "debian", "kali", "opensuse",
				"gamebar", "xbox", "msteams", "getstarted", "skype", "onedrive", "appinstaller",
			}
			for _, ae := range aliasEntries {
				if ae.IsDir() {
					continue
				}
				aLower := strings.ToLower(ae.Name())
				if !strings.HasSuffix(aLower, ".exe") || strings.HasPrefix(aLower, "windows") || isNoiseExe(aLower) {
					continue
				}
				skipIt := false
				for _, kw := range skipStoreCLI {
					if strings.Contains(aLower, kw) {
						skipIt = true
						break
					}
				}
				if skipIt {
					continue
				}
				fullAlias := filepath.Join(winAppsAliasDir, ae.Name())
				stem := ae.Name()[:len(ae.Name())-4]
				addDiscovered(stem, fullAlias, "")
			}
		}
	}

	scanAppDirectory := func(appRoot, hintName string) (string, string) {
		cleanRoot := filepath.Clean(appRoot)
		baseDepth := strings.Count(cleanRoot, `\`)
		var bestExe string
		var bestName string
		bestScore := -1
		hintLower := strings.ToLower(strings.TrimSpace(hintName))

		_ = filepath.WalkDir(cleanRoot, func(p string, d fs.DirEntry, wErr error) error {
			if wErr != nil {
				return nil
			}
			depth := strings.Count(filepath.Clean(p), `\`) - baseDepth
			if d.IsDir() {
				if depth > 2 {
					return filepath.SkipDir
				}
				dl := strings.ToLower(d.Name())
				if dl == "locales" || dl == "resources" || dl == "swiftshader" || dl == "lib" || dl == "drivers" {
					return filepath.SkipDir
				}
				return nil
			}
			nameLower := strings.ToLower(d.Name())
			if !strings.HasSuffix(nameLower, ".exe") || isNoiseExe(nameLower) {
				return nil
			}
			stem := d.Name()[:len(d.Name())-4]
			stemLower := strings.ToLower(stem)
			score := 10 - depth*2
			if hintLower != "" && (strings.EqualFold(stem, hintName) || strings.Contains(hintLower, stemLower) || strings.Contains(stemLower, hintLower)) {
				score += 20
			}
			if score > bestScore {
				bestScore = score
				bestExe = p
				bestName = stem
			}
			return nil
		})
		return bestExe, bestName
	}

	// 4. Scan standard software directory roots (%LOCALAPPDATA%\Programs, Program Files, and .lnk-discovered roots)
	for _, root := range roots {
		entries, err := os.ReadDir(root)
		if err != nil {
			continue
		}
		for _, top := range entries {
			if !top.IsDir() {
				continue
			}
			topName := top.Name()
			topLower := strings.ToLower(topName)
			if strings.HasPrefix(topLower, "windows") || strings.HasPrefix(topLower, ".") ||
				topLower == "common files" || topLower == "msbuild" ||
				topLower == "reference assemblies" || topLower == "microsoft" ||
				strings.Contains(topLower, "myhomeip") {
				continue
			}
			appRoot := filepath.Join(root, topName)
			if seenDir[strings.ToLower(filepath.Clean(appRoot))] {
				continue
			}
			if bestExe, bestName := scanAppDirectory(appRoot, topName); bestExe != "" {
				addDiscovered(bestName, bestExe, appRoot)
			}
		}
	}

	sort.Slice(apps, func(i, j int) bool {
		li, lj := strings.ToLower(apps[i].Name), strings.ToLower(apps[j].Name)
		if li != lj {
			return li < lj
		}
		return strings.ToLower(apps[i].Path) < strings.ToLower(apps[j].Path)
	})
	return apps
}

func uint32ToIPv4(v uint32) net.IP {
	return net.IPv4(byte(v), byte(v>>8), byte(v>>16), byte(v>>24)).To4()
}

func readIPForwardRows() []mibIPForwardRow {
	var size uint32 = 16384
	for attempt := 0; attempt < 4; attempt++ {
		buf := make([]byte, size)
		ret, _, _ := procGetIpForwardTable.Call(
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&size)),
			0,
		)
		if ret == errorInsufficientBuffer {
			size += 16384
			continue
		}
		if ret != 0 || len(buf) < 4 {
			return nil
		}
		num := *(*uint32)(unsafe.Pointer(&buf[0]))
		const rowSz = unsafe.Sizeof(mibIPForwardRow{})
		maxRows := uint32(uintptr(len(buf)-4) / rowSz)
		if num > maxRows {
			num = maxRows
		}
		if num == 0 {
			return nil
		}
		src := unsafe.Slice((*mibIPForwardRow)(unsafe.Pointer(&buf[4])), num)
		out := make([]mibIPForwardRow, num)
		copy(out, src)
		return out
	}
	return nil
}

func isWindowsVirtualNonPhysicalName(name string) bool {
	l := strings.ToLower(strings.TrimSpace(name))
	if l == "" || strings.HasPrefix(l, "myhomeip") || l == "utun99" {
		return true
	}
	for _, kw := range []string{
		"loopback", "wintun", "tun", "tap", "utun", "meta", "mihomo", "clash",
		"sing-box", "traffic-box", "trafficbox", "vpn", "wireguard", "tailscale", "zerotier", "anyconnect",
		"forti", "sangfor", "easyconnect", "corplink", "feilian", "vethernet",
		"wsl", "hyper-v", "vmware", "virtualbox", "teredo", "isatap", "bluetooth",
	} {
		if strings.Contains(l, kw) {
			return true
		}
	}
	return false
}

func isWindowsCandidateVPNInterface(name string, flags net.Flags) (bool, string) {
	if (flags&net.FlagUp) == 0 || (flags&net.FlagLoopback) != 0 {
		return false, ""
	}
	l := strings.ToLower(strings.TrimSpace(name))
	if l == "" || strings.HasPrefix(l, "myhomeip") || l == "utun99" {
		return false, ""
	}
	// Exclude hypervisor, WSL, and other proxy TUN adapters
	for _, nonVPN := range []string{"vethernet", "wsl", "hyper-v", "vmware", "virtualbox", "meta", "mihomo", "clash", "sing-box", "traffic-box", "trafficbox", "bluetooth"} {
		if strings.Contains(l, nonVPN) {
			return false, ""
		}
	}
	switch {
	case strings.Contains(l, "openvpn") || strings.Contains(l, "tap"):
		return true, "OpenVPN"
	case strings.Contains(l, "wireguard"):
		return true, "WireGuard"
	case strings.Contains(l, "tailscale"):
		return true, "Tailscale"
	case strings.Contains(l, "zerotier"):
		return true, "ZeroTier"
	case strings.Contains(l, "anyconnect") || strings.Contains(l, "cisco"):
		return true, "Cisco AnyConnect"
	case strings.Contains(l, "forti"):
		return true, "FortiClient"
	case strings.Contains(l, "sangfor") || strings.Contains(l, "easyconnect") || strings.Contains(l, "atrust"):
		return true, "深信服 VPN"
	case strings.Contains(l, "corplink") || strings.Contains(l, "feilian"):
		return true, "飞连 VPN"
	case strings.Contains(l, "vpn") || strings.Contains(l, "tun"):
		return true, "VPN Tunnel"
	}
	return false, ""
}

func detectOS(ownPortMin, ownPortMax int, userHome string) EnvironmentSnapshot {
	rows := readIPForwardRows()
	otherTUN := detectOtherProxyTUNWindows()
	physNIC, physIfIdx := detectPhysicalNICWindows(rows)
	localSubnets, vpnTunnels := detectSubnetsAndVPNTunnelsWindows(rows, physIfIdx, otherTUN, userHome)

	return EnvironmentSnapshot{
		PhysicalInterface: physNIC,
		PhysicalIPv4:      interfacePrimaryIPv4(physNIC),
		PhysicalDNS:       detectPhysicalDNSWindows(physIfIdx, physNIC),
		LocalSubnets:      localSubnets,
		VPNTunnels:        vpnTunnels,
		SystemProxy:       detectSystemProxyWindows(ownPortMin, ownPortMax),
		ClashMixedPort:    detectClashMixedPortWindows(userHome, ownPortMin, ownPortMax),
		OtherProxyTUN:     otherTUN,
	}
}

func detectPhysicalNICWindows(rows []mibIPForwardRow) (string, int) {
	// 1. Inspect 0.0.0.0/0 default gateway routes (unaffected by /9../2 split TUN routes)
	bestMetric := uint32(math.MaxUint32)
	bestName := ""
	bestIdx := 0
	for _, r := range rows {
		if r.ForwardDest != 0 || r.ForwardMask != 0 {
			continue
		}
		ifi, err := net.InterfaceByIndex(int(r.ForwardIfIndex))
		if err != nil || (ifi.Flags&net.FlagUp) == 0 || (ifi.Flags&net.FlagLoopback) != 0 {
			continue
		}
		if isWindowsVirtualNonPhysicalName(ifi.Name) || !interfaceHasIPv4(ifi.Name) {
			continue
		}
		if r.ForwardMetric1 < bestMetric {
			bestMetric = r.ForwardMetric1
			bestName = ifi.Name
			bestIdx = ifi.Index
		}
	}
	if bestName != "" {
		return bestName, bestIdx
	}

	// 2. Fallback: pick first active hardware-looking interface with a non-link-local IPv4
	ifaces, _ := net.Interfaces()
	for _, ifi := range ifaces {
		if (ifi.Flags&net.FlagUp) == 0 || (ifi.Flags&net.FlagLoopback) != 0 {
			continue
		}
		if isWindowsVirtualNonPhysicalName(ifi.Name) {
			continue
		}
		if interfaceHasIPv4(ifi.Name) {
			return ifi.Name, ifi.Index
		}
	}
	return "Ethernet", 0
}

func detectOtherProxyTUNWindows() string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	for _, ifi := range ifaces {
		if (ifi.Flags&net.FlagUp) == 0 || strings.HasPrefix(strings.ToLower(ifi.Name), "myhomeip") {
			continue
		}
		ln := strings.ToLower(ifi.Name)
		if ln == "meta" || ln == "mihomo" || ln == "clash" {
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

func detectSubnetsAndVPNTunnelsWindows(rows []mibIPForwardRow, physIfIdx int, otherProxyTUN, userHome string) ([]string, []VPNTunnelInfo) {
	seen := map[string]bool{}
	var subnets []string
	add := func(cidr string) {
		if cidr != "" && !seen[cidr] {
			seen[cidr] = true
			subnets = append(subnets, cidr)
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

	// Scan common Windows OpenVPN & WireGuard config directories for VPN outer server endpoints
	var cfgDirs []string
	if userHome != "" {
		cfgDirs = append(cfgDirs,
			filepath.Join(userHome, "OpenVPN", "config"),
			filepath.Join(userHome, "AppData", "Roaming", "OpenVPN Connect", "profiles"),
		)
	}
	for _, pf := range []string{os.Getenv("ProgramFiles"), os.Getenv("ProgramFiles(x86)")} {
		if pf != "" {
			cfgDirs = append(cfgDirs,
				filepath.Join(pf, "OpenVPN", "config"),
				filepath.Join(pf, "OpenVPN Connect", "config"),
			)
		}
	}
	for _, ep := range ExtractVPNEndpointCIDRsFromDirs(cfgDirs) {
		add(ep)
	}

	// Note: Do NOT harvest dynamic /16../32 indirect routes on physIfIdx into LocalSubnets (tun.route_exclude_address)
	// on Windows. HighPriorityTUNRoutes uses /9../2 prefixes, so any /16../32 route installed on physIfIdx by OpenVPN,
	// corporate VPNs, or game accelerators (such as NetEase UU Accelerator rotating /32 node routes) ALREADY wins
	// Longest-Prefix Match in the Windows IPv4 routing table natively — whereas embedding transient /32 routes into
	// route_exclude_address alters sing-box-runtime.json's hash and needlessly tears down/recreates the WinTun adapter.

	ifaces, _ := net.Interfaces()
	vpnOwnerByIdx := map[int]string{}
	vpnNameByIdx := map[int]string{}
	vpnRoutes := map[string][]string{}
	vpnRouteSeen := map[string]map[string]bool{}
	addVPNRoute := func(ifName, cidr string) {
		if ifName == "" || cidr == "" || isTrivialNonTunnelCIDR(cidr) {
			return
		}
		add(cidr)
		if vpnRouteSeen[ifName] == nil {
			vpnRouteSeen[ifName] = map[string]bool{}
		}
		if !vpnRouteSeen[ifName][cidr] {
			vpnRouteSeen[ifName][cidr] = true
			vpnRoutes[ifName] = append(vpnRoutes[ifName], cidr)
		}
	}

	for _, ifi := range ifaces {
		if (ifi.Flags & net.FlagUp) == 0 {
			continue
		}
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(ifi.Name)), "myhomeip") || (otherProxyTUN != "" && ifi.Name == otherProxyTUN) {
			continue
		}
		isVPN, owner := isWindowsCandidateVPNInterface(ifi.Name, ifi.Flags)
		if isVPN {
			vpnOwnerByIdx[ifi.Index] = owner
			vpnNameByIdx[ifi.Index] = ifi.Name
		}
		addrs, _ := ifi.Addrs()
		for _, a := range addrs {
			ipnet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip4 := ipnet.IP.To4()
			if ip4 == nil || ip4.IsLoopback() || ip4.IsLinkLocalUnicast() || ip4.IsMulticast() || isReservedProxyTunIP(ip4) {
				continue
			}
			ones, bits := ipnet.Mask.Size()
			if bits == 32 && ones >= 8 && ones <= 32 {
				cidr := (&net.IPNet{IP: ip4.Mask(ipnet.Mask), Mask: ipnet.Mask}).String()
				if isVPN {
					addVPNRoute(ifi.Name, cidr)
				} else {
					add(cidr)
				}
			}
		}
	}

	for _, r := range rows {
		ifName, ok := vpnNameByIdx[int(r.ForwardIfIndex)]
		if !ok || r.ForwardDest == 0 {
			continue
		}
		dstIP := uint32ToIPv4(r.ForwardDest)
		mask := net.IPMask(uint32ToIPv4(r.ForwardMask))
		ones, bits := mask.Size()
		if dstIP == nil || bits != 32 || ones < 8 || ones > 32 || isReservedProxyTunIP(dstIP) {
			continue
		}
		cidr := (&net.IPNet{IP: dstIP.Mask(mask), Mask: mask}).String()
		addVPNRoute(ifName, cidr)
	}

	var tunnels []VPNTunnelInfo
	if len(vpnRoutes) > 0 {
		names := make([]string, 0, len(vpnRoutes))
		ownerByName := map[string]string{}
		idxByName := map[string]int{}
		for idx, n := range vpnNameByIdx {
			ownerByName[n] = vpnOwnerByIdx[idx]
			idxByName[n] = idx
		}
		for n := range vpnRoutes {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			tunnels = append(tunnels, VPNTunnelInfo{
				Interface:  n,
				OwnerName:  ownerByName[n],
				Routes:     vpnRoutes[n],
				DNSServers: detectPhysicalDNSWindows(idxByName[n], n),
			})
		}
	}
	return subnets, tunnels
}

func detectClashMixedPortWindows(userHome string, ownPortMin, ownPortMax int) int {
	var paths []string
	if appData := os.Getenv("APPDATA"); appData != "" {
		paths = append(paths,
			filepath.Join(appData, "io.github.clash-verge-rev.clash-verge-rev", "clash-verge.yaml"),
			filepath.Join(appData, "Clash Verge", "clash-verge.yaml"),
		)
	}
	if userHome != "" {
		paths = append(paths,
			filepath.Join(userHome, "AppData", "Roaming", "io.github.clash-verge-rev.clash-verge-rev", "clash-verge.yaml"),
			filepath.Join(userHome, ".config", "clash", "config.yaml"),
			filepath.Join(userHome, ".config", "mihomo", "config.yaml"),
		)
	}
	return detectClashMixedPortFromPaths(paths, ownPortMin, ownPortMax)
}

func readWindowsProxyRegistry() (enabled bool, proxyServer string, proxyOverride string) {
	subKeyUTF16, _ := syscall.UTF16PtrFromString(internetSettingsSubKey)
	var hKey uintptr
	r, _, _ := procRegOpenKeyExW.Call(
		hkeyCurrentUser,
		uintptr(unsafe.Pointer(subKeyUTF16)),
		0,
		keyQueryValue,
		uintptr(unsafe.Pointer(&hKey)),
	)
	if r != 0 || hKey == 0 {
		return false, "", ""
	}
	defer procRegCloseKey.Call(hKey)

	// ProxyEnable (REG_DWORD)
	valEnable, _ := syscall.UTF16PtrFromString("ProxyEnable")
	var dwVal uint32
	var dwType uint32
	var dwSize uint32 = 4
	if rc, _, _ := procRegQueryValueExW.Call(
		hKey,
		uintptr(unsafe.Pointer(valEnable)),
		0,
		uintptr(unsafe.Pointer(&dwType)),
		uintptr(unsafe.Pointer(&dwVal)),
		uintptr(unsafe.Pointer(&dwSize)),
	); rc == 0 && dwVal != 0 {
		enabled = true
	}

	readStr := func(name string) string {
		namePtr, _ := syscall.UTF16PtrFromString(name)
		var vType uint32
		var byteLen uint32 = 4096
		buf := make([]uint16, 2048)
		rc, _, _ := procRegQueryValueExW.Call(
			hKey,
			uintptr(unsafe.Pointer(namePtr)),
			0,
			uintptr(unsafe.Pointer(&vType)),
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&byteLen)),
		)
		if rc != 0 || byteLen < 2 {
			return ""
		}
		return syscall.UTF16ToString(buf[:byteLen/2])
	}

	proxyServer = strings.TrimSpace(readStr("ProxyServer"))
	proxyOverride = strings.TrimSpace(readStr("ProxyOverride"))
	return enabled, proxyServer, proxyOverride
}

func parseWindowsProxyServerToken(raw string) (httpHost string, httpPort int, socksHost string, socksPort int) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", 0, "", 0
	}
	// Format A: "127.0.0.1:21900" (applies to HTTP, HTTPS, and SOCKS)
	if !strings.Contains(s, "=") && !strings.Contains(s, ";") {
		if h, pStr, err := net.SplitHostPort(s); err == nil {
			if p, pErr := strconv.Atoi(pStr); pErr == nil && p > 0 {
				return h, p, h, p
			}
		}
		return "", 0, "", 0
	}
	// Format B: "http=127.0.0.1:7890;https=127.0.0.1:7890;socks=127.0.0.1:7891"
	for _, seg := range strings.Split(s, ";") {
		k, v, ok := strings.Cut(strings.TrimSpace(seg), "=")
		if !ok {
			continue
		}
		k = strings.ToLower(strings.TrimSpace(k))
		v = strings.TrimSpace(v)
		h, pStr, err := net.SplitHostPort(v)
		if err != nil {
			continue
		}
		p, pErr := strconv.Atoi(pStr)
		if pErr != nil || p <= 0 {
			continue
		}
		switch k {
		case "http", "https":
			if httpPort == 0 {
				httpHost, httpPort = h, p
			}
		case "socks", "socks5":
			socksHost, socksPort = h, p
		}
	}
	return
}

func detectSystemProxyWindows(ownPortMin, ownPortMax int) SystemProxyState {
	enabled, serverStr, _ := readWindowsProxyRegistry()
	if !enabled || serverStr == "" {
		return SystemProxyState{}
	}
	hh, hp, sh, sp := parseWindowsProxyServerToken(serverStr)
	var st SystemProxyState
	if isLocalHost(hh) && hp > 0 && (hp < ownPortMin || hp > ownPortMax) {
		st.Enabled = true
		st.HTTPHost = hh
		st.HTTPPort = hp
	}
	if isLocalHost(sh) && sp > 0 && (sp < ownPortMin || sp > ownPortMax) {
		st.Enabled = true
		st.SOCKSHost = sh
		st.SOCKSPort = sp
	}
	return st
}

func isSystemProxyInRangeOS(portMin, portMax int) (bool, int) {
	enabled, serverStr, _ := readWindowsProxyRegistry()
	if !enabled || serverStr == "" {
		return false, 0
	}
	hh, hp, sh, sp := parseWindowsProxyServerToken(serverStr)
	if isLocalHost(hh) && hp >= portMin && hp <= portMax {
		return true, hp
	}
	if isLocalHost(sh) && sp >= portMin && sp <= portMax {
		return true, sp
	}
	return false, 0
}

func setSystemProxyOS(enable bool, host string, port int, customBypass ...string) error {
	if host == "" {
		host = "127.0.0.1"
	}
	if !enable {
		inRange, _ := isSystemProxyInRangeOS(21899, 21999)
		if !inRange {
			return nil
		}
		subKeyUTF16, _ := syscall.UTF16PtrFromString(internetSettingsSubKey)
		var hKey uintptr
		r, _, _ := procRegOpenKeyExW.Call(hkeyCurrentUser, uintptr(unsafe.Pointer(subKeyUTF16)), 0, keySetValue, uintptr(unsafe.Pointer(&hKey)))
		if r != 0 || hKey == 0 {
			return fmt.Errorf("打开 Windows Internet Settings 注册表失败 (code=%d)", r)
		}
		valEnable, _ := syscall.UTF16PtrFromString("ProxyEnable")
		var zero uint32 = 0
		_, _, _ = procRegSetValueExW.Call(hKey, uintptr(unsafe.Pointer(valEnable)), 0, regDWORD, uintptr(unsafe.Pointer(&zero)), 4)
		procRegCloseKey.Call(hKey)
		notifyWinINetProxyChanged()
		return nil
	}

	if port <= 0 {
		return fmt.Errorf("无效的系统代理端口: %d", port)
	}
	wantServer := fmt.Sprintf("%s:%d", host, port)
	wantOverride := FormatWindowsProxyOverride(customBypass)

	curEnabled, curServer, curOverride := readWindowsProxyRegistry()
	if curEnabled && curServer == wantServer && curOverride == wantOverride {
		return nil
	}

	subKeyUTF16, _ := syscall.UTF16PtrFromString(internetSettingsSubKey)
	var hKey uintptr
	r, _, _ := procRegOpenKeyExW.Call(hkeyCurrentUser, uintptr(unsafe.Pointer(subKeyUTF16)), 0, keySetValue, uintptr(unsafe.Pointer(&hKey)))
	if r != 0 || hKey == 0 {
		return fmt.Errorf("打开 Windows Internet Settings 注册表失败 (code=%d)", r)
	}

	writeStr := func(name, val string) error {
		namePtr, _ := syscall.UTF16PtrFromString(name)
		valUTF16, _ := syscall.UTF16FromString(val)
		rc, _, _ := procRegSetValueExW.Call(
			hKey,
			uintptr(unsafe.Pointer(namePtr)),
			0,
			regSZ,
			uintptr(unsafe.Pointer(&valUTF16[0])),
			uintptr(len(valUTF16)*2),
		)
		if rc != 0 {
			return fmt.Errorf("写入注册表 %s 失败 (code=%d)", name, rc)
		}
		return nil
	}

	if err := writeStr("ProxyServer", wantServer); err != nil {
		procRegCloseKey.Call(hKey)
		return err
	}
	if err := writeStr("ProxyOverride", wantOverride); err != nil {
		procRegCloseKey.Call(hKey)
		return err
	}
	valEnable, _ := syscall.UTF16PtrFromString("ProxyEnable")
	var one uint32 = 1
	if rc, _, _ := procRegSetValueExW.Call(hKey, uintptr(unsafe.Pointer(valEnable)), 0, regDWORD, uintptr(unsafe.Pointer(&one)), 4); rc != 0 {
		procRegCloseKey.Call(hKey)
		return fmt.Errorf("启用 Windows 系统代理失败 (code=%d)", rc)
	}
	procRegCloseKey.Call(hKey)
	notifyWinINetProxyChanged()
	return nil
}

func notifyWinINetProxyChanged() {
	_, _, _ = procInternetSetOptionW.Call(0, internetOptionSettingsChanged, 0, 0)
	_, _, _ = procInternetSetOptionW.Call(0, internetOptionRefresh, 0, 0)
}

func encodeUTF16LEWithBOM(s string) []byte {
	u16 := utf16.Encode([]rune(s))
	buf := make([]byte, 2+len(u16)*2)
	buf[0] = 0xFF
	buf[1] = 0xFE
	for i, v := range u16 {
		binary.LittleEndian.PutUint16(buf[2+i*2:], v)
	}
	return buf
}

func decodeWindowsCLIOutput(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	if len(raw) >= 2 && raw[0] == 0xFF && raw[1] == 0xFE {
		n := (len(raw) - 2) / 2
		u16 := make([]uint16, n)
		for i := 0; i < n; i++ {
			u16[i] = binary.LittleEndian.Uint16(raw[2+i*2:])
		}
		return string(utf16.Decode(u16))
	}
	if utf8.Valid(raw) {
		return string(raw)
	}
	// Convert active Windows ANSI codepage (e.g. CP936/GBK) via MultiByteToWideChar(CP_ACP=0)
	const cpACP = 0
	r1, _, _ := procMultiByteToWideChar.Call(
		cpACP,
		0,
		uintptr(unsafe.Pointer(&raw[0])),
		uintptr(len(raw)),
		0,
		0,
	)
	if r1 == 0 {
		return string(raw)
	}
	wbuf := make([]uint16, int(r1))
	r2, _, _ := procMultiByteToWideChar.Call(
		cpACP,
		0,
		uintptr(unsafe.Pointer(&raw[0])),
		uintptr(len(raw)),
		uintptr(unsafe.Pointer(&wbuf[0])),
		r1,
	)
	if r2 == 0 {
		return string(raw)
	}
	return string(utf16.Decode(wbuf[:int(r2)]))
}

func resolveCurrentWindowsUserID() string {
	if u, err := user.Current(); err == nil && u != nil {
		if sid := strings.TrimSpace(u.Uid); sid != "" {
			return sid
		}
		if uname := strings.TrimSpace(u.Username); uname != "" {
			return uname
		}
	}
	if uname := strings.TrimSpace(os.Getenv("USERNAME")); uname != "" {
		if dom := strings.TrimSpace(os.Getenv("USERDOMAIN")); dom != "" {
			return dom + `\` + uname
		}
		return uname
	}
	return ""
}

// RegisterWindowsElevatedDaemonTask creates or updates the MyHomeIP_ElevatedDaemon scheduled task
// so future MyHomeIP launches can start myhomeipd.exe elevated without repeated UAC prompts.
func RegisterWindowsElevatedDaemonTask(daemonExe, configDir, userHome, singboxBin string) error {
	cleanExe := filepath.Clean(strings.TrimSpace(daemonExe))
	if cleanExe == "" || cleanExe == "." {
		return fmt.Errorf("empty daemon executable path")
	}
	userID := resolveCurrentWindowsUserID()
	if userID == "" {
		return fmt.Errorf("unable to resolve current Windows user SID")
	}
	xmlText := BuildWindowsElevatedTaskXML(userID, cleanExe, configDir, userHome, singboxBin)

	tmpFile, err := os.CreateTemp("", "myhomeip-task-*.xml")
	if err != nil {
		return err
	}
	tmpPath := tmpFile.Name()
	defer os.Remove(tmpPath)

	if _, wErr := tmpFile.Write(encodeUTF16LEWithBOM(xmlText)); wErr != nil {
		_ = tmpFile.Close()
		return wErr
	}
	if cErr := tmpFile.Close(); cErr != nil {
		return cErr
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "schtasks.exe", "/Create", "/TN", WindowsElevatedDaemonTaskName, "/XML", tmpPath, "/F")
	HideSubprocessWindow(cmd)
	out, runErr := cmd.CombinedOutput()
	if runErr != nil {
		return fmt.Errorf("schtasks /Create failed: %w (%s)", runErr, strings.TrimSpace(decodeWindowsCLIOutput(out)))
	}
	return nil
}

// IsWindowsElevatedDaemonTaskRegistered reports whether MyHomeIP_ElevatedDaemon exists in Windows Task Scheduler
// and (when expectDaemonExe is non-empty) points to expectDaemonExe.
func IsWindowsElevatedDaemonTaskRegistered(expectDaemonExe string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 2500*time.Millisecond)
	defer cancel()
	cmd := exec.CommandContext(ctx, "schtasks.exe", "/Query", "/TN", WindowsElevatedDaemonTaskName, "/XML")
	HideSubprocessWindow(cmd)
	out, err := cmd.Output()
	if err != nil || len(out) == 0 {
		return false
	}
	xmlText := decodeWindowsCLIOutput(out)
	registeredCmd := ExtractWindowsTaskXMLCommand(xmlText)
	if registeredCmd == "" {
		return false
	}
	expect := strings.TrimSpace(expectDaemonExe)
	if expect == "" {
		return true
	}
	return strings.EqualFold(filepath.Clean(registeredCmd), filepath.Clean(expect))
}

// RunWindowsElevatedDaemonTask triggers MyHomeIP_ElevatedDaemon silently via Windows Task Scheduler (zero UAC).
func RunWindowsElevatedDaemonTask() error {
	ctx, cancel := context.WithTimeout(context.Background(), 3500*time.Millisecond)
	defer cancel()
	cmd := exec.CommandContext(ctx, "schtasks.exe", "/Run", "/TN", WindowsElevatedDaemonTaskName)
	HideSubprocessWindow(cmd)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("schtasks /Run failed: %w (%s)", err, strings.TrimSpace(decodeWindowsCLIOutput(out)))
	}
	return nil
}

// UnregisterWindowsElevatedDaemonTask removes MyHomeIP_ElevatedDaemon when the user disables Administrator mode or uninstalls.
func UnregisterWindowsElevatedDaemonTask() error {
	ctx, cancel := context.WithTimeout(context.Background(), 3500*time.Millisecond)
	defer cancel()
	cmd := exec.CommandContext(ctx, "schtasks.exe", "/Delete", "/TN", WindowsElevatedDaemonTaskName, "/F")
	HideSubprocessWindow(cmd)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("schtasks /Delete failed: %w (%s)", err, strings.TrimSpace(decodeWindowsCLIOutput(out)))
	}
	return nil
}

type winIPAddrString struct {
	Next      *winIPAddrString
	IpAddress [16]byte
	IpMask    [16]byte
	Context   uint32
}

type winIPPerAdapterInfo struct {
	AutoconfigEnabled uint32
	AutoconfigActive  uint32
	CurrentDnsServer  *winIPAddrString
	DnsServerList     winIPAddrString
}

// Compile-time ABI checks for Win64 IP_ADDR_STRING (48 bytes) & IP_PER_ADAPTER_INFO (64 bytes).
var (
	_ [48]byte = [unsafe.Sizeof(winIPAddrString{})]byte{}
	_ [64]byte = [unsafe.Sizeof(winIPPerAdapterInfo{})]byte{}
)

func detectPhysicalDNSWindows(physIfIdx int, physNIC string) []string {
	if physIfIdx <= 0 && physNIC != "" {
		if ifi, err := net.InterfaceByName(physNIC); err == nil {
			physIfIdx = ifi.Index
		}
	}
	if physIfIdx <= 0 || procGetPerAdapterInfo.Find() != nil {
		return nil
	}
	var bufLen uint32
	r1, _, _ := procGetPerAdapterInfo.Call(uintptr(physIfIdx), 0, uintptr(unsafe.Pointer(&bufLen)))
	if r1 != errorInsufficientBuffer || bufLen < uint32(unsafe.Sizeof(winIPPerAdapterInfo{})) || bufLen > 65536 {
		return nil
	}
	buf := make([]byte, bufLen)
	r2, _, _ := procGetPerAdapterInfo.Call(uintptr(physIfIdx), uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&bufLen)))
	if r2 != 0 {
		return nil
	}
	info := (*winIPPerAdapterInfo)(unsafe.Pointer(&buf[0]))
	var rawIPs []string
	cur := &info.DnsServerList
	for steps := 0; cur != nil && steps < 16; steps++ {
		s := readASCIIZAt(cur.IpAddress[:], 0)
		if s != "" {
			rawIPs = append(rawIPs, s)
		}
		cur = cur.Next
	}
	return SanitizePhysicalDNS(rawIPs)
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
	// MSDN IP_UNICAST_IF (31): 4-byte interface index in network byte order (big-endian).
	var idxBE [4]byte
	binary.BigEndian.PutUint32(idxBE[:], uint32(ifi.Index))
	optVal := int(binary.LittleEndian.Uint32(idxBE[:]))
	const winIPUnicastIf = 31
	return func(_, _ string, c syscall.RawConn) error {
		var sockErr error
		if cErr := c.Control(func(fd uintptr) {
			sockErr = syscall.SetsockoptInt(syscall.Handle(fd), syscall.IPPROTO_IP, winIPUnicastIf, optVal)
		}); cErr != nil {
			return cErr
		}
		return sockErr
	}
}
