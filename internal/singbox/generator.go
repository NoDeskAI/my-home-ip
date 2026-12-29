package singbox

import (
	"bufio"
	"bytes"
	"context"
	"crypto/md5"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"my-home-ip/internal/model"
	"my-home-ip/internal/netenv"
	"my-home-ip/internal/procmap"
)

// HighPriorityTUNRoutes strictly out-prioritize Mihomo/Clash auto-route CIDRs
// (1.0.0.0/8, 2.0.0.0/7, 4.0.0.0/6, 8.0.0.0/5, 16.0.0.0/4, 32.0.0.0/3, 64.0.0.0/2, 128.0.0.0/1)
// in the macOS kernel routing table via Longest-Prefix Match (+1 prefix length on every block).
var HighPriorityTUNRoutes = []string{
	"1.0.0.0/9", "1.128.0.0/9",
	"2.0.0.0/8", "3.0.0.0/8",
	"4.0.0.0/7", "6.0.0.0/7",
	"8.0.0.0/6", "12.0.0.0/6",
	"16.0.0.0/5", "24.0.0.0/5",
	"32.0.0.0/4", "48.0.0.0/4",
	"64.0.0.0/3", "96.0.0.0/3",
	"128.0.0.0/2", "192.0.0.0/2",
}

// defaultFakeIPFilterSuffixes and defaultFakeIPFilterDomains list OS connectivity checks (Windows NCSI),
// LAN/mDNS zones, NTP time servers, console STUN endpoints, and local loopback auth helpers that require
// real IPv4 DNS answers rather than RFC 2544 198.18.0.0/15 FakeIP addresses.
var defaultFakeIPFilterSuffixes = []string{
	"lan",
	"localdomain",
	"example",
	"invalid",
	"localhost",
	"test",
	"local",
	"home.arpa",
	"msftconnecttest.com",
	"msftncsi.com",
	"srv.nintendo.net",
	"stun.playstation.net",
	"xboxlive.com",
	"battlenet.com.cn",
	"routerlogin.net",
	"tplogin.cn",
	"miwifi.com",
	"pool.ntp.org",
}

var defaultFakeIPFilterDomains = []string{
	"time.windows.com",
	"time.apple.com",
	"time.asia.apple.com",
	"ntp.aliyun.com",
	"ntp1.aliyun.com",
	"ntp.tencent.com",
	"ntp1.tencent.com",
	"captive.apple.com",
	"localhost.ptlogin2.qq.com",
	"localhost.sec.qq.com",
}

type Manager struct {
	mu                  sync.Mutex
	stateMu             sync.RWMutex
	binPath             string
	hintBinPath         string
	activeCore          string
	activeVersion       string
	startingCore        string
	preemptTargetCore   string
	apiReady            bool
	workDir             string
	cfgPath             string
	logPath             string
	cmd                 *exec.Cmd
	procDone            chan struct{}
	lastHash            string
	lastSelectID        string
	lastClashTarget     string
	lastResTransits     map[string]string
	clashAPIPort        int
	clashAPISecret      string
	clashHTTPClient     *http.Client
	privileged          bool
	activeTUN           bool
	tunIfName           string
	preferredWinTUNName string
	tunSubnet           string
	tunFallbackWarn     string
	purgedStaleDNSOnce  bool
	wfpGuard            netenv.TUNLeakGuard
	ownerUID            int
	ownerGID            int
	carryTrafficBytes   int64
	lastKernelBytes     int64
	lastMemoryBytes     int64
	logMu               sync.Mutex
	logReadOffset       int64
}

func inferCoreNameFromPath(binPath string) string {
	base := strings.ToLower(strings.TrimSpace(filepath.Base(binPath)))
	if strings.Contains(base, "traffic-box") {
		return model.EngineCoreTrafficBox
	}
	if base != "" {
		return model.EngineCoreSingBox
	}
	return ""
}

func NewManager(binPath, workDir string, privileged bool) *Manager {
	return NewManagerWithHint(binPath, binPath, workDir, privileged)
}

func NewManagerWithHint(binPath, hintBinPath, workDir string, privileged bool) *Manager {
	secBuf := make([]byte, 16)
	_, _ = rand.Read(secBuf)
	return &Manager{
		binPath:        binPath,
		hintBinPath:    hintBinPath,
		activeCore:     inferCoreNameFromPath(binPath),
		workDir:        workDir,
		cfgPath:        filepath.Join(workDir, "sing-box-runtime.json"),
		logPath:        filepath.Join(workDir, "sing-box.log"),
		clashAPIPort:   21903,
		clashAPISecret: hex.EncodeToString(secBuf),
		clashHTTPClient: &http.Client{
			Transport: &http.Transport{
				Proxy:               nil,
				MaxIdleConns:        8,
				MaxIdleConnsPerHost: 4,
				IdleConnTimeout:     30 * time.Second,
			},
			Timeout: 3 * time.Second,
		},
		privileged: privileged,
		ownerUID:   -1,
		ownerGID:   -1,
	}
}

// IsLoopbackPortFree reports whether 127.0.0.1:port can be bound right now.
func IsLoopbackPortFree(port int) bool {
	if port <= 0 || port > 65535 {
		return false
	}
	ln, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return false
	}
	_ = ln.Close()
	return true
}

// PickFreeLoopbackPort returns preferred if free and not in reserved; otherwise picks an available port in 21920..21996 (fallback 22900..22990).
func PickFreeLoopbackPort(preferred int, reserved map[int]bool) int {
	if preferred > 0 && !reserved[preferred] && IsLoopbackPortFree(preferred) {
		reserved[preferred] = true
		return preferred
	}
	for _, rng := range [][2]int{{21920, 21996}, {22900, 22990}} {
		for p := rng[0]; p <= rng[1]; p++ {
			if !reserved[p] && IsLoopbackPortFree(p) {
				reserved[p] = true
				return p
			}
		}
	}
	return preferred
}

func pickFreeLoopbackPortPair(preferred int, reserved map[int]bool) int {
	if preferred > 0 && preferred < 65535 &&
		!reserved[preferred] && !reserved[preferred+1] &&
		IsLoopbackPortFree(preferred) && IsLoopbackPortFree(preferred+1) {
		reserved[preferred] = true
		reserved[preferred+1] = true
		return preferred
	}
	for _, rng := range [][2]int{{21920, 21995}, {22900, 22989}} {
		for p := rng[0]; p <= rng[1]; p++ {
			if !reserved[p] && !reserved[p+1] && IsLoopbackPortFree(p) && IsLoopbackPortFree(p+1) {
				reserved[p] = true
				reserved[p+1] = true
				return p
			}
		}
	}
	return preferred
}

// IsSameDirSingBoxExecutable reports whether candidatePath points to sing-box or traffic-box
// (including Windows renamed .exe.old* in-memory binaries) inside targetDir, normalizing mixed slashes and case.
func IsSameDirSingBoxExecutable(candidatePath, targetDir string) bool {
	cand := strings.TrimSpace(strings.ReplaceAll(candidatePath, `\`, "/"))
	dir := strings.TrimSpace(strings.ReplaceAll(targetDir, `\`, "/"))
	if cand == "" || dir == "" {
		return false
	}
	cand = strings.TrimRight(cand, "/")
	dir = strings.TrimRight(dir, "/")
	slashIdx := strings.LastIndexByte(cand, '/')
	if slashIdx <= 0 {
		return false
	}
	candDir := cand[:slashIdx]
	candBase := strings.ToLower(cand[slashIdx+1:])
	if !strings.EqualFold(candDir, dir) {
		return false
	}
	return candBase == "sing-box.exe" ||
		candBase == "sing-box" ||
		strings.HasPrefix(candBase, "sing-box.exe.old") ||
		strings.HasPrefix(candBase, "sing-box.old") ||
		candBase == "traffic-box.exe" ||
		candBase == "traffic-box" ||
		strings.HasPrefix(candBase, "traffic-box.exe.old") ||
		strings.HasPrefix(candBase, "traffic-box.old")
}

// IsSameDirDaemonExecutable reports whether candidatePath points to myhomeipd (including Windows
// renamed myhomeipd.exe.old* in-memory binaries) inside targetDir, normalizing mixed slashes and case.
func IsSameDirDaemonExecutable(candidatePath, targetDir string) bool {
	cand := strings.TrimSpace(strings.ReplaceAll(candidatePath, `\`, "/"))
	dir := strings.TrimSpace(strings.ReplaceAll(targetDir, `\`, "/"))
	if cand == "" || dir == "" {
		return false
	}
	cand = strings.TrimRight(cand, "/")
	dir = strings.TrimRight(dir, "/")
	slashIdx := strings.LastIndexByte(cand, '/')
	if slashIdx <= 0 {
		return false
	}
	candDir := cand[:slashIdx]
	candBase := strings.ToLower(cand[slashIdx+1:])
	if !strings.EqualFold(candDir, dir) {
		return false
	}
	return candBase == "myhomeipd.exe" ||
		candBase == "myhomeipd" ||
		strings.HasPrefix(candBase, "myhomeipd.exe.old") ||
		strings.HasPrefix(candBase, "myhomeipd.old")
}

func isIPv4AssignedLocally(wantIP string) bool {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, a := range addrs {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if ip4 := ip.To4(); ip4 != nil && ip4.String() == wantIP {
			return true
		}
	}
	return false
}

// SelectCleanTUNSubnet returns the preferred RFC 5737 /30 TUN subnet, falling back to an unused
// sibling /30 block if 198.51.100.1 is currently bound to another adapter on the host.
func SelectCleanTUNSubnet(current string, alive bool, isAssigned func(ip string) bool) string {
	if alive && current != "" {
		return current
	}
	candidates := [][2]string{
		{"198.51.100.1/30", "198.51.100.1"},
		{"198.51.100.5/30", "198.51.100.5"},
		{"198.51.100.9/30", "198.51.100.9"},
		{"198.51.100.13/30", "198.51.100.13"},
	}
	if isAssigned != nil {
		for _, c := range candidates {
			if !isAssigned(c[1]) {
				return c[0]
			}
		}
	}
	return "198.51.100.1/30"
}

var knownMyHomeIPTUNNames = []string{
	"MyHomeIP",
	"MyHomeIP-Tun1",
	"MyHomeIP-Tun2",
	"MyHomeIP-Tun3",
	"MyHomeIP2",
	"MyHomeIP3",
	"MyHomeIP4",
}

// ComputeSingTunWindowsGUID reproduces SagerNet/sing-tun's deterministic Windows WinTun device GUID
// (`(*windows.GUID)(unsafe.Pointer(&md5("wintun" + name)[0]))` on little-endian Windows), formatted as
// lowercase "{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}".
func ComputeSingTunWindowsGUID(name string) string {
	sum := md5.Sum([]byte("wintun" + name))
	d1 := binary.LittleEndian.Uint32(sum[0:4])
	d2 := binary.LittleEndian.Uint16(sum[4:6])
	d3 := binary.LittleEndian.Uint16(sum[6:8])
	return fmt.Sprintf("{%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x}",
		d1, d2, d3,
		sum[8], sum[9],
		sum[10], sum[11], sum[12], sum[13], sum[14], sum[15],
	)
}

// IsMyHomeIPWinTunDevice reports whether a Windows SetupAPI network device node is a MyHomeIP-owned
// WinTun virtual adapter (either by MyHomeIP* friendly name or by exact deterministic sing-tun SWD\WINTUN GUID).
// Strictly ignores all non-WinTun adapters and third-party WinTun instances (Tailscale, Clash, WireGuard, etc.).
func IsMyHomeIPWinTunDevice(instanceID, hardwareID, friendlyName, deviceDesc string) bool {
	instLower := strings.ToLower(strings.TrimSpace(instanceID))
	hwLower := strings.ToLower(strings.TrimSpace(hardwareID))
	friendlyLower := strings.ToLower(strings.TrimSpace(friendlyName))
	descLower := strings.ToLower(strings.TrimSpace(deviceDesc))

	isWinTun := strings.HasPrefix(instLower, `swd\wintun\`) ||
		strings.Contains(hwLower, "wintun") ||
		strings.Contains(descLower, "wintun")
	if !isWinTun {
		return false
	}
	if strings.HasPrefix(friendlyLower, "myhomeip") {
		return true
	}
	// Legacy traffic-box v1.0.0..v1.0.3 static WinTun adapter GUID on Windows
	if strings.Contains(instLower, "74726166-6669-6362-6f78-000120260300") {
		return true
	}
	for _, cand := range knownMyHomeIPTUNNames {
		bareGUID := strings.Trim(ComputeSingTunWindowsGUID(cand), "{}")
		if bareGUID != "" && strings.Contains(instLower, bareGUID) {
			return true
		}
	}
	return false
}

// BuildWindowsTUNCandidates returns the ordered list of Windows WinTun adapter names to try.
// Each name hashes to a distinct sing-tun deterministic SWD\WINTUN GUID, allowing automatic
// self-healing rotation if an earlier force-killed process wedged a previous GUID in Windows PnP.
func BuildWindowsTUNCandidates(preferred string) []string {
	base := []string{"MyHomeIP", "MyHomeIP-Tun1", "MyHomeIP-Tun2", "MyHomeIP-Tun3"}
	pref := strings.TrimSpace(preferred)
	if pref == "" {
		return base
	}
	out := make([]string, 0, len(base)+1)
	out = append(out, pref)
	for _, c := range base {
		if !strings.EqualFold(c, pref) {
			out = append(out, c)
		}
	}
	return out
}

func pickCleanWindowsTUNName(current, preferred string, activeTUNAlive bool) string {
	if runtime.GOOS != "windows" {
		return "utun99"
	}
	if activeTUNAlive && strings.TrimSpace(current) != "" {
		return strings.TrimSpace(current)
	}
	return BuildWindowsTUNCandidates(preferred)[0]
}

// EnsureNoOrphans reaps any stale sing-box process from this installation directory when our own managed child is not running.
func (m *Manager) EnsureNoOrphans() {
	m.stateMu.RLock()
	alive := m.isCmdAliveStateLocked()
	bin := m.binPath
	var keepPID int
	if alive && m.cmd != nil && m.cmd.Process != nil {
		keepPID = m.cmd.Process.Pid
	}
	m.stateMu.RUnlock()
	if !alive {
		ReapOrphanedSingBox(bin, keepPID)
	}
}

func (m *Manager) SetOwner(uid, gid int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ownerUID = uid
	m.ownerGID = gid
}

func (m *Manager) BinPath() string {
	m.stateMu.RLock()
	defer m.stateMu.RUnlock()
	return m.binPath
}

func (m *Manager) HintBinPath() string {
	m.stateMu.RLock()
	defer m.stateMu.RUnlock()
	return m.hintBinPath
}

func (m *Manager) ActiveCore() string {
	m.stateMu.RLock()
	defer m.stateMu.RUnlock()
	if m.activeCore != "" {
		return m.activeCore
	}
	if inferred := inferCoreNameFromPath(m.binPath); inferred != "" {
		return inferred
	}
	return model.EngineCoreTrafficBox
}

func (m *Manager) ActiveVersion() string {
	m.stateMu.RLock()
	defer m.stateMu.RUnlock()
	return m.activeVersion
}

func (m *Manager) MemoryBytes() int64 {
	m.stateMu.RLock()
	defer m.stateMu.RUnlock()
	return m.lastMemoryBytes
}

// PreemptForCoreSwitch interrupts any in-flight kernel startup if it is booting a different
// engine core than targetCore, allowing an interactive kernel switch from Tray or Settings UI
// to take effect immediately without waiting behind a slow or failing TUN initialization.
func (m *Manager) PreemptForCoreSwitch(targetCore string) {
	norm := strings.ToLower(strings.TrimSpace(targetCore))
	if norm == "" {
		return
	}
	m.stateMu.Lock()
	m.preemptTargetCore = norm
	var procToKill *os.Process
	if m.startingCore != "" && m.startingCore != norm && !m.apiReady && m.cmd != nil && m.cmd.Process != nil {
		procToKill = m.cmd.Process
	}
	m.stateMu.Unlock()
	if procToKill != nil {
		_ = procToKill.Kill()
	}
}

func (m *Manager) isPreemptedForOtherCore(desiredCore string) bool {
	m.stateMu.RLock()
	target := m.preemptTargetCore
	m.stateMu.RUnlock()
	return target != "" && !strings.EqualFold(target, desiredCore)
}

func isValidExecutableFile(p string) bool {
	if strings.TrimSpace(p) == "" {
		return false
	}
	st, err := os.Stat(p)
	if err != nil || st.IsDir() {
		return false
	}
	if runtime.GOOS == "windows" {
		return true
	}
	return (st.Mode() & 0o111) != 0
}

var (
	kernelVerCacheMu sync.Mutex
	kernelVerCache   = map[string]string{}
)

// ProbeKernelBinaryVersion returns the normalized version (e.g. "1.0.1" or "1.13.19") of a kernel binary,
// caching the result keyed by file path, size, and modification timestamp so repeated status polls incur zero process spawns.
func ProbeKernelBinaryVersion(binPath string) string {
	clean := strings.TrimSpace(binPath)
	if !isValidExecutableFile(clean) {
		return ""
	}
	st, err := os.Stat(clean)
	if err != nil {
		return ""
	}
	cacheKey := fmt.Sprintf("%s|%d|%d", clean, st.Size(), st.ModTime().UnixNano())
	kernelVerCacheMu.Lock()
	if cached, ok := kernelVerCache[cacheKey]; ok {
		kernelVerCacheMu.Unlock()
		return cached
	}
	kernelVerCacheMu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 700*time.Millisecond)
	defer cancel()
	cmd := exec.CommandContext(ctx, clean, "version")
	netenv.HideSubprocessWindow(cmd)
	out, err := cmd.Output()
	ver := ""
	if err == nil && len(out) > 0 {
		firstLine := strings.TrimSpace(strings.Split(string(out), "\n")[0])
		lower := strings.ToLower(firstLine)
		for _, pfx := range []string{"traffic-box version ", "sing-box version ", "traffic-box ", "sing-box ", "version "} {
			if strings.HasPrefix(lower, pfx) {
				firstLine = strings.TrimSpace(firstLine[len(pfx):])
				break
			}
		}
		if fields := strings.Fields(firstLine); len(fields) > 0 {
			ver = strings.TrimPrefix(strings.TrimSpace(fields[0]), "v")
		}
	}

	if ver != "" {
		kernelVerCacheMu.Lock()
		kernelVerCache[cacheKey] = ver
		kernelVerCacheMu.Unlock()
	}
	return ver
}

// FindKernelBinary locates the executable for a specific proxy kernel ("traffic-box" or "sing-box"),
// prioritizing the sibling directory of hintPath (e.g. /Applications/MyHomeIP.app/Contents/MacOS or Windows installDir).
func FindKernelBinary(coreName, hintPath string) string {
	core := model.EngineCoreTrafficBox
	if strings.EqualFold(strings.TrimSpace(coreName), model.EngineCoreSingBox) {
		core = model.EngineCoreSingBox
	}
	binName := core
	if runtime.GOOS == "windows" {
		binName = core + ".exe"
	}

	var candidates []string
	if core == model.EngineCoreTrafficBox {
		if envBin := strings.TrimSpace(os.Getenv("TRAFFIC_BOX_BIN")); envBin != "" {
			candidates = append(candidates, envBin)
		}
	} else if envBin := strings.TrimSpace(os.Getenv("SING_BOX_BIN")); envBin != "" {
		candidates = append(candidates, envBin)
	}
	if hint := strings.TrimSpace(hintPath); hint != "" {
		if strings.EqualFold(filepath.Base(hint), binName) {
			candidates = append(candidates, hint)
		}
		if dir := filepath.Dir(hint); dir != "" && dir != "." {
			candidates = append(candidates, filepath.Join(dir, binName))
		}
	}
	if exe, err := os.Executable(); err == nil {
		if resolved, rErr := filepath.EvalSymlinks(exe); rErr == nil && resolved != "" {
			exe = resolved
		}
		candidates = append(candidates, filepath.Join(filepath.Dir(exe), binName))
	}
	if runtime.GOOS == "windows" {
		candidates = append(candidates, binName)
	} else {
		candidates = append(candidates,
			filepath.Join("/Applications/MyHomeIP.app/Contents/MacOS", binName),
			filepath.Join("/opt/homebrew/bin", binName),
			filepath.Join("/usr/local/bin", binName),
		)
	}
	for _, c := range candidates {
		if isValidExecutableFile(c) {
			return c
		}
	}
	if p, err := exec.LookPath(binName); err == nil && isValidExecutableFile(p) {
		return p
	}
	return ""
}

// EffectiveAvailableCore determines which proxy kernel ("traffic-box" or "sing-box") and binary path
// will be used for cfg, honoring explicit user selection while smoothly falling back when engine_core is unset.
func EffectiveAvailableCore(cfg model.AppConfig, hintPath, currentBinPath string) (string, string) {
	raw := strings.ToLower(strings.TrimSpace(cfg.EngineCore))
	if raw == model.EngineCoreSingBox {
		return model.EngineCoreSingBox, FindKernelBinary(model.EngineCoreSingBox, hintPath)
	}
	if raw == model.EngineCoreTrafficBox {
		return model.EngineCoreTrafficBox, FindKernelBinary(model.EngineCoreTrafficBox, hintPath)
	}
	// Automatic default (engine_core unset): honor custom non-standard mock binary in unit tests if valid,
	// otherwise prefer bundled traffic-box and fall back to sing-box when traffic-box is not installed.
	for _, custom := range []string{strings.TrimSpace(hintPath), strings.TrimSpace(currentBinPath)} {
		if custom == "" || !isValidExecutableFile(custom) {
			continue
		}
		base := strings.ToLower(filepath.Base(custom))
		if !strings.HasPrefix(base, "sing-box") && !strings.HasPrefix(base, "traffic-box") {
			return inferCoreNameFromPath(custom), custom
		}
	}
	if tb := FindKernelBinary(model.EngineCoreTrafficBox, hintPath); tb != "" {
		return model.EngineCoreTrafficBox, tb
	}
	if sb := FindKernelBinary(model.EngineCoreSingBox, hintPath); sb != "" {
		return model.EngineCoreSingBox, sb
	}
	return model.EngineCoreTrafficBox, ""
}

func (m *Manager) fixOwnerLocked(path string) {
	if os.Geteuid() == 0 && m.ownerUID > 0 {
		gid := m.ownerGID
		if gid < 0 {
			gid = 20
		}
		_ = os.Chown(path, m.ownerUID, gid)
	}
}

func FindBinary(explicit string) string {
	if isValidExecutableFile(explicit) {
		return explicit
	}
	if tb := FindKernelBinary(model.EngineCoreTrafficBox, explicit); tb != "" {
		return tb
	}
	return FindKernelBinary(model.EngineCoreSingBox, explicit)
}

func (m *Manager) isCmdAliveStateLocked() bool {
	if m.cmd == nil || m.cmd.Process == nil || m.procDone == nil {
		return false
	}
	select {
	case <-m.procDone:
		return false
	default:
		return true
	}
}

func (m *Manager) isCmdAliveLocked() bool {
	m.stateMu.RLock()
	defer m.stateMu.RUnlock()
	return m.isCmdAliveStateLocked()
}

func (m *Manager) Running() bool {
	m.stateMu.RLock()
	defer m.stateMu.RUnlock()
	return m.isCmdAliveStateLocked() && m.apiReady
}

func (m *Manager) TUNRunning() bool {
	m.stateMu.RLock()
	defer m.stateMu.RUnlock()
	return m.isCmdAliveStateLocked() && m.apiReady && m.activeTUN
}

func (m *Manager) TUNWarning() string {
	m.stateMu.RLock()
	defer m.stateMu.RUnlock()
	return m.tunFallbackWarn
}

func (m *Manager) ClearTUNWarning() {
	m.stateMu.Lock()
	m.tunFallbackWarn = ""
	m.stateMu.Unlock()
}

// TUNStartError indicates that starting sing-box with TUN failed while the non-TUN proxy engine
// remained online so existing system-proxy connectivity is preserved.
type TUNStartError struct {
	Err error
}

func (e *TUNStartError) Error() string {
	if e == nil || e.Err == nil {
		return "TUN 虚拟网卡启动失败"
	}
	return "TUN 虚拟网卡启动失败: " + e.Err.Error()
}

func (e *TUNStartError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// SingBoxStartupTimeout returns the maximum readiness wait for sing-box's clash_api control endpoint.
// On Windows 10/11, wintun.dll has an internal 15s PnP device creation timeout plus NDIS IPv4/route
// binding time (and sing-box starts clash_api only after all inbounds finish Start()), so 22s gives
// sufficient headroom while process exit errors are still caught within 55ms.
func SingBoxStartupTimeout(goos string, withTUN bool) time.Duration {
	if withTUN {
		if goos == "windows" {
			return 22 * time.Second
		}
		return 6 * time.Second
	}
	return 4 * time.Second
}

// TUNInterfaceName returns the active or platform-default TUN adapter name ("utun99" on macOS, "MyHomeIP" on Windows).
func (m *Manager) TUNInterfaceName() string {
	m.stateMu.RLock()
	name := strings.TrimSpace(m.tunIfName)
	m.stateMu.RUnlock()
	if name != "" {
		return name
	}
	if runtime.GOOS == "windows" {
		return "MyHomeIP"
	}
	return "utun99"
}

// BuildConfig constructs a validated sing-box 1.13 configuration supporting BOTH:
// 1) High-priority Residential Series pinning (apps + domains) when cfg.Enabled is true
// 2) Built-in standard Clash proxy (rule / global / direct) when cfg.Clash.Enabled is true.
func BuildConfig(cfg model.AppConfig, env netenv.EnvironmentSnapshot, allowTUN bool, sniBridgePort int) (map[string]any, error) {
	return BuildConfigWithClashAPI(cfg, env, allowTUN, sniBridgePort, 0, "")
}

// BuildConfigWithClashAPI builds the sing-box 1.13 runtime config and optionally enables experimental.clash_api.
func BuildConfigWithClashAPI(cfg model.AppConfig, env netenv.EnvironmentSnapshot, allowTUN bool, sniBridgePort int, clashAPIPort int, clashAPISecret string) (map[string]any, error) {
	return BuildConfigWithOptions(cfg, env, allowTUN, sniBridgePort, clashAPIPort, clashAPISecret, "")
}

// BuildConfigWithOptions builds the sing-box 1.13 runtime config with optional custom TUN interface name (or "ifName|subnet").
func BuildConfigWithOptions(cfg model.AppConfig, env netenv.EnvironmentSnapshot, allowTUN bool, sniBridgePort int, clashAPIPort int, clashAPISecret string, customTUNName string) (map[string]any, error) {
	return BuildConfigWithWorkDir(cfg, env, allowTUN, sniBridgePort, clashAPIPort, clashAPISecret, customTUNName, "")
}

// BuildConfigWithWorkDir builds the sing-box 1.13 runtime config, materializing embedded offline GeoSite/GeoIP
// binary rule-sets (.srs) inside workDir/rulesets (or a shared temp directory when workDir is empty).
func BuildConfigWithWorkDir(cfg model.AppConfig, env netenv.EnvironmentSnapshot, allowTUN bool, sniBridgePort int, clashAPIPort int, clashAPISecret string, customTUNName string, workDir string) (map[string]any, error) {
	physNIC := env.PhysicalInterface
	if physNIC == "" {
		if runtime.GOOS == "windows" {
			physNIC = "Ethernet"
		} else {
			physNIC = "en0"
		}
	}
	model.NormalizeClashConfig(&cfg.Clash)

	directDNSSrv, _ := ResolveDirectDNSServer(cfg, env)
	cacheProbeDirectDNSServer(directDNSSrv)

	dnsServers := []map[string]any{
		directDNSSrv,
	}
	dnsRules := []map[string]any{}
	inbounds := []map[string]any{}
	outbounds := []map[string]any{
		{
			"type":           "direct",
			"tag":            "direct-nic",
			"bind_interface": physNIC,
		},
	}
	routeRules := []map[string]any{}

	// 1. Built-in Clash nodes, auto urltest, AI urltest, and live-switchable selectors
	// Built ahead of residential outbounds so residential proxies in "clash" transit mode can detour directly via "clash-select".
	var clashNodeTags []string
	clashTagByID := map[string]string{}
	for _, cn := range cfg.Clash.Nodes {
		cTag := clashNodeTag(cn.ID)
		ob, err := model.BuildClashNodeOutbound(cn, cTag, physNIC)
		if err != nil || ob == nil {
			continue
		}
		outbounds = append(outbounds, ob)
		clashNodeTags = append(clashNodeTags, cTag)
		clashTagByID[cn.ID] = cTag
	}
	hasClashNodes := len(clashNodeTags) > 0
	if hasClashNodes {
		selOptions := make([]string, 0, len(clashNodeTags)+1)
		selOptions = append(selOptions, "clash-auto")
		selOptions = append(selOptions, clashNodeTags...)

		outbounds = append(outbounds,
			map[string]any{
				"type":                        "urltest",
				"tag":                         "clash-auto",
				"outbounds":                   clashNodeTags,
				"url":                         "https://cp.cloudflare.com/generate_204",
				"interval":                    "1m",
				"tolerance":                   35,
				"idle_timeout":                "30m",
				"interrupt_exist_connections": true,
			},
			map[string]any{
				"type":                        "selector",
				"tag":                         "clash-select",
				"outbounds":                   selOptions,
				"default":                     "clash-auto",
				"interrupt_exist_connections": true,
			},
		)
	}

	// 2. Residential proxies & dedicated local ports
	proxyByID := map[string]model.ResidentialProxy{}
	var localInTags []string
	var extClashTransitTag string
	for _, p := range cfg.Proxies {
		proxyByID[p.ID] = p

		inTag := "in-" + p.ID
		outTag := "out-" + p.ID
		dnsTag := "dns-" + p.ID
		localInTags = append(localInTags, inTag)

		inbounds = append(inbounds, map[string]any{
			"type":        "mixed",
			"tag":         inTag,
			"listen":      "127.0.0.1",
			"listen_port": p.LocalPort,
		})

		var detourTag string
		switch model.EffectiveTransitMode(p) {
		case model.TransitModeCustom:
			tTag := "transit-" + p.ID
			transitOb, err := model.BuildTransitOutbound(p.TransitURI, tTag, physNIC)
			if err != nil {
				return nil, fmt.Errorf("住宅代理 [%s] 的前置节点无效: %w", p.Name, err)
			}
			outbounds = append(outbounds, transitOb)
			detourTag = tTag
		case model.TransitModeDirect:
			detourTag = ""
		case model.TransitModeAuto:
			if hasClashNodes {
				resSelTag := "res-transit-" + p.ID
				resSelOpts := make([]string, 0, len(clashNodeTags)+1)
				resSelOpts = append(resSelOpts, "clash-select")
				resSelOpts = append(resSelOpts, clashNodeTags...)
				var initDefault string
				if clashAPIPort > 0 {
					// Keep the serialized JSON default invariant across runtime telemetry mutations
					// (AutoTransitNodeID patrol, LastCountry probe, and node LatencyMs speed tests)
					// so Manager.Apply hot-switches res-transit-<id> via clash_api without restarting
					// sing-box or tearing down the Windows WinTun adapter.
					initDefault = pickStableResidentialSelectorDefault(p, cfg.Clash.Nodes, clashTagByID)
				} else {
					initDefault = PickInitialResidentialTransitTag(p, cfg.Clash.Nodes, clashTagByID)
				}
				outbounds = append(outbounds, map[string]any{
					"type":                        "selector",
					"tag":                         resSelTag,
					"outbounds":                   resSelOpts,
					"default":                     initDefault,
					"interrupt_exist_connections": true,
				})
				detourTag = resSelTag
			} else if fbPort, isSocks := env.ClashFallbackPort(); fbPort > 0 {
				if extClashTransitTag == "" {
					extClashTransitTag = "transit-external-clash"
					fbOb := map[string]any{
						"tag":         extClashTransitTag,
						"server":      "127.0.0.1",
						"server_port": fbPort,
					}
					if isSocks {
						fbOb["type"] = "socks"
						fbOb["version"] = "5"
					} else {
						fbOb["type"] = "http"
					}
					outbounds = append(outbounds, fbOb)
				}
				detourTag = extClashTransitTag
			}
		default: // model.TransitModeClash: follow current Clash ("常规代理") node dynamically
			if hasClashNodes {
				detourTag = "clash-select"
			} else if fbPort, isSocks := env.ClashFallbackPort(); fbPort > 0 {
				if extClashTransitTag == "" {
					extClashTransitTag = "transit-external-clash"
					fbOb := map[string]any{
						"tag":         extClashTransitTag,
						"server":      "127.0.0.1",
						"server_port": fbPort,
					}
					if isSocks {
						fbOb["type"] = "socks"
						fbOb["version"] = "5"
					} else {
						fbOb["type"] = "http"
					}
					outbounds = append(outbounds, fbOb)
				}
				detourTag = extClashTransitTag
			}
		}

		resOb := buildResidentialOutbound(p, outTag, physNIC, detourTag)
		outbounds = append(outbounds, resOb)

		dnsServers = append(dnsServers, map[string]any{
			"type":   "tcp",
			"tag":    dnsTag,
			"server": "1.1.1.1",
			"detour": outTag,
		})
	}

	if hasClashNodes {
		inbounds = append(inbounds, map[string]any{
			"type":        "mixed",
			"tag":         "in-clash",
			"listen":      "127.0.0.1",
			"listen_port": cfg.Clash.ListenPort,
		})
		localInTags = append(localInTags, "in-clash")
	}

	if len(localInTags) > 0 {
		routeRules = append(routeRules, map[string]any{
			"inbound": localInTags,
			"action":  "sniff",
		})
	}
	for _, p := range cfg.Proxies {
		routeRules = append(routeRules, map[string]any{
			"inbound":  []string{"in-" + p.ID},
			"outbound": "out-" + p.ID,
		})
	}

	// Authenticated loopback SOCKS5 probe channel ("in-delay-probe") for Mihomo-style unified-delay 1-RTT measurement
	// directly over the live sing-box instance without switching clash-select or spawning extra processes.
	if hasClashNodes && clashAPIPort > 0 && clashAPISecret != "" {
		probeUsers := make([]map[string]any, 0, len(clashNodeTags))
		for _, cTag := range clashNodeTags {
			probeUsers = append(probeUsers, map[string]any{
				"username": cTag,
				"password": clashAPISecret,
			})
			routeRules = append(routeRules, map[string]any{
				"inbound":   []string{"in-delay-probe"},
				"auth_user": []string{cTag},
				"outbound":  cTag,
			})
		}
		inbounds = append(inbounds, map[string]any{
			"type":        "socks",
			"tag":         "in-delay-probe",
			"listen":      "127.0.0.1",
			"listen_port": clashAPIPort + 1,
			"users":       probeUsers,
		})
	}

	// Never let proxy/VPN daemons themselves get re-routed or looped when TUN is active.
	// Combines baseline daemon names, macOS SystemExtensions, built-in VPN daemons, and kernel-discovered
	// tunnel socket owners (`env.TunnelProcessPaths`) so unknown/custom corporate VPNs never loop into utun99.
	baseDaemonNames := []string{
		"traffic-box",
		"sing-box",
		"verge-mihomo",
		"mihomo",
		"clash",
		"clash-meta",
		"ClashX",
		"ClashX Pro",
		"Surge",
		"openvpn",
		"ovpnagent",
		"ovpnhelper",
		"ovpncli",
		"OpenVPN Connect",
		"OpenVPN Connect Helper",
		"Tunnelblick",
		"openvpnstart",
		"Viscosity",
		"ViscosityHelper",
		"WireGuard",
		"wireguard-go",
		"tailscaled",
		"Tailscale",
		"zerotier-one",
		"vpnagentd",
		"anyconnect",
		"GlobalProtect",
		"PanGPS",
		"FortiClient",
		"Corplink",
		"CorplinkHelper",
		"feilian",
		"EasyConnect",
		"svpnservice",
		"ECAgent",
		"aTrust",
		"aTrustAgent",
		"openconnect",
		"pppd",
		"racoon",
	}
	seenProcName := make(map[string]bool, len(baseDaemonNames)+len(env.TunnelProcessPaths))
	var procNames []string
	for _, n := range baseDaemonNames {
		if n != "" && !seenProcName[n] {
			seenProcName[n] = true
			procNames = append(procNames, n)
		}
	}

	baseDaemonPaths := []string{
		"/usr/sbin/pppd",
		"/usr/sbin/racoon",
		"/usr/libexec/nesessionmanager",
		"/usr/libexec/neagent",
	}
	seenProcPath := make(map[string]bool, len(baseDaemonPaths)+len(env.TunnelProcessPaths)+len(env.VPNTunnels))
	var procPaths []string
	addDaemonPath := func(p string) {
		p = strings.TrimSpace(p)
		if p == "" || !strings.HasPrefix(p, "/") {
			return
		}
		if !seenProcPath[p] {
			seenProcPath[p] = true
			procPaths = append(procPaths, p)
		}
		if base := filepath.Base(p); base != "" && base != "." && base != "/" && !seenProcName[base] {
			seenProcName[base] = true
			procNames = append(procNames, base)
		}
	}
	for _, p := range baseDaemonPaths {
		addDaemonPath(p)
	}
	for _, p := range env.TunnelProcessPaths {
		addDaemonPath(p)
	}
	for _, vt := range env.VPNTunnels {
		addDaemonPath(vt.OwnerPath)
	}

	if runtime.GOOS == "windows" {
		winDaemonNames := []string{
			"traffic-box.exe",
			"sing-box.exe",
			"verge-mihomo.exe",
			"mihomo.exe",
			"clash.exe",
			"clash-meta.exe",
			"Clash for Windows.exe",
			"v2rayN.exe",
			"openvpn.exe",
			"openvpnserv.exe",
			"ovpnagent.exe",
			"wireguard.exe",
			"tailscaled.exe",
			"tailscale-ipn.exe",
			"zerotier-one_x64.exe",
			"vpnagent.exe",
			"vpnui.exe",
			"PanGPS.exe",
			"PanGPA.exe",
			"FortiTray.exe",
			"FortiESNAC.exe",
			"SangforPromoteService.exe",
			"EasyConnect.exe",
			"ECAgent.exe",
			"aTrustAgent.exe",
			"Corplink.exe",
			"feilian.exe",
		}
		routeRules = append(routeRules, map[string]any{
			"process_name": winDaemonNames,
			"outbound":     "direct-nic",
		})
	} else {
		routeRules = append(routeRules,
			map[string]any{
				"process_name": procNames,
				"outbound":     "direct-nic",
			},
			map[string]any{
				"process_path": procPaths,
				"outbound":     "direct-nic",
			},
			map[string]any{
				"process_path_regex": []string{
					`^/Library/SystemExtensions/`,
					`^/Applications/OpenVPN Connect/`,
					`^/Library/Frameworks/OpenVPNConnect\.framework/`,
					`^/Library/Frameworks/OVPNHelper\.framework/`,
					`^/Applications/Tunnelblick\.app/`,
					`^/Applications/Viscosity\.app/`,
					`^/Applications/WireGuard\.app/`,
					`^/Applications/Tailscale\.app/`,
					`^/opt/cisco/`,
				},
				"outbound": "direct-nic",
			},
		)
	}

	bypassDomains, bypassCIDRs := model.SplitBypassDomainsAndCIDRs(model.EffectiveBypassEntries(cfg))
	if len(bypassDomains) > 0 {
		dnsRules = append(dnsRules, map[string]any{
			"domain_suffix": bypassDomains,
			"server":        "dns-direct",
		})
		// Resolve bypass domains ahead of VPN tunnel CIDR rules so internal corporate domains
		// (e.g. oa.corp.internal -> 10.4.0.10 on utun5) automatically match vt.Routes and bind to utun5!
		routeRules = append(routeRules, map[string]any{
			"domain_suffix": bypassDomains,
			"action":        "resolve",
		})
	}

	// Active corporate/third-party VPN tunnels (e.g. OpenVPN Connect utun5) keep their pushed routes & Split-DNS
	// bound directly to their utun interface ahead of ip_is_private, pinned apps, and Clash rules.
	for _, vt := range env.VPNTunnels {
		if vt.Interface == "" || len(vt.Routes) == 0 {
			continue
		}
		vpnOutTag := "direct-vpn-" + vt.Interface
		outbounds = append(outbounds, map[string]any{
			"type":           "direct",
			"tag":            vpnOutTag,
			"bind_interface": vt.Interface,
		})
		if len(vt.DNSServers) > 0 && len(vt.DNSDomains) > 0 {
			vpnDNSTag := "dns-vpn-" + vt.Interface
			dnsServers = append(dnsServers, map[string]any{
				"type":   "udp",
				"tag":    vpnDNSTag,
				"server": vt.DNSServers[0],
				"detour": vpnOutTag,
			})
			dnsRules = append([]map[string]any{{
				"domain_suffix": vt.DNSDomains,
				"server":        vpnDNSTag,
			}}, dnsRules...)
			routeRules = append(routeRules, map[string]any{
				"domain_suffix": vt.DNSDomains,
				"outbound":      vpnOutTag,
			})
		}
		routeRules = append(routeRules, map[string]any{
			"ip_cidr":  vt.Routes,
			"outbound": vpnOutTag,
		})
	}

	// Parse custom TUN interface & subnet and evaluate active Residential / Clash TUN state AHEAD of
	// ip_is_private so DNS packets sent into tun-myhomeip (including the RFC 5737 synthetic TUN peer IP
	// 198.51.100.2:53, where ip_is_private evaluates to true in sing-box 1.13!) are always hijacked by
	// sing-box's DNS engine instead of leaking out direct-nic onto the physical ISP network.
	tunSpec := strings.TrimSpace(customTUNName)
	tunIfName := tunSpec
	tunSubnet := "198.51.100.1/30"
	if idx := strings.IndexByte(tunSpec, '|'); idx >= 0 {
		tunIfName = strings.TrimSpace(tunSpec[:idx])
		if sub := strings.TrimSpace(tunSpec[idx+1:]); sub != "" {
			tunSubnet = sub
		}
	}
	if tunIfName == "" {
		tunIfName = "utun99"
		if runtime.GOOS == "windows" {
			tunIfName = "MyHomeIP"
		}
	}

	// 3. Evaluate Residential Series ONLY when master residential switch (cfg.Enabled) is ON
	var effApps []model.AppRule
	var domGroups []model.DomainRuleGroup
	if cfg.Enabled {
		effApps = model.EffectiveAppRules(cfg)
		domGroups = model.EffectiveDomainRules(cfg)
	}

	var pinnedRegexes []string
	var pinnedRouteRules []map[string]any
	addedBridgeOutbounds := map[string]bool{}
	addedSeriesSelectors := map[string]bool{}

	ensureSeriesTargetTags := func(seriesID, primaryID, backupID, failMode string) (outTag, dnsTag string, primaryProxy model.ResidentialProxy, hasAnyProxy bool) {
		pPrimary, okPrimary := proxyByID[primaryID]
		var pBackup model.ResidentialProxy
		okBackup := false
		if backupID != "" && backupID != primaryID {
			pBackup, okBackup = proxyByID[backupID]
		}
		if !okPrimary && !okBackup {
			return "", "", model.ResidentialProxy{}, false
		}
		effPrimary := pPrimary
		if !okPrimary {
			effPrimary = pBackup
			okBackup = false
		}
		effFailMode := model.EffectiveSeriesFailMode(failMode)
		needSelector := seriesID != "" && (okBackup || (effFailMode == model.SeriesFailModeFallbackProxy && hasClashNodes))
		if !needSelector {
			return "out-" + effPrimary.ID, "dns-" + effPrimary.ID, effPrimary, true
		}

		selOutTag := "out-ser-" + seriesID
		selDNSTag := "dns-ser-" + seriesID
		if !addedSeriesSelectors[seriesID] {
			addedSeriesSelectors[seriesID] = true
			opts := []string{"out-" + effPrimary.ID}
			defaultTag := "out-" + effPrimary.ID
			if okBackup && pBackup.ID != effPrimary.ID {
				opts = append(opts, "out-"+pBackup.ID)
				if effPrimary.LastError != "" && pBackup.LastError == "" {
					defaultTag = "out-" + pBackup.ID
				}
			}
			if effFailMode == model.SeriesFailModeFallbackProxy && hasClashNodes {
				opts = append(opts, "clash-select")
			}
			outbounds = append(outbounds, map[string]any{
				"type":                        "selector",
				"tag":                         selOutTag,
				"outbounds":                   opts,
				"default":                     defaultTag,
				"interrupt_exist_connections": true,
			})
			dnsServers = append(dnsServers, map[string]any{
				"type":   "tcp",
				"tag":    selDNSTag,
				"server": "1.1.1.1",
				"detour": selOutTag,
			})
		}
		return selOutTag, selDNSTag, effPrimary, true
	}

	for _, r := range effApps {
		outTag, dnsTag, effP, hasAny := ensureSeriesTargetTags(r.ID, r.ProxyID, r.BackupProxyID, r.FailMode)
		regexStr := appPathRegex(r.AppPath)
		if !hasAny {
			if model.EffectiveSeriesFailMode(r.FailMode) == model.SeriesFailModeStrict {
				pinnedRegexes = append(pinnedRegexes, regexStr)
				dnsRules = append(dnsRules, map[string]any{
					"process_path_regex": []string{regexStr},
					"action":             "predefined",
					"rcode":              "REFUSED",
				})
				pinnedRouteRules = append(pinnedRouteRules, map[string]any{
					"process_path_regex": []string{regexStr},
					"action":             "reject",
				})
			}
			continue
		}
		pinnedRegexes = append(pinnedRegexes, regexStr)
		dnsRules = append(dnsRules, map[string]any{
			"process_path_regex": []string{regexStr},
			"server":             dnsTag,
		})
		if sniBridgePort > 0 {
			bridgeTag := "sni-bridge-" + r.ID
			if !addedBridgeOutbounds[bridgeTag] {
				addedBridgeOutbounds[bridgeTag] = true
				outbounds = append(outbounds, map[string]any{
					"type":        "socks",
					"tag":         bridgeTag,
					"server":      "127.0.0.1",
					"server_port": sniBridgePort,
					"version":     "5",
					"username":    r.ID,
					"password":    effP.ID,
				})
			}
			pinnedRouteRules = append(pinnedRouteRules,
				map[string]any{
					"process_path_regex": []string{regexStr},
					"network":            []string{"tcp"},
					"outbound":           bridgeTag,
				},
				map[string]any{
					"process_path_regex": []string{regexStr},
					"outbound":           outTag,
				},
			)
		} else {
			pinnedRouteRules = append(pinnedRouteRules, map[string]any{
				"process_path_regex": []string{regexStr},
				"outbound":           outTag,
			})
		}
	}

	clashActive := cfg.Clash.Enabled && hasClashNodes
	resNeedTUN := cfg.Enabled && cfg.TunEnabled && (len(pinnedRegexes) > 0 || len(domGroups) > 0)
	clashNeedTUN := clashActive && cfg.TunEnabled
	wantTUN := allowTUN && (resNeedTUN || clashNeedTUN)
	useFakeIP := wantTUN && ((clashNeedTUN && cfg.Clash.Mode != "direct") || len(domGroups) > 0)

	if useFakeIP {
		dnsServers = append(dnsServers, map[string]any{
			"type":        "fakeip",
			"tag":         "dns-fakeip",
			"inet4_range": "198.18.0.0/15",
		})
		var tunFakeIPDNSRules []map[string]any
		filterSuffixes := excludeSeriesMatched(defaultFakeIPFilterSuffixes, domGroups)
		filterDomains := excludeSeriesMatched(defaultFakeIPFilterDomains, domGroups)
		if len(filterDomains) > 0 || len(filterSuffixes) > 0 {
			filterRule := map[string]any{
				"server": "dns-direct",
			}
			if len(filterDomains) > 0 {
				filterRule["domain"] = filterDomains
			}
			if len(filterSuffixes) > 0 {
				filterRule["domain_suffix"] = filterSuffixes
			}
			tunFakeIPDNSRules = append(tunFakeIPDNSRules, filterRule)
		}
		tunFakeIPDNSRules = append(tunFakeIPDNSRules,
			map[string]any{
				"inbound":    []string{"tun-myhomeip"},
				"query_type": []string{"HTTPS", "SVCB"},
				"action":     "predefined",
				"rcode":      "NOERROR",
			},
			map[string]any{
				"inbound":    []string{"tun-myhomeip"},
				"query_type": []string{"A", "AAAA"},
				"server":     "dns-fakeip",
			},
		)
		// Insert FakeIP rules right after corporate VPN Split-DNS & user bypassDomains (ahead of pinned/series/clash DNS rules),
		// while myhomeipd and Forced-Direct BypassApps are prepended ahead of everything below.
		insertPos := 0
		for insertPos < len(dnsRules) {
			srv, _ := dnsRules[insertPos]["server"].(string)
			if srv == "dns-direct" || strings.HasPrefix(srv, "dns-vpn-") {
				insertPos++
				continue
			}
			break
		}
		combinedDNS := make([]map[string]any, 0, len(dnsRules)+len(tunFakeIPDNSRules))
		combinedDNS = append(combinedDNS, dnsRules[:insertPos]...)
		combinedDNS = append(combinedDNS, tunFakeIPDNSRules...)
		combinedDNS = append(combinedDNS, dnsRules[insertPos:]...)
		dnsRules = combinedDNS
	}

	// Priority 0: User-configured Forced-Direct Apps & Processes (cfg.BypassApps).
	// Placed AHEAD of general TUN DNS hijack, ip_is_private, Residential Series pinned apps, Series domain rules,
	// TUN sniff/QUIC rules, Clash Global mode, and Clash Rule mode so matched apps/games bypass all proxies.
	userBypassProcNames, userBypassPathRegexes := compileUserBypassProcessMatchers(cfg.BypassApps)
	if len(userBypassProcNames) > 0 || len(userBypassPathRegexes) > 0 {
		var topDNS []map[string]any
		if len(userBypassProcNames) > 0 {
			topDNS = append(topDNS, map[string]any{
				"process_name": userBypassProcNames,
				"server":       "dns-direct",
			})
		}
		if len(userBypassPathRegexes) > 0 {
			topDNS = append(topDNS, map[string]any{
				"process_path_regex": userBypassPathRegexes,
				"server":             "dns-direct",
			})
		}
		dnsRules = append(topDNS, dnsRules...)

		// If the OS sends a DNS query from the forced-direct app to the synthetic TUN peer IP (198.51.100.2:53),
		// hijack ONLY that synthetic TUN subnet on port 53 so sing-box resolves it via topDNS -> dns-direct (223.5.5.5)
		// instead of forwarding an unroutable 198.51.100.2 packet onto the physical router. Direct DNS queries to
		// real DNS servers (e.g. 223.5.5.5:53, 114.114.114.114:53, 8.8.8.8:53) match the direct-nic rules below.
		if wantTUN {
			if len(userBypassProcNames) > 0 {
				routeRules = append(routeRules, map[string]any{
					"inbound":      []string{"tun-myhomeip"},
					"process_name": userBypassProcNames,
					"ip_cidr":      []string{tunSubnet},
					"port":         []int{53},
					"action":       "hijack-dns",
				})
			}
			if len(userBypassPathRegexes) > 0 {
				routeRules = append(routeRules, map[string]any{
					"inbound":            []string{"tun-myhomeip"},
					"process_path_regex": userBypassPathRegexes,
					"ip_cidr":            []string{tunSubnet},
					"port":               []int{53},
					"action":             "hijack-dns",
				})
			}
		}

		if len(userBypassProcNames) > 0 {
			routeRules = append(routeRules, map[string]any{
				"process_name": userBypassProcNames,
				"outbound":     "direct-nic",
			})
		}
		if len(userBypassPathRegexes) > 0 {
			routeRules = append(routeRules, map[string]any{
				"process_path_regex": userBypassPathRegexes,
				"outbound":           "direct-nic",
			})
		}
	}

	// TUN DNS Hijack MUST precede ip_is_private: true because 198.51.100.2 (RFC 5737 TEST-NET-2)
	// matches ip_is_private in sing-box 1.13, and port 53 must be matched directly by port (not un-sniffed protocol:"dns").
	if wantTUN {
		if len(domGroups) > 0 || clashNeedTUN {
			routeRules = append(routeRules, map[string]any{
				"inbound": []string{"tun-myhomeip"},
				"port":    []int{53},
				"action":  "hijack-dns",
			})
			if useFakeIP {
				// Reject opportunistic RFC 7858 DNS-over-TLS (port 853) on tun-myhomeip so clients fall back to port-53 Fake-IP hijack.
				routeRules = append(routeRules, map[string]any{
					"inbound": []string{"tun-myhomeip"},
					"port":    []int{853},
					"action":  "reject",
				})
			}
		} else {
			// Pinned-App-only TUN mode: answer OS DNS queries sent to the synthetic TUN peer IP (198.51.100.2:53)
			// without globally hijacking unconfigured apps' direct queries to external DNS servers.
			routeRules = append(routeRules, map[string]any{
				"inbound": []string{"tun-myhomeip"},
				"ip_cidr": []string{tunSubnet},
				"port":    []int{53},
				"action":  "hijack-dns",
			})
		}
	}
	if len(pinnedRegexes) > 0 {
		routeRules = append(routeRules, map[string]any{
			"process_path_regex": pinnedRegexes,
			"port":               []int{53},
			"action":             "hijack-dns",
		})
	}

	// Private LAN / loopback & explicit bypass pool always direct — must precede pinned app rules and series rules.
	routeRules = append(routeRules, map[string]any{
		"ip_is_private": true,
		"outbound":      "direct-nic",
	})
	if len(bypassDomains) > 0 {
		routeRules = append(routeRules, map[string]any{
			"domain_suffix": bypassDomains,
			"outbound":      "direct-nic",
		})
	}
	if len(bypassCIDRs) > 0 {
		routeRules = append(routeRules, map[string]any{
			"ip_cidr":  bypassCIDRs,
			"outbound": "direct-nic",
		})
	}

	// Layer-3 ICMP Echo (ping / game datacenter latency probes / traceroute) is not supported by L4/L5 proxy
	// protocols and carries no user-process socket PID in the Windows kernel. Route TUN ICMP packets through
	// direct-nic (resolving Fake-IP domains via dns-direct first) after VPN split-tunnel CIDRs and private LAN
	// rules so overseas ICMP probes never drop at clash-select or residential SOCKS5/HTTP outbounds.
	if wantTUN {
		routeRules = append(routeRules,
			map[string]any{
				"inbound":  []string{"tun-myhomeip"},
				"network":  []string{"icmp"},
				"action":   "resolve",
				"server":   "dns-direct",
				"strategy": "ipv4_only",
			},
			map[string]any{
				"inbound":  []string{"tun-myhomeip"},
				"network":  []string{"icmp"},
				"outbound": "direct-nic",
			},
		)
	}

	if wantTUN && (len(domGroups) > 0 || clashNeedTUN) {
		routeRules = append(routeRules,
			map[string]any{
				"inbound": []string{"tun-myhomeip"},
				"network": []string{"tcp", "udp"},
				"port":    []int{80, 443},
				"action":  "sniff",
			},
		)
		if len(bypassDomains) > 0 {
			routeRules = append(routeRules, map[string]any{
				"inbound":       []string{"tun-myhomeip"},
				"domain_suffix": bypassDomains,
				"outbound":      "direct-nic",
			})
		}
	}

	// Build safe CN suffix list from user's editable CN domain list (converted to wire-level Punycode ASCII),
	// excluding any domain claimed by an enabled Residential Series.
	safeCNSuffixes := excludeSeriesMatched(model.ToASCIIDomainSlice(model.EffectiveCNDomains(cfg.Clash)), domGroups)

	// Before Pinned Apps: keep domestic CN domains & custom DIRECT domains on direct-nic for pinned apps
	// so e.g. Antigravity calling npmmirror.com or gcloudcache.com never gets rejected by US residential SOCKS5.
	if len(pinnedRegexes) > 0 {
		safePinnedCN := excludeCustomNonDirect(safeCNSuffixes, cfg.Clash.CustomRules)
		allowPinnedHanziRegex := len(safePinnedCN) > 0 && !hasNonDirectHanziRule(domGroups, cfg.Clash.CustomRules)
		if !clashActive && len(safePinnedCN) > 0 {
			dnsRules = append(dnsRules, map[string]any{
				"domain_suffix": safePinnedCN,
				"server":        "dns-direct",
			})
			if allowPinnedHanziRegex {
				dnsRules = append(dnsRules, map[string]any{
					"domain_regex": []string{model.ChineseHanziPunycodeRegex},
					"server":       "dns-direct",
				})
			}
		}
		appendCustomPinnedDirectRules(&dnsRules, &routeRules, pinnedRegexes, cfg.Clash.CustomRules, domGroups)
		if len(safePinnedCN) > 0 {
			routeRules = append(routeRules, map[string]any{
				"process_path_regex": pinnedRegexes,
				"domain_suffix":      safePinnedCN,
				"outbound":           "direct-nic",
			})
			if allowPinnedHanziRegex {
				routeRules = append(routeRules, map[string]any{
					"process_path_regex": pinnedRegexes,
					"domain_regex":       []string{model.ChineseHanziPunycodeRegex},
					"outbound":           "direct-nic",
				})
			}
		}
	}

	// Priority 1a: Pinned Apps (strictly scoped QUIC-to-TCP fallback & proxy routing; port-53 DNS hijack sits ahead of ip_is_private)
	if len(pinnedRegexes) > 0 {
		routeRules = append(routeRules,
			map[string]any{
				"process_path_regex": pinnedRegexes,
				"network":            []string{"udp"},
				"port":               []int{443},
				"action":             "reject",
			},
		)
		routeRules = append(routeRules, pinnedRouteRules...)
	}

	// Priority 1b: Series domain rules (evaluate AFTER pinned apps, BEFORE Clash rules!)
	if len(domGroups) > 0 {
		for _, grp := range domGroups {
			outTag, dnsTag, effP, hasAny := ensureSeriesTargetTags(grp.SeriesID, grp.ProxyID, grp.BackupProxyID, grp.FailMode)
			if !hasAny {
				if model.EffectiveSeriesFailMode(grp.FailMode) == model.SeriesFailModeStrict {
					dnsReject := map[string]any{
						"action": "predefined",
						"rcode":  "REFUSED",
					}
					addDomainMatchers(dnsReject, grp)
					dnsRules = append(dnsRules, dnsReject)

					routeReject := map[string]any{
						"action": "reject",
					}
					addDomainMatchers(routeReject, grp)
					routeRules = append(routeRules, routeReject)
				}
				continue
			}
			dnsRule := map[string]any{"server": dnsTag}
			addDomainMatchers(dnsRule, grp)
			dnsRules = append(dnsRules, dnsRule)

			quicRule := map[string]any{
				"network": []string{"udp"},
				"port":    []int{443},
				"action":  "reject",
			}
			addDomainMatchers(quicRule, grp)
			routeRules = append(routeRules, quicRule)

			if sniBridgePort > 0 {
				bridgeTag := "sni-bridge-dom-" + grp.SeriesID
				if !addedBridgeOutbounds[bridgeTag] {
					addedBridgeOutbounds[bridgeTag] = true
					outbounds = append(outbounds, map[string]any{
						"type":        "socks",
						"tag":         bridgeTag,
						"server":      "127.0.0.1",
						"server_port": sniBridgePort,
						"version":     "5",
						"username":    grp.SeriesID,
						"password":    effP.ID,
					})
				}
				tcpRule := map[string]any{
					"network":  []string{"tcp"},
					"outbound": bridgeTag,
				}
				addDomainMatchers(tcpRule, grp)
				otherRule := map[string]any{
					"outbound": outTag,
				}
				addDomainMatchers(otherRule, grp)
				routeRules = append(routeRules, tcpRule, otherRule)
			} else {
				domRule := map[string]any{"outbound": outTag}
				addDomainMatchers(domRule, grp)
				routeRules = append(routeRules, domRule)
			}
		}
	}

	finalOutbound := "direct-nic"
	dnsFinal := "dns-direct"
	var routeRuleSets []map[string]any

	if clashActive {
		switch cfg.Clash.Mode {
		case "direct":
			routeRules = append(routeRules, map[string]any{
				"inbound":  []string{"in-clash"},
				"outbound": "direct-nic",
			})
			finalOutbound = "direct-nic"
			dnsFinal = "dns-direct"

		case "global":
			dnsServers = append(dnsServers, map[string]any{
				"type":   "tcp",
				"tag":    "dns-clash",
				"server": "1.1.1.1",
				"detour": "clash-select",
			})
			dnsFinal = "dns-clash"
			routeRules = append(routeRules, map[string]any{
				"inbound":  []string{"in-clash"},
				"outbound": "clash-select",
			})
			if wantTUN {
				// Route TUN TCP/UDP directly to clash-select using sing-box's native zero-delay port 80/443 sniff
				// (without looping game TCP connections through sni-bridge-clash or rejecting UDP 443).
				finalOutbound = "clash-select"
			}

		default: // "rule"
			dnsServers = append(dnsServers,
				map[string]any{
					"type":   "tcp",
					"tag":    "dns-clash",
					"server": "1.1.1.1",
					"detour": "clash-select",
				},
			)
			// Domestic-first default DNS (matching Clash Verge): known overseas domains match explicit proxy rules
			// or geosite-noncn -> dns-clash (1.1.1.1 via proxy), while domestic & unlisted game/CDN domains resolve
			// directly via 223.5.5.5 with Mainland China ECS so GEOIP-CN accurately identifies domestic servers.
			dnsFinal = "dns-direct"

			rsPaths, rsErr := EnsureEmbeddedRuleSets(workDir)
			useGeositeCN := rsErr == nil && rsPaths.GeositeCN != "" && !cfg.Clash.CNDomainsCustomized && len(safeCNSuffixes) > 0
			useGeositeNonCN := rsErr == nil && rsPaths.GeositeNonCN != ""
			useGeoipCN := rsErr == nil && rsPaths.GeoipCN != ""

			if useGeositeCN {
				routeRuleSets = append(routeRuleSets, map[string]any{
					"type":   "local",
					"tag":    "geosite-cn",
					"format": "binary",
					"path":   rsPaths.GeositeCN,
				})
			}
			if useGeositeNonCN {
				routeRuleSets = append(routeRuleSets, map[string]any{
					"type":   "local",
					"tag":    "geosite-noncn",
					"format": "binary",
					"path":   rsPaths.GeositeNonCN,
				})
			}
			if useGeoipCN {
				routeRuleSets = append(routeRuleSets, map[string]any{
					"type":   "local",
					"tag":    "geoip-cn",
					"format": "binary",
					"path":   rsPaths.GeoipCN,
				})
			}

			var prependRules, appendRules []model.ClashCustomRule
			for _, cr := range cfg.Clash.CustomRules {
				if model.NormalizeClashRulePosition(cr.Position) == "append" {
					appendRules = append(appendRules, cr)
				} else {
					prependRules = append(prependRules, cr)
				}
			}

			// Priority 2a: User's Prepend Custom Rules (highest precedence in Clash rule mode)
			appendClashCustomRules(&dnsRules, &routeRules, prependRules)

			// Built-in Direct Service Domains (steamserver.net CM login/heartbeat & steamconnecttest.com online check):
			// placed ahead of subscription RuleChunks and geosite-noncn so proxy relays that block non-443 ports
			// (27015-27030) never drop Steam offline, while still yielding to user Residential Series or Custom Rules.
			builtInDirectServices := excludeCustomNonDirect(
				excludeSeriesMatched(model.ToASCIIDomainSlice(model.BuiltInDirectServiceDomains), domGroups),
				cfg.Clash.CustomRules,
			)
			if len(builtInDirectServices) > 0 {
				dnsRules = append(dnsRules, map[string]any{
					"domain_suffix": builtInDirectServices,
					"server":        "dns-direct",
				})
				routeRules = append(routeRules, map[string]any{
					"domain_suffix": builtInDirectServices,
					"outbound":      "direct-nic",
				})
			}

			// Priority 2b: Subscription rules (RuleChunks)
			for _, chunk := range cfg.Clash.RuleChunks {
				if dMap := clashChunkToDNSRule(chunk); dMap != nil {
					dnsRules = append(dnsRules, dMap)
				}
				if rMap := clashChunkToRouteRule(chunk); rMap != nil {
					routeRules = append(routeRules, rMap)
				}
			}

			// Priority 2c: User's Append Custom Rules (after subscription rules, before bottom CN / MATCH fallback)
			appendClashCustomRules(&dnsRules, &routeRules, appendRules)

			// Priority 2d: Bottom Fallback — Mainland China domains (editable list + 9,680+ geosite-cn) -> direct,
			// known overseas domains (24,000+ geosite-noncn) -> proxy, then domestic DNS resolve + complete geoip-cn
			// (8,100+ CIDRs) -> direct, else MATCH -> proxy.
			if len(safeCNSuffixes) > 0 {
				dnsRules = append(dnsRules,
					map[string]any{
						"domain_suffix": safeCNSuffixes,
						"server":        "dns-direct",
					},
					map[string]any{
						"domain_regex": []string{model.ChineseHanziPunycodeRegex},
						"server":       "dns-direct",
					},
				)
				routeRules = append(routeRules,
					map[string]any{
						"domain_suffix": safeCNSuffixes,
						"outbound":      "direct-nic",
					},
					map[string]any{
						"domain_regex": []string{model.ChineseHanziPunycodeRegex},
						"outbound":     "direct-nic",
					},
				)
			}
			if useGeositeCN {
				dnsRules = append(dnsRules, map[string]any{
					"rule_set": []string{"geosite-cn"},
					"server":   "dns-direct",
				})
				routeRules = append(routeRules, map[string]any{
					"rule_set": []string{"geosite-cn"},
					"outbound": "direct-nic",
				})
			}
			if useGeositeNonCN {
				dnsRules = append(dnsRules, map[string]any{
					"rule_set": []string{"geosite-noncn"},
					"server":   "dns-clash",
				})
				routeRules = append(routeRules, map[string]any{
					"rule_set": []string{"geosite-noncn"},
					"outbound": "clash-select",
				})
			}

			// Explicitly resolve any remaining unmatched domain via domestic DNS before evaluating GEOIP-CN,
			// because sing-box 1.13 ip_cidr / geoip rule-sets do not implicitly trigger DNS resolution on domain requests.
			routeRules = append(routeRules, map[string]any{
				"action":   "resolve",
				"server":   "dns-direct",
				"strategy": "ipv4_only",
			})
			if useGeoipCN {
				routeRules = append(routeRules, map[string]any{
					"rule_set": []string{"geoip-cn"},
					"outbound": "direct-nic",
				})
			} else {
				routeRules = append(routeRules, map[string]any{
					"ip_cidr":  CNIPv4CIDRs,
					"outbound": "direct-nic",
				})
			}
			routeRules = append(routeRules, map[string]any{
				"inbound":  []string{"in-clash"},
				"outbound": "clash-select",
			})
			if wantTUN {
				// Route TUN TCP/UDP directly to clash-select without sni-bridge-clash (eliminates 200ms game TCP
				// server-speaks-first stall) and without rejecting UDP 443 (preserves game UDP/QUIC connectivity).
				finalOutbound = "clash-select"
			}
		}
	} else {
		if hasClashNodes {
			routeRules = append(routeRules, map[string]any{
				"inbound":  []string{"in-clash"},
				"outbound": "direct-nic",
			})
		}
		if wantTUN && env.OtherProxyTUN != "" {
			if fbPort, isSocks := env.ClashFallbackPort(); fbPort > 0 {
				fbOb := map[string]any{
					"tag":                "fallback-clash",
					"server":             "127.0.0.1",
					"server_port":        fbPort,
					"inet4_bind_address": "127.0.0.2",
				}
				if isSocks {
					fbOb["type"] = "socks"
					fbOb["version"] = "5"
				} else {
					fbOb["type"] = "http"
				}
				outbounds = append(outbounds, fbOb)
				finalOutbound = "fallback-clash"
			}
		}
	}

	if wantTUN {
		// Prevent myhomeipd's own direct outbound sockets (such as Dispatcher's forced-direct bypass dials)
		// from looping back into tun-myhomeip, without affecting Dispatcher -> in-clash loopback traffic.
		daemonTUNNames := []string{"myhomeipd", "myhomeipd.exe"}
		routeRules = append([]map[string]any{
			{
				"inbound":      []string{"tun-myhomeip"},
				"process_name": daemonTUNNames,
				"ip_cidr":      []string{tunSubnet},
				"port":         []int{53},
				"action":       "hijack-dns",
			},
			{
				"inbound":      []string{"tun-myhomeip"},
				"process_name": daemonTUNNames,
				"outbound":     "direct-nic",
			},
		}, routeRules...)
		dnsRules = append([]map[string]any{
			{
				"inbound":      []string{"tun-myhomeip"},
				"process_name": daemonTUNNames,
				"server":       "dns-direct",
			},
		}, dnsRules...)

		// On Windows (when no corporate Split-DNS VPN adapter is active and general Clash / Series Domain TUN
		// routing is enabled), enable sing-tun's dynamic WFP strict_route filters ("block ipv4 dns", "block ipv6 dns",
		// "block ipv6" on non-TUN interfaces while permitting sing-box.exe and tun-myhomeip) so Windows Dnscache SMHNR
		// cannot leak parallel plaintext DNS queries out physical Wi-Fi/Ethernet (192.168.x.1:53 / fe80::...:53) to GFW.
		// Pure L3 virtual LANs without custom DNS (such as Radmin VPN / ZeroTier) keep strict_route enabled.
		strictRoute := runtime.GOOS == "windows" && !netenv.HasSplitDNSVPNTunnels(env.VPNTunnels) && (clashNeedTUN || len(domGroups) > 0)
		inbounds = append([]map[string]any{
			{
				"type":                  "tun",
				"tag":                   "tun-myhomeip",
				"interface_name":        tunIfName,
				"address":               []string{tunSubnet},
				"mtu":                   1500,
				"auto_route":            true,
				"strict_route":          strictRoute,
				"stack":                 "mixed",
				"route_address":         HighPriorityTUNRoutes,
				"route_exclude_address": env.LocalSubnets,
			},
		}, inbounds...)
	}

	routeObj := map[string]any{
		"rules":                   routeRules,
		"final":                   finalOutbound,
		"default_domain_resolver": "dns-direct",
	}
	if len(routeRuleSets) > 0 {
		routeObj["rule_set"] = routeRuleSets
	}

	root := map[string]any{
		"log": map[string]any{
			"level":     "warn",
			"timestamp": true,
		},
		"dns": map[string]any{
			"strategy": "ipv4_only",
			"servers":  dnsServers,
			"rules":    dnsRules,
			"final":    dnsFinal,
		},
		"inbounds":  inbounds,
		"outbounds": outbounds,
		"route":     routeObj,
	}
	expMap := map[string]any{}
	if clashAPIPort > 0 {
		expMap["clash_api"] = map[string]any{
			"external_controller": fmt.Sprintf("127.0.0.1:%d", clashAPIPort),
			"secret":              clashAPISecret,
		}
	}
	if useFakeIP {
		cacheCfg := map[string]any{
			"enabled":      true,
			"store_fakeip": true,
		}
		if strings.TrimSpace(workDir) != "" {
			cacheCfg["path"] = filepath.Join(workDir, "fakeip-cache.db")
		}
		expMap["cache_file"] = cacheCfg
	}
	if len(expMap) > 0 {
		root["experimental"] = expMap
	}
	return root, nil
}

var (
	probeDirectDNSMu  sync.RWMutex
	probeDirectDNSSrv map[string]any
)

func cacheProbeDirectDNSServer(srv map[string]any) {
	if len(srv) == 0 {
		return
	}
	cp := make(map[string]any, len(srv))
	for k, v := range srv {
		cp[k] = v
	}
	probeDirectDNSMu.Lock()
	probeDirectDNSSrv = cp
	probeDirectDNSMu.Unlock()
}

func buildDirectDNSServer() map[string]any {
	probeDirectDNSMu.RLock()
	cached := probeDirectDNSSrv
	probeDirectDNSMu.RUnlock()
	if len(cached) > 0 {
		cp := make(map[string]any, len(cached))
		for k, v := range cached {
			cp[k] = v
		}
		return cp
	}
	return map[string]any{
		"type":        "https",
		"tag":         "dns-direct",
		"server":      "223.5.5.5",
		"server_port": 443,
		"path":        "/dns-query",
		"detour":      "direct-nic",
	}
}

// ResolveDirectDNSServer resolves the effective sing-box dns-direct server block and a short UI status label
// according to cfg.DirectDNSMode ("auto" | "doh" | "system"), env.DirectDoHUnreachable, and env.PhysicalDNS.
func ResolveDirectDNSServer(cfg model.AppConfig, env netenv.EnvironmentSnapshot) (map[string]any, string) {
	mode := model.EffectiveDirectDNSMode(cfg)
	useSystem := mode == model.DirectDNSModeSystem || (mode == model.DirectDNSModeAuto && env.DirectDoHUnreachable)
	if useSystem {
		cleanDNS := netenv.SanitizePhysicalDNS(env.PhysicalDNS)
		target := "223.5.5.5"
		suffix := "UDP"
		if len(cleanDNS) > 0 {
			target = cleanDNS[0]
			suffix = "系统"
		}
		return map[string]any{
			"type":        "udp",
			"tag":         "dns-direct",
			"server":      target,
			"server_port": 53,
			"detour":      "direct-nic",
		}, fmt.Sprintf("%s (%s)", target, suffix)
	}
	return map[string]any{
		"type":        "https",
		"tag":         "dns-direct",
		"server":      "223.5.5.5",
		"server_port": 443,
		"path":        "/dns-query",
		"detour":      "direct-nic",
	}, "223.5.5.5 (DoH)"
}

func clashNodeTag(nodeID string) string {
	if strings.HasPrefix(nodeID, "cnode-") {
		return nodeID
	}
	return "cnode-" + nodeID
}

func hasNonDirectHanziRule(domGroups []model.DomainRuleGroup, customRules []model.ClashCustomRule) bool {
	for _, g := range domGroups {
		for _, d := range g.Full {
			if model.ContainsChineseHanzi(d) {
				return true
			}
		}
		for _, d := range g.Suffix {
			if model.ContainsChineseHanzi(d) {
				return true
			}
		}
		for _, kw := range g.Keyword {
			if model.ContainsChineseHanzi(kw) {
				return true
			}
		}
	}
	for _, cr := range customRules {
		if !cr.Enabled || cr.Action == "direct" {
			continue
		}
		if model.ContainsChineseHanzi(cr.Value) {
			return true
		}
	}
	return false
}

func excludeSeriesMatched(list []string, domGroups []model.DomainRuleGroup) []string {
	if len(domGroups) == 0 {
		return list
	}
	out := make([]string, 0, len(list))
	for _, item := range list {
		if matched, _ := model.MatchDomain(item, domGroups); matched {
			continue
		}
		out = append(out, item)
	}
	return out
}

func excludeCustomNonDirect(list []string, customRules []model.ClashCustomRule) []string {
	if len(customRules) == 0 {
		return list
	}
	out := make([]string, 0, len(list))
	for _, rawItem := range list {
		item := model.CanonicalHostFast(rawItem)
		overridden := false
		for _, cr := range customRules {
			if !cr.Enabled || cr.Action == "direct" {
				continue
			}
			switch cr.Type {
			case "DOMAIN":
				if item == model.CanonicalHostFast(cr.Value) {
					overridden = true
				}
			case "DOMAIN-SUFFIX":
				cv := model.CanonicalHostFast(cr.Value)
				if item == cv || strings.HasSuffix(item, "."+cv) {
					overridden = true
				}
			case "DOMAIN-KEYWORD":
				for _, kw := range model.ExpandKeywordForWire(cr.Value) {
					if strings.Contains(item, kw) {
						overridden = true
						break
					}
				}
			}
			if overridden {
				break
			}
		}
		if !overridden {
			out = append(out, rawItem)
		}
	}
	return out
}

func appendCustomPinnedDirectRules(dnsRules *[]map[string]any, routeRules *[]map[string]any, pinnedRegexes []string, customRules []model.ClashCustomRule, domGroups []model.DomainRuleGroup) {
	for _, cr := range customRules {
		if !cr.Enabled || cr.Action != "direct" || cr.Value == "" {
			continue
		}
		if (cr.Type == "DOMAIN" || cr.Type == "DOMAIN-SUFFIX") && len(domGroups) > 0 {
			if matched, _ := model.MatchDomain(cr.Value, domGroups); matched {
				continue
			}
		}
		switch cr.Type {
		case "DOMAIN":
			wireVal := model.CanonicalHostFast(cr.Value)
			*dnsRules = append(*dnsRules, map[string]any{
				"domain": []string{wireVal},
				"server": "dns-direct",
			})
			*routeRules = append(*routeRules, map[string]any{
				"process_path_regex": pinnedRegexes,
				"domain":             []string{wireVal},
				"outbound":           "direct-nic",
			})
		case "DOMAIN-SUFFIX":
			wireVal := model.CanonicalHostFast(cr.Value)
			*dnsRules = append(*dnsRules, map[string]any{
				"domain_suffix": []string{wireVal},
				"server":        "dns-direct",
			})
			*routeRules = append(*routeRules, map[string]any{
				"process_path_regex": pinnedRegexes,
				"domain_suffix":      []string{wireVal},
				"outbound":           "direct-nic",
			})
		case "DOMAIN-KEYWORD":
			wireKws := model.ExpandKeywordForWire(cr.Value)
			*dnsRules = append(*dnsRules, map[string]any{
				"domain_keyword": wireKws,
				"server":         "dns-direct",
			})
			*routeRules = append(*routeRules, map[string]any{
				"process_path_regex": pinnedRegexes,
				"domain_keyword":     wireKws,
				"outbound":           "direct-nic",
			})
		case "IP-CIDR":
			*routeRules = append(*routeRules, map[string]any{
				"process_path_regex": pinnedRegexes,
				"ip_cidr":            []string{cr.Value},
				"outbound":           "direct-nic",
			})
		case "DST-PORT":
			if ports, portRanges := parseSingBoxPortMatcher(cr.Value); len(ports) > 0 || len(portRanges) > 0 {
				rMap := map[string]any{
					"process_path_regex": pinnedRegexes,
					"outbound":           "direct-nic",
				}
				if len(ports) > 0 {
					rMap["port"] = ports
				} else {
					rMap["port_range"] = portRanges
				}
				*routeRules = append(*routeRules, rMap)
			}
		}
	}
}

func appendClashCustomRules(dnsRules *[]map[string]any, routeRules *[]map[string]any, customRules []model.ClashCustomRule) {
	for _, cr := range customRules {
		if !cr.Enabled || cr.Value == "" {
			continue
		}
		rMap := map[string]any{}
		var dnsKey string
		var dnsVals []string
		switch cr.Type {
		case "DOMAIN":
			dnsVals = []string{model.CanonicalHostFast(cr.Value)}
			rMap["domain"] = dnsVals
			dnsKey = "domain"
		case "DOMAIN-SUFFIX":
			dnsVals = []string{model.CanonicalHostFast(cr.Value)}
			rMap["domain_suffix"] = dnsVals
			dnsKey = "domain_suffix"
		case "DOMAIN-KEYWORD":
			dnsVals = model.ExpandKeywordForWire(cr.Value)
			rMap["domain_keyword"] = dnsVals
			dnsKey = "domain_keyword"
		case "IP-CIDR":
			rMap["ip_cidr"] = []string{cr.Value}
		case "DST-PORT":
			ports, portRanges := parseSingBoxPortMatcher(cr.Value)
			if len(ports) == 0 && len(portRanges) == 0 {
				continue
			}
			if len(ports) > 0 {
				rMap["port"] = ports
			} else {
				rMap["port_range"] = portRanges
			}
		case "PROCESS-NAME":
			pNames := []string{cr.Value}
			if runtime.GOOS == "windows" && !strings.HasSuffix(strings.ToLower(cr.Value), ".exe") {
				pNames = append(pNames, cr.Value+".exe")
			}
			rMap["process_name"] = pNames
		default:
			continue
		}

		switch cr.Action {
		case "direct":
			if dnsKey != "" && len(dnsVals) > 0 {
				*dnsRules = append(*dnsRules, map[string]any{
					dnsKey:   dnsVals,
					"server": "dns-direct",
				})
			}
			rMap["outbound"] = "direct-nic"
		case "reject":
			rMap["action"] = "reject"
		default:
			if dnsKey != "" && len(dnsVals) > 0 {
				*dnsRules = append(*dnsRules, map[string]any{
					dnsKey:   dnsVals,
					"server": "dns-clash",
				})
			}
			rMap["outbound"] = "clash-select"
		}
		*routeRules = append(*routeRules, rMap)
	}
}

func parseSingBoxPortMatcher(val string) ([]int, []string) {
	v := strings.TrimSpace(val)
	if p, err := strconv.Atoi(v); err == nil && p >= 1 && p <= 65535 {
		return []int{p}, nil
	}
	sepIdx := strings.IndexAny(v, "-:")
	if sepIdx <= 0 || sepIdx >= len(v)-1 {
		return nil, nil
	}
	lo, err1 := strconv.Atoi(strings.TrimSpace(v[:sepIdx]))
	hi, err2 := strconv.Atoi(strings.TrimSpace(v[sepIdx+1:]))
	if err1 != nil || err2 != nil || lo < 1 || hi > 65535 || lo > hi {
		return nil, nil
	}
	if lo == hi {
		return []int{lo}, nil
	}
	return nil, []string{fmt.Sprintf("%d:%d", lo, hi)}
}

func expandKeywordsSlice(kws []string) []string {
	if len(kws) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(kws))
	out := make([]string, 0, len(kws))
	for _, kw := range kws {
		for _, w := range model.ExpandKeywordForWire(kw) {
			if w != "" && !seen[w] {
				seen[w] = true
				out = append(out, w)
			}
		}
	}
	return out
}

func clashChunkToDNSRule(ch model.ClashRuleChunk) map[string]any {
	if ch.Action == "reject" || len(ch.Domain)+len(ch.Suffix)+len(ch.Keyword) == 0 {
		return nil
	}
	m := map[string]any{}
	if doms := model.ToASCIIDomainSlice(ch.Domain); len(doms) > 0 {
		m["domain"] = doms
	}
	if sfxs := model.ToASCIIDomainSlice(ch.Suffix); len(sfxs) > 0 {
		m["domain_suffix"] = sfxs
	}
	if kws := expandKeywordsSlice(ch.Keyword); len(kws) > 0 {
		m["domain_keyword"] = kws
	}
	if len(m) == 0 {
		return nil
	}
	if ch.Action == "direct" {
		m["server"] = "dns-direct"
	} else {
		m["server"] = "dns-clash"
	}
	return m
}

func clashChunkToRouteRule(ch model.ClashRuleChunk) map[string]any {
	if len(ch.Domain)+len(ch.Suffix)+len(ch.Keyword)+len(ch.IPCIDR) == 0 {
		return nil
	}
	m := map[string]any{}
	if doms := model.ToASCIIDomainSlice(ch.Domain); len(doms) > 0 {
		m["domain"] = doms
	}
	if sfxs := model.ToASCIIDomainSlice(ch.Suffix); len(sfxs) > 0 {
		m["domain_suffix"] = sfxs
	}
	if kws := expandKeywordsSlice(ch.Keyword); len(kws) > 0 {
		m["domain_keyword"] = kws
	}
	if len(ch.IPCIDR) > 0 {
		m["ip_cidr"] = ch.IPCIDR
	}
	if len(m) == 0 {
		return nil
	}
	switch ch.Action {
	case "direct":
		m["outbound"] = "direct-nic"
	case "reject":
		m["action"] = "reject"
	default:
		m["outbound"] = "clash-select"
	}
	return m
}

func buildResidentialOutbound(p model.ResidentialProxy, tag, physNIC, detourTag string) map[string]any {
	ob := map[string]any{
		"tag":         tag,
		"server":      p.Server,
		"server_port": p.Port,
	}
	if detourTag != "" {
		ob["detour"] = detourTag
	} else if physNIC != "" {
		ob["bind_interface"] = physNIC
	}

	switch strings.ToLower(p.Protocol) {
	case "http", "https":
		ob["type"] = "http"
		if p.Username != "" {
			ob["username"] = p.Username
			ob["password"] = p.Password
		}
		if strings.ToLower(p.Protocol) == "https" {
			ob["tls"] = map[string]any{
				"enabled":     true,
				"server_name": p.Server,
			}
		}
	default:
		ob["type"] = "socks"
		ob["version"] = "5"
		if p.Username != "" {
			ob["username"] = p.Username
			ob["password"] = p.Password
		}
	}
	return ob
}

func addDomainMatchers(m map[string]any, grp model.DomainRuleGroup) {
	if len(grp.Full) > 0 {
		m["domain"] = grp.Full
	}
	if len(grp.Suffix) > 0 {
		m["domain_suffix"] = grp.Suffix
	}
	if len(grp.Keyword) > 0 {
		m["domain_keyword"] = grp.Keyword
	}
}

func compileUserBypassProcessMatchers(apps []model.SeriesApp) (procNames []string, pathRegexes []string) {
	if len(apps) == 0 {
		return nil, nil
	}
	seenName := map[string]bool{}
	seenRegex := map[string]bool{}
	addName := func(n string) {
		n = strings.TrimSpace(n)
		if n == "" || seenName[n] {
			return
		}
		seenName[n] = true
		procNames = append(procNames, n)
	}
	addRegex := func(rx string) {
		rx = strings.TrimSpace(rx)
		if rx == "" || seenRegex[rx] {
			return
		}
		seenRegex[rx] = true
		pathRegexes = append(pathRegexes, rx)
	}

	for _, item := range model.NormalizeBypassApps(apps) {
		p := strings.TrimSpace(item.AppPath)
		if p == "" {
			continue
		}
		if model.IsBareProcessName(p) {
			stem := p
			if runtime.GOOS == "windows" {
				lower := strings.ToLower(p)
				if strings.HasSuffix(lower, ".exe") && len(p) > 4 {
					addName(p)
					if lower != p {
						addName(lower)
					}
					stem = p[:len(p)-4]
				} else {
					addName(p + ".exe")
					addName(p)
				}
			} else {
				if strings.HasSuffix(strings.ToLower(stem), ".exe") && len(stem) > 4 {
					addName(stem)
					stem = stem[:len(stem)-4]
				}
				addName(stem)
			}
			// Emit a case-insensitive basename regex across all platforms so bare process names match regardless of casing.
			if stem != "" {
				addRegex(`(?i)(^|[/\\])` + regexp.QuoteMeta(stem) + `(\.exe)?$`)
			}
			continue
		}
		addRegex(appPathRegex(p))
		if !strings.Contains(p, `\`) && !(len(p) >= 2 && p[1] == ':') {
			if resolved, err := filepath.EvalSymlinks(p); err == nil && resolved != "" && resolved != p {
				addRegex(appPathRegex(resolved))
			}
		}
	}
	return procNames, pathRegexes
}

func appPathRegex(appPath string) string {
	trimmed := strings.TrimSpace(appPath)
	if strings.Contains(trimmed, `\`) || (len(trimmed) >= 2 && trimmed[1] == ':') || strings.HasSuffix(strings.ToLower(trimmed), ".exe") {
		normWin := strings.ReplaceAll(trimmed, "/", `\`)
		lowerWin := strings.ToLower(normWin)
		if strings.Contains(lowerWin, `\microsoft\windowsapps\`) {
			if idx := strings.LastIndexByte(normWin, '\\'); idx >= 0 && idx+1 < len(normWin) {
				exeBase := normWin[idx+1:]
				return `(?i)(\\windowsapps\\.*\\` + regexp.QuoteMeta(exeBase) + `$|^` + regexp.QuoteMeta(normWin) + `$)`
			}
		}
		if installDir := procmap.WindowsAppInstallDir(trimmed); installDir != "" {
			return "(?i)^" + regexp.QuoteMeta(installDir)
		}
		return "(?i)^" + regexp.QuoteMeta(normWin) + "$"
	}
	clean := filepath.Clean(trimmed)
	escaped := regexp.QuoteMeta(clean)
	if strings.HasSuffix(strings.ToLower(clean), ".app") {
		return "^" + escaped + "/"
	}
	return "^" + escaped + "($|/)"
}

func hasTUNInbound(sbMap map[string]any) bool {
	inbs, _ := sbMap["inbounds"].([]map[string]any)
	for _, ib := range inbs {
		if ib["type"] == "tun" {
			return true
		}
	}
	return false
}

func readSingBoxLogSummary(logPath string) string {
	b, err := os.ReadFile(logPath)
	if err != nil || len(b) == 0 {
		return ""
	}
	if len(b) > 4096 {
		b = b[len(b)-4096:]
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	var lastNonEmpty string
	for i := len(lines) - 1; i >= 0; i-- {
		ln := strings.TrimSpace(stripANSI(lines[i]))
		if ln == "" {
			continue
		}
		if len(ln) > 220 {
			ln = ln[:220] + "..."
		}
		if lastNonEmpty == "" {
			lastNonEmpty = ln
		}
		upper := strings.ToUpper(ln)
		if strings.Contains(upper, "FATAL") || strings.Contains(upper, "ERROR") || strings.Contains(upper, "WARN") {
			return ln
		}
	}
	return lastNonEmpty
}

func readSingBoxSlowTUNHint(logPath string) string {
	b, err := os.ReadFile(logPath)
	if err != nil || len(b) == 0 {
		return ""
	}
	if len(b) > 4096 {
		b = b[len(b)-4096:]
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		ln := strings.TrimSpace(stripANSI(lines[i]))
		if ln == "" {
			continue
		}
		lower := strings.ToLower(ln)
		if strings.Contains(lower, "open interface take too much time") ||
			strings.Contains(lower, "open tun interface take too much time") ||
			strings.Contains(lower, "cannot create a file when that file already exists") ||
			strings.Contains(lower, "failed to create adapter") ||
			strings.Contains(lower, "create wintun") {
			if len(ln) > 220 {
				ln = ln[:220] + "..."
			}
			return ln
		}
	}
	return ""
}

func isNonRotatableSingBoxStartErr(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "配置校验失败:") ||
		strings.HasPrefix(msg, "启动 sing-box 失败:") ||
		strings.HasPrefix(msg, "启动 traffic-box 失败:") ||
		strings.HasPrefix(msg, "未找到 ") ||
		strings.Contains(msg, "启动已取消")
}

func (m *Manager) probeOwnClashAPILocked(timeout time.Duration) bool {
	m.stateMu.RLock()
	port := m.clashAPIPort
	secret := m.clashAPISecret
	m.stateMu.RUnlock()
	if port <= 0 {
		return true
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	code, data, err := m.clashAPIRequestWithPortSecret(ctx, port, secret, http.MethodGet, "/version", nil)
	if err != nil || code != http.StatusOK {
		return false
	}
	var parsed struct {
		Version string `json:"version"`
	}
	if json.Unmarshal(data, &parsed) == nil && strings.TrimSpace(parsed.Version) != "" {
		v := strings.TrimSpace(parsed.Version)
		for _, pfx := range []string{"traffic-box ", "sing-box ", "v"} {
			if strings.HasPrefix(strings.ToLower(v), pfx) {
				v = strings.TrimSpace(v[len(pfx):])
			}
		}
		m.stateMu.Lock()
		m.activeVersion = v
		m.stateMu.Unlock()
	}
	return true
}

func (m *Manager) startAndVerifyLocked(raw []byte, newHash string, cfg model.AppConfig, env netenv.EnvironmentSnapshot, withTUN bool, tunName string) error {
	return m.startAndVerifyWithOptionsLocked(raw, newHash, cfg, env, withTUN, tunName, false)
}

func (m *Manager) startAndVerifyWithOptionsLocked(raw []byte, newHash string, cfg model.AppConfig, env netenv.EnvironmentSnapshot, withTUN bool, tunName string, fastFailSlowTUN bool) error {
	m.stateMu.RLock()
	hintBin := m.hintBinPath
	curBin := m.binPath
	m.stateMu.RUnlock()
	desiredCore, desiredBin := EffectiveAvailableCore(cfg, hintBin, curBin)
	if desiredBin == "" {
		return fmt.Errorf("未找到 %s 可执行文件", desiredCore)
	}
	if m.isPreemptedForOtherCore(desiredCore) {
		return fmt.Errorf("%s 启动已取消以响应内核切换", desiredCore)
	}
	if err := os.WriteFile(m.cfgPath, raw, 0o600); err != nil {
		return err
	}
	m.fixOwnerLocked(m.cfgPath)
	checkCmd := exec.Command(desiredBin, "--disable-color", "check", "-c", m.cfgPath)
	netenv.HideSubprocessWindow(checkCmd)
	if out, err := checkCmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%s 配置校验失败: %s (%w)", desiredCore, strings.TrimSpace(stripANSI(string(out))), err)
	}
	if m.isPreemptedForOtherCore(desiredCore) {
		return fmt.Errorf("%s 启动已取消以响应内核切换", desiredCore)
	}

	m.stopLocked()
	m.stateMu.Lock()
	m.binPath = desiredBin
	m.activeCore = desiredCore
	m.activeVersion = ""
	m.apiReady = false
	m.startingCore = desiredCore
	m.stateMu.Unlock()
	defer func() {
		m.stateMu.Lock()
		m.startingCore = ""
		m.stateMu.Unlock()
	}()
	m.purgeStaleTunGatewayRoutesLocked()
	CleanupStaleMyHomeIPWinTunAdapters()

	logFile, err := os.OpenFile(m.logPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	m.logMu.Lock()
	m.logReadOffset = 0
	m.logMu.Unlock()
	m.fixOwnerLocked(m.logPath)
	cmd := exec.Command(desiredBin, "--disable-color", "run", "-c", m.cfgPath)
	netenv.HideSubprocessWindow(cmd)
	configureSingBoxCmdPlatform(cmd)
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	if err := cmd.Start(); err != nil {
		_ = logFile.Close()
		return fmt.Errorf("启动 %s 失败: %w", desiredCore, err)
	}
	_ = logFile.Close()
	bindProcessToDaemonJob(cmd.Process)

	doneCh := make(chan struct{})
	m.stateMu.Lock()
	m.cmd = cmd
	m.procDone = doneCh
	apiPort := m.clashAPIPort
	m.stateMu.Unlock()
	go func(c *exec.Cmd, done chan struct{}) {
		_ = c.Wait()
		close(done)
	}(cmd, doneCh)

	// Wait for OUR authenticated clash_api (/version with Bearer m.clashAPISecret) to come up
	ready := false
	bootStart := time.Now()
	deadline := bootStart.Add(SingBoxStartupTimeout(runtime.GOOS, withTUN))
	for time.Now().Before(deadline) {
		if m.isPreemptedForOtherCore(desiredCore) {
			m.stopLocked()
			return fmt.Errorf("%s 启动已取消以响应内核切换", desiredCore)
		}
		if !m.isCmdAliveLocked() {
			detail := readSingBoxLogSummary(m.logPath)
			if detail != "" {
				return fmt.Errorf("%s 启动后退出: %s", desiredCore, detail)
			}
			return fmt.Errorf("%s 启动后立即退出，请检查端口或代理配置", desiredCore)
		}
		if apiPort > 0 {
			if m.probeOwnClashAPILocked(180 * time.Millisecond) {
				ready = true
				break
			}
			if fastFailSlowTUN && withTUN && time.Since(bootStart) >= 6500*time.Millisecond {
				if hint := readSingBoxSlowTUNHint(m.logPath); hint != "" {
					m.stopLocked()
					return fmt.Errorf("WinTun 虚拟网卡节点阻塞 (%s): %s", tunName, hint)
				}
			}
			time.Sleep(55 * time.Millisecond)
			continue
		}
		time.Sleep(100 * time.Millisecond)
		ready = true
		break
	}
	if !ready {
		detail := readSingBoxLogSummary(m.logPath)
		m.stopLocked()
		if detail != "" {
			return fmt.Errorf("%s 控制接口未就绪: %s", desiredCore, detail)
		}
		return fmt.Errorf("%s 控制接口启动超时", desiredCore)
	}

	m.lastHash = newHash
	m.stateMu.Lock()
	m.apiReady = true
	m.activeTUN = withTUN
	m.tunIfName = tunName
	m.stateMu.Unlock()
	if withTUN && runtime.GOOS == "windows" && strings.TrimSpace(tunName) != "" {
		m.preferredWinTUNName = strings.TrimSpace(tunName)
	}

	if len(cfg.Clash.Nodes) > 0 {
		m.lastClashTarget = ""
		m.syncClashSelectionLocked(cfg.Clash.SelectedNodeID, cfg.Clash.AutoNodeID, cfg.Clash.Nodes)
		m.lastSelectID = cfg.Clash.SelectedNodeID
		m.lastResTransits = map[string]string{}
		m.syncResidentialTransitsLocked(cfg.Proxies, cfg.Clash.Nodes)
	} else {
		m.lastSelectID = ""
		m.lastClashTarget = ""
		m.lastResTransits = nil
	}

	if withTUN {
		if runtime.GOOS == "windows" && strings.TrimSpace(tunName) != "" {
			m.activateWindowsTUNLeakGuardLocked(strings.TrimSpace(tunName), desiredBin, cfg, env)
		}
		netenv.FlushSystemDNSCache()
	}
	return nil
}

func (m *Manager) closeWFPGuardLocked() {
	m.stateMu.Lock()
	g := m.wfpGuard
	m.wfpGuard = nil
	m.stateMu.Unlock()
	if g != nil {
		_ = g.Close()
	}
}

func (m *Manager) activateWindowsTUNLeakGuardLocked(tunName, desiredBin string, cfg model.AppConfig, env netenv.EnvironmentSnapshot) {
	m.closeWFPGuardLocked()
	needGlobalGuard := (cfg.Clash.Enabled && len(cfg.Clash.Nodes) > 0 && cfg.TunEnabled) || len(model.EffectiveDomainRules(cfg)) > 0
	if !needGlobalGuard || !m.privileged || !netenv.IsPrivileged() {
		return
	}

	var allowedPaths []string
	if desiredBin != "" {
		allowedPaths = append(allowedPaths, desiredBin)
		binDir := filepath.Dir(desiredBin)
		for _, sib := range []string{"myhomeipd.exe", "traffic-box.exe", "sing-box.exe"} {
			allowedPaths = append(allowedPaths, filepath.Join(binDir, sib))
		}
	}
	allowedPaths = append(allowedPaths, env.TunnelProcessPaths...)
	var allowedIfaces, allowedDNS []string
	for _, vt := range env.VPNTunnels {
		if vt.OwnerPath != "" {
			allowedPaths = append(allowedPaths, vt.OwnerPath)
		}
		if len(vt.DNSServers) > 0 || len(vt.DNSDomains) > 0 {
			if vt.Interface != "" {
				allowedIfaces = append(allowedIfaces, vt.Interface)
			}
			allowedDNS = append(allowedDNS, vt.DNSServers...)
		}
	}
	for _, ba := range cfg.BypassApps {
		if strings.TrimSpace(ba.AppPath) != "" {
			allowedPaths = append(allowedPaths, ba.AppPath)
		}
	}

	if guard, err := netenv.OpenTUNLeakGuard(netenv.TUNLeakGuardOptions{
		TUNInterfaceName:  tunName,
		AllowedAppPaths:   allowedPaths,
		AllowedInterfaces: allowedIfaces,
		AllowedDNSServers: allowedDNS,
	}); err == nil && guard != nil {
		m.stateMu.Lock()
		m.wfpGuard = guard
		m.stateMu.Unlock()
	}
}

func (m *Manager) Apply(cfg model.AppConfig, env netenv.EnvironmentSnapshot, sniBridgePort int) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.stateMu.RLock()
	hintBin := m.hintBinPath
	curBin := m.binPath
	m.stateMu.RUnlock()
	desiredCore, desiredBin := EffectiveAvailableCore(cfg, hintBin, curBin)
	m.stateMu.Lock()
	if strings.EqualFold(m.preemptTargetCore, desiredCore) {
		m.preemptTargetCore = ""
	}
	m.stateMu.Unlock()

	if len(cfg.Proxies) == 0 && len(cfg.Clash.Nodes) == 0 {
		m.stopLocked()
		m.purgeStaleTunGatewayRoutesLocked()
		CleanupStaleMyHomeIPWinTunAdapters()
		m.lastHash = ""
		m.stateMu.Lock()
		if desiredBin != "" {
			m.binPath = desiredBin
			m.activeCore = desiredCore
		}
		m.activeTUN = false
		m.tunFallbackWarn = ""
		m.stateMu.Unlock()
		return nil
	}

	if desiredBin == "" {
		return fmt.Errorf("未找到 %s 可执行文件", desiredCore)
	}

	reserved := map[int]bool{
		21899:              true,
		cfg.DispatcherPort: true,
		sniBridgePort:      true,
	}
	if cfg.Clash.ListenPort > 0 {
		reserved[cfg.Clash.ListenPort] = true
	}
	for _, p := range cfg.Proxies {
		if p.LocalPort > 0 {
			reserved[p.LocalPort] = true
		}
	}

	alive := m.isCmdAliveLocked()
	if alive && !m.probeOwnClashAPILocked(350*time.Millisecond) {
		// Process was unresponsive or port belonged to a stale instance; force clean restart
		m.stopLocked()
		alive = false
	}
	if !alive {
		ReapOrphanedSingBox(curBin, 0)
	}
	m.stateMu.RLock()
	apiPort := m.clashAPIPort
	apiSecret := m.clashAPISecret
	curActiveTUN := m.activeTUN
	curTunIfName := m.tunIfName
	m.stateMu.RUnlock()
	if !alive || reserved[apiPort] || reserved[apiPort+1] {
		apiPort = pickFreeLoopbackPortPair(apiPort, reserved)
		m.stateMu.Lock()
		m.clashAPIPort = apiPort
		m.stateMu.Unlock()
	}

	allowTUN := m.privileged && netenv.IsPrivileged()
	activeTUNAlive := alive && curActiveTUN
	tunName := pickCleanWindowsTUNName(curTunIfName, m.preferredWinTUNName, activeTUNAlive)
	tunSubnet := SelectCleanTUNSubnet(m.tunSubnet, activeTUNAlive, isIPv4AssignedLocally)
	m.tunSubnet = tunSubnet

	sbMap, err := BuildConfigWithWorkDir(cfg, env, allowTUN, sniBridgePort, apiPort, apiSecret, tunName+"|"+tunSubnet, m.workDir)
	if err != nil {
		return err
	}
	raw, err := json.MarshalIndent(sbMap, "", "  ")
	if err != nil {
		return err
	}
	newHash := desiredCore + "|" + desiredBin + "|" + string(raw) + "|" + env.PhysicalIPv4
	if newHash == m.lastHash && alive {
		if len(cfg.Clash.Nodes) > 0 {
			expectedTarget := resolveClashSelectorTarget(cfg.Clash.SelectedNodeID, cfg.Clash.AutoNodeID, cfg.Clash.Nodes)
			if cfg.Clash.SelectedNodeID != m.lastSelectID || expectedTarget != m.lastClashTarget {
				if m.syncClashSelectionLocked(cfg.Clash.SelectedNodeID, cfg.Clash.AutoNodeID, cfg.Clash.Nodes) {
					m.lastSelectID = cfg.Clash.SelectedNodeID
				}
			}
		}
		if len(cfg.Clash.Nodes) > 0 {
			m.syncResidentialTransitsLocked(cfg.Proxies, cfg.Clash.Nodes)
		}
		return nil
	}

	wantTUNNow := hasTUNInbound(sbMap)
	if wantTUNNow && runtime.GOOS == "windows" {
		cands := BuildWindowsTUNCandidates(tunName)
		err = m.startAndVerifyWithOptionsLocked(raw, newHash, cfg, env, true, tunName, len(cands) > 1)
		for idx := 1; idx < len(cands) && idx <= 2 && err != nil && !isNonRotatableSingBoxStartErr(err) && !m.isPreemptedForOtherCore(desiredCore); idx++ {
			candName := cands[idx]
			candSubnet := SelectCleanTUNSubnet("", false, isIPv4AssignedLocally)
			candMap, bErr := BuildConfigWithWorkDir(cfg, env, allowTUN, sniBridgePort, apiPort, apiSecret, candName+"|"+candSubnet, m.workDir)
			if bErr != nil {
				break
			}
			candRaw, mErr := json.MarshalIndent(candMap, "", "  ")
			if mErr != nil {
				break
			}
			candHash := desiredCore + "|" + desiredBin + "|" + string(candRaw) + "|" + env.PhysicalIPv4
			attemptStart := time.Now()
			err = m.startAndVerifyWithOptionsLocked(candRaw, candHash, cfg, env, true, candName, false)
			if err == nil {
				m.tunSubnet = candSubnet
				break
			}
			if time.Since(attemptStart) >= 2500*time.Millisecond {
				break
			}
		}
	} else {
		err = m.startAndVerifyLocked(raw, newHash, cfg, env, wantTUNNow, tunName)
	}
	if err == nil {
		if wantTUNNow || !allowTUN {
			m.stateMu.Lock()
			m.tunFallbackWarn = ""
			m.stateMu.Unlock()
		}
		return nil
	}
	if m.isPreemptedForOtherCore(desiredCore) {
		return err
	}

	// If TUN driver/adapter genuinely failed to initialize, keep the non-TUN proxy engine online
	// so existing system-proxy connectivity is not severed, and return TUNStartError so the daemon
	// immediately reverts tun_enabled = false ("success is ON, failure is OFF").
	if wantTUNNow {
		tunErrText := err.Error()
		sbNoTUN, bErr := BuildConfigWithWorkDir(cfg, env, false, sniBridgePort, apiPort, apiSecret, "", m.workDir)
		if bErr == nil {
			rawNoTUN, mErr := json.MarshalIndent(sbNoTUN, "", "  ")
			if mErr == nil {
				fbHash := desiredCore + "|" + desiredBin + "|" + string(rawNoTUN) + "|" + env.PhysicalIPv4
				if fbErr := m.startAndVerifyLocked(rawNoTUN, fbHash, cfg, env, false, ""); fbErr == nil {
					m.stateMu.Lock()
					m.tunFallbackWarn = "TUN 模式开启失败，已自动关闭（" + tunErrText + "）"
					m.stateMu.Unlock()
					return &TUNStartError{Err: err}
				}
			}
		}
	}
	return err
}

func (m *Manager) Stop() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.stopLocked()
	m.purgeStaleTunGatewayRoutesLocked()
	CleanupStaleMyHomeIPWinTunAdapters()
	m.lastHash = ""
	m.stateMu.Lock()
	m.activeTUN = false
	m.tunFallbackWarn = ""
	m.stateMu.Unlock()
}

func (m *Manager) stopLocked() {
	m.closeWFPGuardLocked()
	m.stateMu.Lock()
	cmd := m.cmd
	done := m.procDone
	m.cmd = nil
	m.procDone = nil
	m.apiReady = false
	m.stateMu.Unlock()
	if cmd == nil || cmd.Process == nil {
		return
	}
	gracefulStopProcess(cmd.Process, done)
}

// purgeStaleTunGatewayRoutesLocked deletes any stale /32 host route (such as an OpenVPN bypass route
// trapped on 198.51.100.1 from before utun99 excluded the VPN server IP) on macOS.
func (m *Manager) purgeStaleTunGatewayRoutesLocked() {
	if runtime.GOOS != "darwin" || !m.privileged || !netenv.IsPrivileged() {
		return
	}
	out, err := exec.Command("/usr/sbin/netstat", "-rn", "-f", "inet").Output()
	if err != nil {
		return
	}
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		dst := fields[0]
		gw := fields[1]
		flags := fields[2]
		if gw != "198.51.100.1" {
			continue
		}
		if !strings.Contains(flags, "H") || strings.Contains(dst, "/") {
			continue
		}
		ip := net.ParseIP(dst).To4()
		if ip == nil || (ip[0] == 198 && ip[1] == 51 && ip[2] == 100) {
			continue
		}
		if err := exec.Command("/sbin/route", "-n", "delete", "-host", ip.String(), "198.51.100.1").Run(); err != nil {
			_ = exec.Command("/sbin/route", "-n", "delete", "-net", ip.String(), "-netmask", "255.255.255.255", "198.51.100.1").Run()
		}
	}

	// Self-heal any stale synthetic TUN DNS server (198.51.100.*) left on a physical macOS service after an abrupt crash.
	// Run unconditionally once per daemon boot, and thereafter only when /etc/resolv.conf still mentions 198.51.100.*,
	// avoiding 9 redundant networksetup subprocess calls on every normal reload.
	needDNSSweep := !m.purgedStaleDNSOnce
	if !needDNSSweep {
		if resolvBytes, rErr := os.ReadFile("/etc/resolv.conf"); rErr == nil && strings.Contains(string(resolvBytes), "198.51.100.") {
			needDNSSweep = true
		}
	}
	if needDNSSweep {
		m.purgedStaleDNSOnce = true
		if listOut, lErr := exec.Command("/usr/sbin/networksetup", "-listallnetworkservices").Output(); lErr == nil {
			for _, rawSvc := range strings.Split(string(listOut), "\n") {
				svc := strings.TrimSpace(rawSvc)
				if svc == "" || strings.HasPrefix(svc, "*") || strings.HasPrefix(svc, "An asterisk") {
					continue
				}
				dnsOut, dErr := exec.Command("/usr/sbin/networksetup", "-getdnsservers", svc).Output()
				if dErr != nil {
					continue
				}
				text := strings.TrimSpace(string(dnsOut))
				if text == "" || strings.Contains(text, "There aren't any DNS Servers") || !strings.Contains(text, "198.51.100.") {
					continue
				}
				var keep []string
				for _, ln := range strings.Split(text, "\n") {
					ipStr := strings.TrimSpace(ln)
					if ipStr != "" && !strings.HasPrefix(ipStr, "198.51.100.") {
						keep = append(keep, ipStr)
					}
				}
				args := []string{"-setdnsservers", svc}
				if len(keep) == 0 {
					args = append(args, "Empty")
				} else {
					args = append(args, keep...)
				}
				_ = exec.Command("/usr/sbin/networksetup", args...).Run()
			}
		}
	}
}

type ProbeResult struct {
	Success   bool   `json:"success"`
	ExitIP    string `json:"exit_ip,omitempty"`
	Country   string `json:"country,omitempty"`
	Colo      string `json:"colo,omitempty"`
	LatencyMs int64  `json:"latency_ms,omitempty"`
	Error     string `json:"error,omitempty"`
	Hint      string `json:"hint,omitempty"`
}

// ProbeLocalPort verifies exit IP & latency through a running sing-box local mixed port.
func ProbeLocalPort(ctx context.Context, localPort int, hasTransit bool) ProbeResult {
	res := probeLocalPortTimeout(ctx, localPort, hasTransit, 7)
	if !res.Success && hasTransit && res.LatencyMs < 3000 && ctx.Err() == nil {
		// Right after a config reload, sing-box's urltest ("clash-auto") may still be finishing its ~800ms initial probe.
		select {
		case <-time.After(1 * time.Second):
			res = probeLocalPortTimeout(ctx, localPort, hasTransit, 7)
		case <-ctx.Done():
		}
	}
	return res
}

func probeLocalPortTimeout(ctx context.Context, localPort int, hasTransit bool, maxSec int) ProbeResult {
	if runtime.GOOS == "windows" {
		return probeLocalPortPureGo(ctx, localPort, hasTransit, maxSec)
	}
	if _, err := os.Stat("/usr/bin/curl"); err != nil {
		return probeLocalPortPureGo(ctx, localPort, hasTransit, maxSec)
	}
	start := time.Now()
	proxyArg := "http://127.0.0.1:" + strconv.Itoa(localPort)
	cctx, cancel := context.WithTimeout(ctx, time.Duration(maxSec+1)*time.Second)
	defer cancel()

	cmd := exec.CommandContext(cctx, "/usr/bin/curl", "-sS", "--max-time", strconv.Itoa(maxSec), "-x", proxyArg, "-w", "\n__MHIP_TIMING__=%{time_appconnect},%{time_starttransfer}", "https://www.cloudflare.com/cdn-cgi/trace")
	env := make([]string, 0, len(os.Environ()))
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		if !strings.Contains(strings.ToLower(k), "proxy") {
			env = append(env, kv)
		}
	}
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	elapsed := time.Since(start).Milliseconds()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if idx := strings.Index(msg, "__MHIP_TIMING__="); idx >= 0 {
			msg = strings.TrimSpace(msg[:idx])
		}
		if msg == "" {
			msg = err.Error()
		}
		hint := ""
		lower := strings.ToLower(msg)
		if strings.Contains(lower, "reset by peer") || strings.Contains(lower, "empty reply") || strings.Contains(lower, "timed out") || strings.Contains(lower, "eof") {
			if hasTransit {
				hint = "当前前置节点连接该家宽端口失败（部分中转线路会拦截非标端口）；可在「常规代理」中切换其他节点，或在节点「前置」中指定独立节点。"
			} else {
				hint = "直连该家宽节点超时或被防火墙重置；请先在「常规代理」导入订阅节点作为默认前置，或配置自定义前置。"
			}
		}
		return ProbeResult{
			Success:   false,
			LatencyMs: elapsed,
			Error:     msg,
			Hint:      hint,
		}
	}
	var ip, loc, colo string
	for _, line := range strings.Split(string(out), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		switch k {
		case "ip":
			ip = v
		case "loc":
			loc = v
		case "colo":
			colo = v
		case "__MHIP_TIMING__":
			if aStr, tStr, ok2 := strings.Cut(v, ","); ok2 {
				aSec, err1 := strconv.ParseFloat(strings.TrimSpace(aStr), 64)
				tSec, err2 := strconv.ParseFloat(strings.TrimSpace(tStr), 64)
				if err1 == nil && err2 == nil && aSec > 0 && tSec > aSec {
					unified := int64(math.Round((tSec - aSec) * 1000.0))
					if unified < 1 {
						unified = 1
					}
					elapsed = unified
				}
			}
		}
	}
	if ip == "" {
		return ProbeResult{
			Success:   false,
			LatencyMs: elapsed,
			Error:     "未解析到出口 IP",
		}
	}
	return ProbeResult{
		Success:   true,
		ExitIP:    ip,
		Country:   loc,
		Colo:      colo,
		LatencyMs: elapsed,
	}
}

func probeLocalPortPureGo(ctx context.Context, localPort int, hasTransit bool, maxSec int) ProbeResult {
	start := time.Now()
	proxyURL, err := url.Parse("http://127.0.0.1:" + strconv.Itoa(localPort))
	if err != nil {
		return ProbeResult{Success: false, Error: err.Error()}
	}
	tr := &http.Transport{
		Proxy:               http.ProxyURL(proxyURL),
		TLSHandshakeTimeout: time.Duration(maxSec) * time.Second,
		DisableKeepAlives:   true,
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{
		Transport: tr,
		Timeout:   time.Duration(maxSec) * time.Second,
	}

	var tlsDone time.Time
	var firstByte time.Time
	trace := &httptrace.ClientTrace{
		TLSHandshakeDone: func(_ tls.ConnectionState, tErr error) {
			if tErr == nil {
				tlsDone = time.Now()
			}
		},
		GotFirstResponseByte: func() {
			firstByte = time.Now()
		},
	}

	reqCtx := httptrace.WithClientTrace(ctx, trace)
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, "https://www.cloudflare.com/cdn-cgi/trace", nil)
	if err != nil {
		return ProbeResult{Success: false, Error: err.Error()}
	}
	req.Header.Set("User-Agent", "curl/8.7.1")

	resp, err := client.Do(req)
	elapsed := time.Since(start).Milliseconds()
	if err != nil {
		msg := err.Error()
		hint := ""
		lower := strings.ToLower(msg)
		if strings.Contains(lower, "reset") || strings.Contains(lower, "eof") || strings.Contains(lower, "timeout") || strings.Contains(lower, "deadline") {
			if hasTransit {
				hint = "当前前置节点连接该家宽端口失败（部分中转线路会拦截非标端口）；可在「常规代理」中切换其他节点，或在节点「前置」中指定独立节点。"
			} else {
				hint = "直连该家宽节点超时或被防火墙重置；请先在「常规代理」导入订阅节点作为默认前置，或配置自定义前置。"
			}
		}
		return ProbeResult{Success: false, LatencyMs: elapsed, Error: msg, Hint: hint}
	}
	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 16*1024))
	_ = resp.Body.Close()

	if !tlsDone.IsZero() && !firstByte.IsZero() && firstByte.After(tlsDone) {
		unified := firstByte.Sub(tlsDone).Milliseconds()
		if unified < 1 {
			unified = 1
		}
		elapsed = unified
	}

	var ip, loc, colo string
	for _, line := range strings.Split(string(bodyBytes), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		switch k {
		case "ip":
			ip = v
		case "loc":
			loc = v
		case "colo":
			colo = v
		}
	}
	if ip == "" {
		return ProbeResult{Success: false, LatencyMs: elapsed, Error: "未解析到出口 IP"}
	}
	return ProbeResult{
		Success:   true,
		ExitIP:    ip,
		Country:   loc,
		Colo:      colo,
		LatencyMs: elapsed,
	}
}

type TransitCandidate struct {
	Name   string `json:"name"`
	URI    string `json:"uri"`
	Direct bool   `json:"direct"` // true when direct overseas endpoint (not BGP/CDN port-restricted)
}

type AutoMatchResult struct {
	Success     bool        `json:"success"`
	CarrierName string      `json:"carrier_name,omitempty"`
	TransitURI  string      `json:"transit_uri,omitempty"`
	Probe       ProbeResult `json:"probe"`
	TestedCount int         `json:"tested_count"`
	Error       string      `json:"error,omitempty"`
}

// FallbackPhysicalInterface resolves a platform-appropriate physical interface name for temporary probe
// instances when physNIC was not supplied, avoiding macOS-only "en0" on Windows hosts.
func FallbackPhysicalInterface(physNIC string) string {
	if trimmed := strings.TrimSpace(physNIC); trimmed != "" {
		return trimmed
	}
	if runtime.GOOS == "windows" {
		if detected := strings.TrimSpace(netenv.Detect(21899, 21999, "").PhysicalInterface); detected != "" {
			if ifi, err := net.InterfaceByName(detected); err == nil && ifi != nil && (ifi.Flags&net.FlagUp) != 0 {
				return detected
			}
		}
		return ""
	}
	return "en0"
}

func buildProbeDirectNicOutbound(physNIC string) map[string]any {
	ob := map[string]any{
		"type": "direct",
		"tag":  "direct-nic",
	}
	if physNIC != "" {
		ob["bind_interface"] = physNIC
	}
	return ob
}

// AutoMatchTransit concurrently tests candidate standalone encrypted nodes over physNIC against the target
// residential proxy (e.g. 203.0.113.42:1080) and selects the fastest node that passes end-to-end verification.
func AutoMatchTransit(ctx context.Context, binPath, physNIC string, proxy model.ResidentialProxy, candidates []TransitCandidate) (AutoMatchResult, error) {
	if binPath == "" {
		return AutoMatchResult{}, errors.New("未找到代理内核可执行文件")
	}
	if len(candidates) == 0 {
		return AutoMatchResult{}, errors.New("未在本机 Clash 配置中发现可提取的独立节点，请手动粘贴一条 hy2:// / vless:// / trojan:// / ss:// 链接")
	}
	physNIC = FallbackPhysicalInterface(physNIC)

	type wiredCandidate struct {
		cand TransitCandidate
		port int
		tOb  map[string]any
		rOb  map[string]any
		inTag string
		rTag  string
	}

	seenEndpoint := map[string]bool{}
	var selected []wiredCandidate
	for idx, c := range candidates {
		if len(selected) >= 18 {
			break
		}
		u, err := url.Parse(c.URI)
		if err != nil {
			continue
		}
		epKey := strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host)
		if seenEndpoint[epKey] {
			continue
		}
		tTag := fmt.Sprintf("probe-t-%d", idx)
		rTag := fmt.Sprintf("probe-r-%d", idx)
		inTag := fmt.Sprintf("probe-in-%d", idx)
		tOb, err := model.BuildTransitOutbound(c.URI, tTag, physNIC)
		if err != nil || tOb == nil {
			continue
		}
		seenEndpoint[epKey] = true
		rOb := buildResidentialOutbound(proxy, rTag, physNIC, tTag)
		selected = append(selected, wiredCandidate{
			cand:  c,
			tOb:   tOb,
			rOb:   rOb,
			inTag: inTag,
			rTag:  rTag,
		})
	}
	if len(selected) == 0 {
		return AutoMatchResult{}, errors.New("没有可解析的独立前置节点")
	}

	// Reserve free loopback ports
	listeners := make([]net.Listener, 0, len(selected))
	for i := range selected {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			for _, l := range listeners {
				_ = l.Close()
			}
			return AutoMatchResult{}, fmt.Errorf("分配临时测速端口失败: %w", err)
		}
		selected[i].port = ln.Addr().(*net.TCPAddr).Port
		listeners = append(listeners, ln)
	}
	for _, l := range listeners {
		_ = l.Close()
	}

	inbounds := make([]map[string]any, 0, len(selected))
	outbounds := []map[string]any{
		buildProbeDirectNicOutbound(physNIC),
	}
	rules := make([]map[string]any, 0, len(selected))
	for _, w := range selected {
		inbounds = append(inbounds, map[string]any{
			"type":        "mixed",
			"tag":         w.inTag,
			"listen":      "127.0.0.1",
			"listen_port": w.port,
		})
		outbounds = append(outbounds, w.tOb, w.rOb)
		rules = append(rules, map[string]any{
			"inbound":  []string{w.inTag},
			"outbound": w.rTag,
		})
	}

	sbCfg := map[string]any{
		"log": map[string]any{"level": "error"},
		"dns": map[string]any{
			"servers": []map[string]any{
				buildDirectDNSServer(),
			},
			"final": "dns-direct",
		},
		"inbounds":  inbounds,
		"outbounds": outbounds,
		"route": map[string]any{
			"default_domain_resolver": "dns-direct",
			"rules":                   rules,
			"final":                   "direct-nic",
		},
	}

	tmpDir, err := os.MkdirTemp("", "myhomeip-autotest-*")
	if err != nil {
		return AutoMatchResult{}, err
	}
	defer os.RemoveAll(tmpDir)

	cfgFile := filepath.Join(tmpDir, "probe.json")
	raw, err := json.Marshal(sbCfg)
	if err != nil {
		return AutoMatchResult{}, err
	}
	if err := os.WriteFile(cfgFile, raw, 0o600); err != nil {
		return AutoMatchResult{}, err
	}

	proc := exec.CommandContext(ctx, binPath, "run", "-c", cfgFile)
	netenv.HideSubprocessWindow(proc)
	if err := proc.Start(); err != nil {
		return AutoMatchResult{}, fmt.Errorf("启动临时测速内核失败: %w", err)
	}
	defer func() {
		if proc.Process != nil {
			_ = proc.Process.Kill()
		}
		_ = proc.Wait()
	}()

	// Wait until first inbound port is ready (usually <80ms)
	waitDeadline := time.Now().Add(1200 * time.Millisecond)
	for time.Now().Before(waitDeadline) {
		c, dErr := net.DialTimeout("tcp4", "127.0.0.1:"+strconv.Itoa(selected[0].port), 80*time.Millisecond)
		if dErr == nil {
			_ = c.Close()
			break
		}
		time.Sleep(40 * time.Millisecond)
	}

	probeCtx, cancelProbe := context.WithTimeout(ctx, 6500*time.Millisecond)
	defer cancelProbe()

	type itemOut struct {
		cand TransitCandidate
		res  ProbeResult
	}
	resCh := make(chan itemOut, len(selected))
	sem := make(chan struct{}, 10)
	var wg sync.WaitGroup

	for _, w := range selected {
		wg.Add(1)
		go func(item wiredCandidate) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-probeCtx.Done():
				return
			}
			r := probeLocalPortTimeout(probeCtx, item.port, true, 5)
			resCh <- itemOut{cand: item.cand, res: r}
		}(w)
	}
	go func() {
		wg.Wait()
		close(resCh)
	}()

	var best *itemOut
	var graceTimer <-chan time.Time
	for {
		select {
		case got, ok := <-resCh:
			if !ok {
				goto DONE
			}
			if got.res.Success {
				cp := got
				if best == nil || cp.res.LatencyMs < best.res.LatencyMs {
					best = &cp
				}
				if graceTimer == nil {
					// Give other fast concurrent probes 400ms to finish so we pick the lowest latency,
					// then cut off dead/timed-out BGP nodes without waiting 5s.
					graceTimer = time.After(400 * time.Millisecond)
				}
			}
		case <-graceTimer:
			cancelProbe()
			goto DONE
		}
	}

DONE:
	if best != nil {
		return AutoMatchResult{
			Success:     true,
			CarrierName: best.cand.Name,
			TransitURI:  best.cand.URI,
			Probe:       best.res,
			TestedCount: len(selected),
		}, nil
	}
	return AutoMatchResult{
		Success:     false,
		TestedCount: len(selected),
		Error:       fmt.Sprintf("已并发实测 %d 个不重复前置节点均未跑通 %s:%d，请检查住宅代理地址/账号密码是否有效，或手动提供允许非标端口的独立节点", len(selected), proxy.Server, proxy.Port),
	}, nil
}

// TestClashNodes measures HTTP 204 latency against https://www.gstatic.com/generate_204
// concurrently across Clash nodes using a temporary sing-box kernel instance.
func TestClashNodes(ctx context.Context, binPath, physNIC string, nodes []model.ClashNode) (map[string]int64, error) {
	return TestClashNodesStream(ctx, binPath, physNIC, nodes, nil)
}

// TestClashNodesStream measures HTTP 204 latency concurrently and invokes onResult as each node completes.
func TestClashNodesStream(ctx context.Context, binPath, physNIC string, nodes []model.ClashNode, onResult func(nodeID string, latencyMs int64)) (map[string]int64, error) {
	if binPath == "" {
		return nil, errors.New("未找到代理内核可执行文件")
	}
	if len(nodes) == 0 {
		return map[string]int64{}, nil
	}
	physNIC = FallbackPhysicalInterface(physNIC)

	results := make(map[string]int64, len(nodes))
	const batchSize = 32
	for start := 0; start < len(nodes); start += batchSize {
		end := start + batchSize
		if end > len(nodes) {
			end = len(nodes)
		}
		batchRes, err := testClashNodeBatch(ctx, binPath, physNIC, nodes[start:end], onResult)
		if err != nil {
			return results, err
		}
		for k, v := range batchRes {
			results[k] = v
		}
	}
	return results, nil
}

func testClashNodeBatch(ctx context.Context, binPath, physNIC string, batch []model.ClashNode, onResult func(nodeID string, latencyMs int64)) (map[string]int64, error) {
	type wiredNode struct {
		node  model.ClashNode
		port  int
		inTag string
		obTag string
		ob    map[string]any
	}
	var wired []wiredNode
	for i, n := range batch {
		inTag := fmt.Sprintf("ct-in-%d", i)
		obTag := fmt.Sprintf("ct-out-%d", i)
		ob, err := model.BuildClashNodeOutbound(n, obTag, physNIC)
		if err != nil || ob == nil {
			if onResult != nil {
				onResult(n.ID, -1)
			}
			continue
		}
		wired = append(wired, wiredNode{node: n, inTag: inTag, obTag: obTag, ob: ob})
	}
	outMap := make(map[string]int64, len(batch))
	for _, n := range batch {
		outMap[n.ID] = -1
	}
	if len(wired) == 0 {
		return outMap, nil
	}

	listeners := make([]net.Listener, 0, len(wired))
	for i := range wired {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			for _, l := range listeners {
				_ = l.Close()
			}
			return outMap, err
		}
		wired[i].port = ln.Addr().(*net.TCPAddr).Port
		listeners = append(listeners, ln)
	}
	for _, l := range listeners {
		_ = l.Close()
	}

	inbounds := make([]map[string]any, 0, len(wired))
	outbounds := []map[string]any{
		buildProbeDirectNicOutbound(physNIC),
	}
	rules := make([]map[string]any, 0, len(wired))
	for _, w := range wired {
		inbounds = append(inbounds, map[string]any{
			"type":        "mixed",
			"tag":         w.inTag,
			"listen":      "127.0.0.1",
			"listen_port": w.port,
		})
		outbounds = append(outbounds, w.ob)
		rules = append(rules, map[string]any{
			"inbound":  []string{w.inTag},
			"outbound": w.obTag,
		})
	}

	sbCfg := map[string]any{
		"log": map[string]any{"level": "error"},
		"dns": map[string]any{
			"servers": []map[string]any{
				buildDirectDNSServer(),
			},
			"final": "dns-direct",
		},
		"inbounds":  inbounds,
		"outbounds": outbounds,
		"route": map[string]any{
			"default_domain_resolver": "dns-direct",
			"rules":                   rules,
			"final":                   "direct-nic",
		},
	}

	tmpDir, err := os.MkdirTemp("", "myhomeip-clashtest-*")
	if err != nil {
		return outMap, err
	}
	defer os.RemoveAll(tmpDir)

	cfgFile := filepath.Join(tmpDir, "probe.json")
	raw, err := json.Marshal(sbCfg)
	if err != nil {
		return outMap, err
	}
	if err := os.WriteFile(cfgFile, raw, 0o600); err != nil {
		return outMap, err
	}

	proc := exec.CommandContext(ctx, binPath, "run", "-c", cfgFile)
	netenv.HideSubprocessWindow(proc)
	if err := proc.Start(); err != nil {
		return outMap, fmt.Errorf("启动测速内核失败: %w", err)
	}
	defer func() {
		if proc.Process != nil {
			_ = proc.Process.Kill()
		}
		_ = proc.Wait()
	}()

	waitDeadline := time.Now().Add(1200 * time.Millisecond)
	for time.Now().Before(waitDeadline) {
		c, dErr := net.DialTimeout("tcp4", "127.0.0.1:"+strconv.Itoa(wired[0].port), 80*time.Millisecond)
		if dErr == nil {
			_ = c.Close()
			break
		}
		time.Sleep(40 * time.Millisecond)
	}

	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 10)
	for _, w := range wired {
		wg.Add(1)
		go func(item wiredNode) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			lat := ProbeClashNodeHTTPS(ctx, "127.0.0.1:"+strconv.Itoa(item.port), "", "")
			mu.Lock()
			outMap[item.node.ID] = lat
			mu.Unlock()
			if onResult != nil {
				onResult(item.node.ID, lat)
			}
		}(w)
	}
	wg.Wait()
	return outMap, nil
}

func probeClashHTTP204(ctx context.Context, localPort int) int64 {
	return ProbeUnifiedDelaySOCKS5(ctx, "127.0.0.1:"+strconv.Itoa(localPort), "", "")
}

// ProbeClashNodeHTTPS measures true 1-RTT warm HTTPS delay over a real TLS 1.2/1.3 tunnel to Cloudflare
// (https://cp.cloudflare.com/generate_204), rejecting "fake-alive" relay nodes that pass plain HTTP port 80
// but drop/reset TLS handshakes or international HTTPS streams.
func ProbeClashNodeHTTPS(ctx context.Context, socksAddr, username, password string) int64 {
	warmMs, _, ok := ProbeHTTPSDelaySOCKS5Target(ctx, socksAddr, username, password, "cp.cloudflare.com", 443, "/generate_204", nil)
	if !ok {
		return -1
	}
	return warmMs
}

// ProbeHTTPSDelaySOCKS5Target executes a 2-request Keep-Alive HTTPS unified-delay probe over SOCKS5 with a real
// TLS handshake and a strict 3.2s cold handshake+response ceiling. Returns (warmMs, coldMs, ok).
func ProbeHTTPSDelaySOCKS5Target(ctx context.Context, socksAddr, username, password, targetHost string, targetPort int, targetPath string, customTLS *tls.Config) (int64, int64, bool) {
	tStart := time.Now()
	dialer := net.Dialer{Timeout: 3200 * time.Millisecond}
	conn, err := dialer.DialContext(ctx, "tcp4", socksAddr)
	if err != nil {
		return -1, -1, false
	}
	defer conn.Close()

	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.SetDeadline(time.Now())
		case <-done:
		}
	}()

	const maxColdDeadline = 3200 * time.Millisecond
	_ = conn.SetDeadline(tStart.Add(maxColdDeadline))
	br := bufio.NewReaderSize(conn, 4096)

	// 1. SOCKS5 auth negotiation
	if username != "" {
		if len(username) > 255 || len(password) > 255 {
			return -1, -1, false
		}
		if _, err := conn.Write([]byte{0x05, 0x01, 0x02}); err != nil {
			return -1, -1, false
		}
		var methodRep [2]byte
		if _, err := io.ReadFull(br, methodRep[:]); err != nil || methodRep[0] != 0x05 || methodRep[1] != 0x02 {
			return -1, -1, false
		}
		authPkt := make([]byte, 0, 3+len(username)+len(password))
		authPkt = append(authPkt, 0x01, byte(len(username)))
		authPkt = append(authPkt, username...)
		authPkt = append(authPkt, byte(len(password)))
		authPkt = append(authPkt, password...)
		if _, err := conn.Write(authPkt); err != nil {
			return -1, -1, false
		}
		var authRep [2]byte
		if _, err := io.ReadFull(br, authRep[:]); err != nil || authRep[0] != 0x01 || authRep[1] != 0x00 {
			return -1, -1, false
		}
	} else {
		if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
			return -1, -1, false
		}
		var methodRep [2]byte
		if _, err := io.ReadFull(br, methodRep[:]); err != nil || methodRep[0] != 0x05 || methodRep[1] != 0x00 {
			return -1, -1, false
		}
	}

	// 2. SOCKS5 CONNECT to targetHost:targetPort
	reqPkt := make([]byte, 0, 7+len(targetHost))
	reqPkt = append(reqPkt, 0x05, 0x01, 0x00)
	if ip := net.ParseIP(targetHost); ip != nil && ip.To4() != nil {
		reqPkt = append(reqPkt, 0x01)
		reqPkt = append(reqPkt, ip.To4()...)
	} else {
		if len(targetHost) == 0 || len(targetHost) > 255 {
			return -1, -1, false
		}
		reqPkt = append(reqPkt, 0x03, byte(len(targetHost)))
		reqPkt = append(reqPkt, targetHost...)
	}
	reqPkt = append(reqPkt, byte(targetPort>>8), byte(targetPort&0xff))
	if _, err := conn.Write(reqPkt); err != nil {
		return -1, -1, false
	}

	var repHdr [4]byte
	if _, err := io.ReadFull(br, repHdr[:]); err != nil || repHdr[0] != 0x05 || repHdr[1] != 0x00 {
		return -1, -1, false
	}
	switch repHdr[3] {
	case 0x01:
		var skip [6]byte
		if _, err := io.ReadFull(br, skip[:]); err != nil {
			return -1, -1, false
		}
	case 0x04:
		var skip [18]byte
		if _, err := io.ReadFull(br, skip[:]); err != nil {
			return -1, -1, false
		}
	case 0x03:
		var dlen [1]byte
		if _, err := io.ReadFull(br, dlen[:]); err != nil {
			return -1, -1, false
		}
		skip := make([]byte, int(dlen[0])+2)
		if _, err := io.ReadFull(br, skip); err != nil {
			return -1, -1, false
		}
	default:
		return -1, -1, false
	}

	// 3. Real TLS 1.2/1.3 handshake over the proxied stream (preserve any buffered bytes in br)
	var tlsCfg *tls.Config
	if customTLS != nil {
		tlsCfg = customTLS.Clone()
		if tlsCfg.ServerName == "" {
			tlsCfg.ServerName = targetHost
		}
	} else {
		tlsCfg = &tls.Config{
			ServerName: targetHost,
			MinVersion: tls.VersionTLS12,
			NextProtos: []string{"http/1.1"},
		}
	}
	tlsConn := tls.Client(&bufferedConn{Conn: conn, r: br}, tlsCfg)
	hCtx, hCancel := context.WithDeadline(ctx, tStart.Add(maxColdDeadline))
	err = tlsConn.HandshakeContext(hCtx)
	hCancel()
	if err != nil {
		return -1, -1, false
	}

	hostHdr := targetHost
	if targetPort != 443 && targetPort != 80 {
		hostHdr = net.JoinHostPort(targetHost, strconv.Itoa(targetPort))
	}
	if targetPath == "" {
		targetPath = "/generate_204"
	}
	tlsBr := bufio.NewReaderSize(tlsConn, 4096)

	// 4. Request #1: Cold end-to-end HTTPS validation within strict cold ceiling
	req1Raw := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: curl/8.7.1\r\nConnection: keep-alive\r\n\r\n", targetPath, hostHdr)
	if _, err := io.WriteString(tlsConn, req1Raw); err != nil {
		return -1, -1, false
	}
	resp1, err := http.ReadResponse(tlsBr, &http.Request{Method: http.MethodGet})
	if err != nil {
		return -1, -1, false
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp1.Body, 64*1024))
	_ = resp1.Body.Close()
	coldMs := time.Since(tStart).Milliseconds()
	if coldMs < 1 {
		coldMs = 1
	}
	if (resp1.StatusCode != http.StatusNoContent && resp1.StatusCode != http.StatusOK) || coldMs > maxColdDeadline.Milliseconds() {
		return -1, coldMs, false
	}
	if resp1.Close {
		return fallbackColdEstimate(coldMs), coldMs, true
	}

	// 5. Request #2: True 1-RTT warm HTTPS round-trip over the established TLS session
	_ = conn.SetDeadline(time.Now().Add(2000 * time.Millisecond))
	req2Raw := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: curl/8.7.1\r\nConnection: close\r\n\r\n", targetPath, hostHdr)
	tWarm := time.Now()
	if _, err := io.WriteString(tlsConn, req2Raw); err != nil {
		return -1, coldMs, false
	}
	resp2, err := http.ReadResponse(tlsBr, &http.Request{Method: http.MethodGet})
	if err != nil {
		return -1, coldMs, false
	}
	warmMs := time.Since(tWarm).Milliseconds()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp2.Body, 64*1024))
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusNoContent && resp2.StatusCode != http.StatusOK {
		return -1, coldMs, false
	}
	if warmMs < 1 {
		warmMs = 1
	}
	return warmMs, coldMs, true
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (bc *bufferedConn) Read(p []byte) (int, error) {
	return bc.r.Read(p)
}

// ProbeUnifiedDelaySOCKS5 measures Mihomo-style unified-delay (1-RTT warm HTTP 204 round-trip)
// over a SOCKS5 endpoint to http://www.gstatic.com/generate_204.
// Request #1 absorbs DNS, TCP handshake, outer TLS/Reality/QUIC handshake, and exit TCP setup;
// Request #2 reuses the established stream to measure pure single-RTT proxy latency.
func ProbeUnifiedDelaySOCKS5(ctx context.Context, socksAddr, username, password string) int64 {
	return ProbeUnifiedDelaySOCKS5Target(ctx, socksAddr, username, password, "www.gstatic.com", 80, "/generate_204")
}

// ProbeUnifiedDelaySOCKS5Target executes the 2-request Keep-Alive unified-delay probe against a specific HTTP target.
func ProbeUnifiedDelaySOCKS5Target(ctx context.Context, socksAddr, username, password, targetHost string, targetPort int, targetPath string) int64 {
	dialer := net.Dialer{Timeout: 4200 * time.Millisecond}
	conn, err := dialer.DialContext(ctx, "tcp4", socksAddr)
	if err != nil {
		return -1
	}
	defer conn.Close()

	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.SetDeadline(time.Now())
		case <-done:
		}
	}()

	_ = conn.SetDeadline(time.Now().Add(4500 * time.Millisecond))
	br := bufio.NewReaderSize(conn, 4096)

	// 1. SOCKS5 method negotiation & optional RFC 1929 username/password auth
	if username != "" {
		if len(username) > 255 || len(password) > 255 {
			return -1
		}
		if _, err := conn.Write([]byte{0x05, 0x01, 0x02}); err != nil {
			return -1
		}
		var methodRep [2]byte
		if _, err := io.ReadFull(br, methodRep[:]); err != nil || methodRep[0] != 0x05 || methodRep[1] != 0x02 {
			return -1
		}
		authPkt := make([]byte, 0, 3+len(username)+len(password))
		authPkt = append(authPkt, 0x01, byte(len(username)))
		authPkt = append(authPkt, username...)
		authPkt = append(authPkt, byte(len(password)))
		authPkt = append(authPkt, password...)
		if _, err := conn.Write(authPkt); err != nil {
			return -1
		}
		var authRep [2]byte
		if _, err := io.ReadFull(br, authRep[:]); err != nil || authRep[0] != 0x01 || authRep[1] != 0x00 {
			return -1
		}
	} else {
		if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
			return -1
		}
		var methodRep [2]byte
		if _, err := io.ReadFull(br, methodRep[:]); err != nil || methodRep[0] != 0x05 || methodRep[1] != 0x00 {
			return -1
		}
	}

	// 2. SOCKS5 CONNECT to targetHost:targetPort
	reqPkt := make([]byte, 0, 7+len(targetHost))
	reqPkt = append(reqPkt, 0x05, 0x01, 0x00)
	if ip := net.ParseIP(targetHost); ip != nil && ip.To4() != nil {
		reqPkt = append(reqPkt, 0x01)
		reqPkt = append(reqPkt, ip.To4()...)
	} else {
		if len(targetHost) == 0 || len(targetHost) > 255 {
			return -1
		}
		reqPkt = append(reqPkt, 0x03, byte(len(targetHost)))
		reqPkt = append(reqPkt, targetHost...)
	}
	reqPkt = append(reqPkt, byte(targetPort>>8), byte(targetPort&0xff))
	if _, err := conn.Write(reqPkt); err != nil {
		return -1
	}

	var repHdr [4]byte
	if _, err := io.ReadFull(br, repHdr[:]); err != nil || repHdr[0] != 0x05 || repHdr[1] != 0x00 {
		return -1
	}
	switch repHdr[3] {
	case 0x01:
		var skip [6]byte
		if _, err := io.ReadFull(br, skip[:]); err != nil {
			return -1
		}
	case 0x04:
		var skip [18]byte
		if _, err := io.ReadFull(br, skip[:]); err != nil {
			return -1
		}
	case 0x03:
		var dlen [1]byte
		if _, err := io.ReadFull(br, dlen[:]); err != nil {
			return -1
		}
		skip := make([]byte, int(dlen[0])+2)
		if _, err := io.ReadFull(br, skip); err != nil {
			return -1
		}
	default:
		return -1
	}

	hostHdr := targetHost
	if targetPort != 80 {
		hostHdr = net.JoinHostPort(targetHost, strconv.Itoa(targetPort))
	}
	if targetPath == "" {
		targetPath = "/generate_204"
	}

	// 3. Request #1: Warm-up request (completes lazy VLESS/Reality/Trojan/HY2 handshake + remote TCP connect)
	req1Raw := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: curl/8.7.1\r\nConnection: keep-alive\r\n\r\n", targetPath, hostHdr)
	tCold := time.Now()
	if _, err := io.WriteString(conn, req1Raw); err != nil {
		return -1
	}
	resp1, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		return -1
	}
	_, _ = io.Copy(io.Discard, resp1.Body)
	_ = resp1.Body.Close()
	coldMs := time.Since(tCold).Milliseconds()
	if resp1.StatusCode != http.StatusNoContent && resp1.StatusCode != http.StatusOK {
		return -1
	}

	// 4. Request #2: True unified-delay 1-RTT measurement over the warm tunnel
	_ = conn.SetDeadline(time.Now().Add(2500 * time.Millisecond))
	req2Raw := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: curl/8.7.1\r\nConnection: close\r\n\r\n", targetPath, hostHdr)
	tWarm := time.Now()
	if _, err := io.WriteString(conn, req2Raw); err != nil {
		return fallbackColdEstimate(coldMs)
	}
	resp2, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		if ctx.Err() != nil {
			return -1
		}
		return fallbackColdEstimate(coldMs)
	}
	warmMs := time.Since(tWarm).Milliseconds()
	_, _ = io.Copy(io.Discard, resp2.Body)
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusNoContent && resp2.StatusCode != http.StatusOK {
		return -1
	}
	if warmMs < 1 {
		warmMs = 1
	}
	return warmMs
}

func fallbackColdEstimate(coldMs int64) int64 {
	est := coldMs / 3
	if est < 1 {
		est = 1
	}
	return est
}

func (m *Manager) clashAPIRequest(ctx context.Context, method, path string, body any) (int, []byte, error) {
	m.stateMu.RLock()
	port := m.clashAPIPort
	secret := m.clashAPISecret
	m.stateMu.RUnlock()
	return m.clashAPIRequestWithPortSecret(ctx, port, secret, method, path, body)
}

func (m *Manager) clashAPIRequestWithPortSecret(ctx context.Context, port int, secret, method, path string, body any) (int, []byte, error) {
	if port <= 0 {
		return 0, nil, errors.New("clash_api disabled")
	}
	var rBody io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		rBody = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, fmt.Sprintf("http://127.0.0.1:%d%s", port, path), rBody)
	if err != nil {
		return 0, nil, err
	}
	if secret != "" {
		req.Header.Set("Authorization", "Bearer "+secret)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	client := m.clashHTTPClient
	if client == nil {
		client = &http.Client{Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}, Timeout: 3 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, data, nil
}

func resolveClashSelectorTarget(selectedID, autoNodeID string, nodes []model.ClashNode) string {
	if selectedID != "" && selectedID != model.ClashAutoNodeID {
		for _, n := range nodes {
			if n.ID == selectedID {
				return clashNodeTag(n.ID)
			}
		}
	}
	if autoNodeID != "" {
		for _, n := range nodes {
			if n.ID == autoNodeID {
				return clashNodeTag(n.ID)
			}
		}
	}
	return "clash-auto"
}

// SyncClashSelection hot-switches the `clash-select` selector via clash_api without restarting sing-box.
func (m *Manager) SyncClashSelection(selectedID, autoNodeID string, nodes []model.ClashNode) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	ok := m.syncClashSelectionLocked(selectedID, autoNodeID, nodes)
	if ok {
		m.lastSelectID = selectedID
	}
	return ok
}

func (m *Manager) syncClashSelectionLocked(selectedID, autoNodeID string, nodes []model.ClashNode) bool {
	m.stateMu.RLock()
	apiPort := m.clashAPIPort
	apiSecret := m.clashAPISecret
	alive := m.cmd != nil && m.cmd.Process != nil
	m.stateMu.RUnlock()
	if apiPort <= 0 || !alive {
		return false
	}
	genTarget := resolveClashSelectorTarget(selectedID, autoNodeID, nodes)

	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	b, _ := json.Marshal(map[string]string{"name": genTarget})
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, fmt.Sprintf("http://127.0.0.1:%d/proxies/clash-select", apiPort), bytes.NewReader(b))
	if err != nil {
		return false
	}
	if apiSecret != "" {
		req.Header.Set("Authorization", "Bearer "+apiSecret)
	}
	req.Header.Set("Content-Type", "application/json")
	tr := &http.Transport{Proxy: nil, DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	resp, err := (&http.Client{Transport: tr, Timeout: 1 * time.Second}).Do(req)
	if err != nil {
		return false
	}
	_ = resp.Body.Close()
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		m.lastClashTarget = genTarget
		return true
	}
	return false
}

// SyncResidentialTransits hot-switches each auto-mode residential proxy's `res-transit-<id>` selector via clash_api.
func (m *Manager) SyncResidentialTransits(proxies []model.ResidentialProxy, nodes []model.ClashNode) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.syncResidentialTransitsLocked(proxies, nodes)
}

// SyncSeriesFailovers hot-switches each residential template's `out-ser-<id>` selector between primary, backup,
// and (only when FailMode == "fallback_proxy") clash-select based on live proxy health without restarting sing-box.
func (m *Manager) SyncSeriesFailovers(series []model.Series, proxies []model.ResidentialProxy, unhealthy map[string]bool, hasClashNodes bool) {
	m.stateMu.RLock()
	apiPort := m.clashAPIPort
	apiSec := m.clashAPISecret
	running := m.isCmdAliveStateLocked() && m.apiReady
	m.stateMu.RUnlock()
	if apiPort <= 0 || !running || len(series) == 0 {
		return
	}

	proxyByID := make(map[string]model.ResidentialProxy, len(proxies))
	for _, p := range proxies {
		proxyByID[p.ID] = p
	}
	tr := &http.Transport{Proxy: nil, DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 1200 * time.Millisecond}

	for _, ser := range series {
		if !ser.Enabled {
			continue
		}
		pPrimary, okPrimary := proxyByID[ser.ProxyID]
		var pBackup model.ResidentialProxy
		okBackup := false
		if ser.BackupProxyID != "" && ser.BackupProxyID != ser.ProxyID {
			pBackup, okBackup = proxyByID[ser.BackupProxyID]
		}
		if !okPrimary && !okBackup {
			continue
		}
		effFail := model.EffectiveSeriesFailMode(ser.FailMode)
		if !okBackup && !(effFail == model.SeriesFailModeFallbackProxy && hasClashNodes) {
			continue
		}
		primaryBad := !okPrimary || unhealthy[pPrimary.ID] || pPrimary.LastError != ""
		backupBad := !okBackup || unhealthy[pBackup.ID] || pBackup.LastError != ""

		var targetTag string
		switch {
		case okPrimary && !primaryBad:
			targetTag = "out-" + pPrimary.ID
		case okBackup && !backupBad:
			targetTag = "out-" + pBackup.ID
		case effFail == model.SeriesFailModeFallbackProxy && hasClashNodes:
			targetTag = "clash-select"
		case okPrimary:
			targetTag = "out-" + pPrimary.ID
		default:
			targetTag = "out-" + pBackup.ID
		}

		body, _ := json.Marshal(map[string]string{"name": targetTag})
		ctx, cancel := context.WithTimeout(context.Background(), 1200*time.Millisecond)
		req, err := http.NewRequestWithContext(ctx, http.MethodPut, fmt.Sprintf("http://127.0.0.1:%d/proxies/out-ser-%s", apiPort, ser.ID), bytes.NewReader(body))
		if err == nil {
			if apiSec != "" {
				req.Header.Set("Authorization", "Bearer "+apiSec)
			}
			req.Header.Set("Content-Type", "application/json")
			if resp, dErr := client.Do(req); dErr == nil {
				_ = resp.Body.Close()
			}
		}
		cancel()
	}
}

func (m *Manager) syncResidentialTransitsLocked(proxies []model.ResidentialProxy, nodes []model.ClashNode) {
	if m.clashAPIPort <= 0 || m.cmd == nil || m.cmd.Process == nil || len(nodes) == 0 {
		return
	}
	if m.lastResTransits == nil {
		m.lastResTransits = map[string]string{}
	}
	validNodeTag := make(map[string]string, len(nodes))
	for _, n := range nodes {
		validNodeTag[n.ID] = clashNodeTag(n.ID)
	}
	for _, p := range proxies {
		if model.EffectiveTransitMode(p) != model.TransitModeAuto {
			delete(m.lastResTransits, p.ID)
			continue
		}
		targetTag := PickInitialResidentialTransitTag(p, nodes, validNodeTag)
		if m.lastResTransits[p.ID] == targetTag {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
		b, _ := json.Marshal(map[string]string{"name": targetTag})
		req, err := http.NewRequestWithContext(
			ctx,
			http.MethodPut,
			fmt.Sprintf("http://127.0.0.1:%d/proxies/%s", m.clashAPIPort, "res-transit-"+p.ID),
			bytes.NewReader(b),
		)
		if err == nil {
			if m.clashAPISecret != "" {
				req.Header.Set("Authorization", "Bearer "+m.clashAPISecret)
			}
			req.Header.Set("Content-Type", "application/json")
			tr := &http.Transport{Proxy: nil, DisableKeepAlives: true}
			if resp, doErr := (&http.Client{Transport: tr, Timeout: 1 * time.Second}).Do(req); doErr == nil {
				_ = resp.Body.Close()
				if resp.StatusCode >= 200 && resp.StatusCode < 300 {
					m.lastResTransits[p.ID] = targetTag
				}
			}
			tr.CloseIdleConnections()
		}
		cancel()
	}
}

type OptimalTransitDecision struct {
	Success       bool
	WinnerNode    model.ClashNode
	WinnerLatency int64
	Switched      bool
	TestedCount   int
	Probe         ProbeResult
	Error         string
}

// ShouldKeepIncumbentTransit applies anti-flap hysteresis: keep the incumbent transit node if it is healthy
// unless the new candidate beats it by BOTH >= 35ms AND >= 15%.
func ShouldKeepIncumbentTransit(incumbentID string, incumbentLat int64, bestID string, bestLat int64) bool {
	if incumbentID == "" || incumbentLat <= 0 || bestLat <= 0 {
		return false
	}
	if incumbentID == bestID {
		return true
	}
	diff := incumbentLat - bestLat
	if diff < 35 {
		return true
	}
	return float64(diff)/float64(incumbentLat) < 0.15
}

func clashNodeMatchesCountry(nodeName, countryCode string) bool {
	cc := strings.ToUpper(strings.TrimSpace(countryCode))
	if cc == "" {
		return false
	}
	ln := strings.ToLower(nodeName)
	keywordsByCC := map[string][]string{
		"US": {"美国", "洛杉矶", "圣何塞", "西雅图", "硅谷", "纽约", "达拉斯", "芝加哥", "us", "usa", "🇺🇸"},
		"JP": {"日本", "东京", "大阪", "jp", "japan", "🇯🇵"},
		"SG": {"新加坡", "狮城", "sg", "singapore", "🇸🇬"},
		"HK": {"香港", "hk", "hongkong", "🇭🇰"},
		"TW": {"台湾", "台北", "tw", "taiwan", "🇹🇼"},
		"GB": {"英国", "伦敦", "uk", "gb", "🇬🇧"},
		"KR": {"韩国", "首尔", "kr", "korea", "🇰🇷"},
		"DE": {"德国", "法兰克福", "de", "germany", "🇩🇪"},
	}
	for _, kw := range keywordsByCC[cc] {
		if strings.Contains(ln, kw) {
			return true
		}
	}
	return false
}

// SelectTransitProbeCandidates deduplicates Clash nodes by `(protocol, server, port)` and ranks the best
// representative gateways (always including any active incumbent node) up to maxCount.
func SelectTransitProbeCandidates(proxy model.ResidentialProxy, nodes []model.ClashNode, maxCount int) []model.ClashNode {
	if maxCount <= 0 {
		maxCount = 16
	}
	type bucket struct {
		node  model.ClashNode
		score int
	}
	byEndpoint := map[string]bucket{}
	var orderKeys []string

	scoreNode := func(n model.ClashNode) int {
		s := 0
		if proxy.AutoTransitNodeID != "" && n.ID == proxy.AutoTransitNodeID {
			s += 10000
		}
		lnLower := strings.ToLower(n.Name)
		if strings.Contains(lnLower, "bgp") || strings.Contains(lnLower, "中转") {
			// Domestic BGP/relay entrances often block non-standard residential proxy ports (e.g. :10800)
			s -= 280
		}
		ls := strings.ToLower(n.Server)
		if net.ParseIP(n.Server) != nil {
			// Direct overseas server IPs rarely block non-standard residential ports (e.g. :10800)
			s += 350
		} else if !strings.Contains(ls, "mirror.") && !strings.Contains(ls, "relay") {
			s += 180
		}
		if clashNodeMatchesCountry(n.Name, proxy.LastCountry) {
			s += 260
		}
		if strings.EqualFold(n.Protocol, "hysteria2") || strings.EqualFold(n.Protocol, "tuic") || strings.EqualFold(n.Protocol, "anytls") {
			s += 60
		}
		if n.LatencyMs > 0 {
			bonus := 160 - int(n.LatencyMs/10)
			if bonus < 15 {
				bonus = 15
			}
			s += bonus
		} else if n.LatencyMs < 0 {
			s -= 600
		}
		return s
	}

	for _, n := range nodes {
		if n.Server == "" || n.Port <= 0 {
			continue
		}
		ln := strings.ToLower(n.Name)
		if strings.Contains(ln, "剩余流量") || strings.Contains(ln, "套餐到期") || strings.Contains(ln, "距离下次") || strings.Contains(ln, "官网") {
			continue
		}
		key := fmt.Sprintf("%s|%s|%d", strings.ToLower(n.Protocol), strings.ToLower(n.Server), n.Port)
		sc := scoreNode(n)
		existing, exists := byEndpoint[key]
		if !exists {
			orderKeys = append(orderKeys, key)
			byEndpoint[key] = bucket{node: n, score: sc}
		} else if sc > existing.score {
			byEndpoint[key] = bucket{node: n, score: sc}
		}
	}

	list := make([]bucket, 0, len(orderKeys))
	for _, k := range orderKeys {
		list = append(list, byEndpoint[k])
	}
	sort.SliceStable(list, func(i, j int) bool {
		return list[i].score > list[j].score
	})
	if len(list) > maxCount {
		list = list[:maxCount]
	}
	out := make([]model.ClashNode, len(list))
	for i := range list {
		out[i] = list[i].node
	}
	return out
}

// PickInitialResidentialTransitTag selects the initial sing-box outbound tag for a residential proxy in TransitModeAuto.
// Prefers an existing validated AutoTransitNodeID; otherwise picks the highest-ranked non-BGP direct candidate
// instead of blindly defaulting to "clash-select" (which often selects domestic BGP entrances that block non-443 ports).
func PickInitialResidentialTransitTag(proxy model.ResidentialProxy, nodes []model.ClashNode, tagByID map[string]string) string {
	if proxy.AutoTransitNodeID != "" {
		if cTag, ok := tagByID[proxy.AutoTransitNodeID]; ok && cTag != "" {
			return cTag
		}
	}
	pNoIncumbent := proxy
	pNoIncumbent.AutoTransitNodeID = ""
	if cands := SelectTransitProbeCandidates(pNoIncumbent, nodes, 1); len(cands) > 0 {
		if cTag, ok := tagByID[cands[0].ID]; ok && cTag != "" {
			return cTag
		}
	}
	return "clash-select"
}

// pickStableResidentialSelectorDefault computes a deterministic initial selector default that depends ONLY on
// static subscription node attributes (protocol, server, port, name) and never on runtime-probed fields
// (AutoTransitNodeID, LastCountry, or LatencyMs), preventing background patrols or delay tests from altering
// sing-box-runtime.json's hash and restarting WinTun while clash_api hot-switches the live target.
func pickStableResidentialSelectorDefault(proxy model.ResidentialProxy, nodes []model.ClashNode, tagByID map[string]string) string {
	pClean := proxy
	pClean.AutoTransitNodeID = ""
	pClean.LastCountry = ""
	cleanNodes := make([]model.ClashNode, len(nodes))
	for i := range nodes {
		cleanNodes[i] = nodes[i]
		cleanNodes[i].LatencyMs = 0
	}
	if cands := SelectTransitProbeCandidates(pClean, cleanNodes, 1); len(cands) > 0 {
		if cTag, ok := tagByID[cands[0].ID]; ok && cTag != "" {
			return cTag
		}
	}
	return "clash-select"
}

// OutboundErrorEvent represents a real upstream connection/handshake error parsed from sing-box runtime logs.
type OutboundErrorEvent struct {
	OutboundTag string
	Summary     string
	RawReason   string
}

func stripANSI(s string) string {
	if strings.IndexByte(s, 0x1b) < 0 {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == 0x1b && i+1 < len(s) && s[i+1] == '[' {
			j := i + 2
			for j < len(s) && ((s[j] >= '0' && s[j] <= '?') || (s[j] >= ' ' && s[j] <= '/')) {
				j++
			}
			if j < len(s) && s[j] >= '@' && s[j] <= '~' {
				i = j
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// ParseSingBoxOutboundErrorLine extracts actionable upstream proxy failures from a sing-box log line,
// ignoring benign client-side cancellations and direct domestic domain timeouts.
func ParseSingBoxOutboundErrorLine(line string) (OutboundErrorEvent, bool) {
	line = stripANSI(line)
	if !strings.Contains(line, "ERROR ") {
		return OutboundErrorEvent{}, false
	}
	if strings.Contains(line, "inbound/in-delay-probe") {
		// Ignore background latency sweep failures against non-traffic nodes so speed tests never trigger false failovers.
		return OutboundErrorEvent{}, false
	}
	const marker = "using outbound/"
	mIdx := strings.Index(line, marker)
	if mIdx < 0 {
		return OutboundErrorEvent{}, false
	}
	rest := line[mIdx+len(marker):]
	openIdx := strings.IndexByte(rest, '[')
	closeIdx := strings.Index(rest, "]: ")
	if openIdx < 0 || closeIdx <= openIdx+1 {
		return OutboundErrorEvent{}, false
	}
	tag := strings.TrimSpace(rest[openIdx+1 : closeIdx])
	reason := strings.TrimSpace(rest[closeIdx+3:])
	if tag == "" || reason == "" {
		return OutboundErrorEvent{}, false
	}
	if tag == "direct-nic" || strings.HasPrefix(tag, "direct-") || strings.HasPrefix(tag, "dns-") {
		return OutboundErrorEvent{}, false
	}
	lr := strings.ToLower(reason)
	if strings.Contains(lr, "application error 0x0") ||
		strings.Contains(lr, "context canceled") ||
		strings.Contains(lr, "use of closed network connection") ||
		strings.Contains(lr, "broken pipe") ||
		strings.Contains(lr, "operation was canceled") {
		return OutboundErrorEvent{}, false
	}

	summary := "上游代理连接失败"
	switch {
	case strings.Contains(lr, "reset by peer") || strings.Contains(lr, "eof") || strings.Contains(lr, "forcibly closed") || strings.Contains(reason, "强迫关闭") || strings.Contains(reason, "连接被重置"):
		summary = "连接被重置或前置拦截了目标端口"
	case strings.Contains(lr, "407") || strings.Contains(lr, "auth") || strings.Contains(lr, "username") || strings.Contains(lr, "password"):
		summary = "代理认证失败或账号已失效"
	case strings.Contains(lr, "unexpected http response status") || strings.Contains(lr, "status: 502") || strings.Contains(lr, "status: 503") || strings.Contains(lr, "status: 504"):
		summary = "节点网关返回 HTTP 502/503 异常，当前节点不可用"
	case strings.Contains(lr, "websocket handshake failed") || strings.Contains(lr, "handshake failed"):
		summary = "节点协议握手失败，当前节点不可用"
	case strings.Contains(lr, "refused") || strings.Contains(reason, "拒绝"):
		summary = "目标代理服务器拒绝连接"
	case strings.Contains(lr, "no such host") || strings.Contains(lr, "lookup "):
		summary = "代理服务器域名解析失败"
	case strings.Contains(lr, "timeout") || strings.Contains(lr, "timed out") || strings.Contains(lr, "deadline exceeded") || strings.Contains(lr, "deadline has elapsed") || strings.Contains(reason, "超时"):
		summary = "连接代理服务器超时"
	}
	return OutboundErrorEvent{
		OutboundTag: tag,
		Summary:     summary,
		RawReason:   reason,
	}, true
}

// PollOutboundErrors incrementally reads newly appended lines from sing-box.log and returns actionable outbound failures.
func (m *Manager) PollOutboundErrors() []OutboundErrorEvent {
	m.logMu.Lock()
	defer m.logMu.Unlock()

	if m.logPath == "" {
		return nil
	}
	f, err := os.Open(m.logPath)
	if err != nil {
		return nil
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		return nil
	}
	size := st.Size()
	if size < m.logReadOffset {
		m.logReadOffset = 0
	}
	if size == m.logReadOffset {
		return nil
	}
	const maxChunk = 64 * 1024
	if size-m.logReadOffset > maxChunk {
		m.logReadOffset = size - maxChunk
	}
	if _, err := f.Seek(m.logReadOffset, io.SeekStart); err != nil {
		return nil
	}
	buf, err := io.ReadAll(io.LimitReader(f, maxChunk))
	if err != nil || len(buf) == 0 {
		return nil
	}
	lastNL := bytes.LastIndexByte(buf, '\n')
	if lastNL < 0 {
		return nil
	}
	m.logReadOffset += int64(lastNL + 1)
	chunk := string(buf[:lastNL])

	var events []OutboundErrorEvent
	for _, ln := range strings.Split(chunk, "\n") {
		if ev, ok := ParseSingBoxOutboundErrorLine(ln); ok {
			events = append(events, ev)
		}
	}
	return events
}

// EvaluateOptimalClashTransit measures true 2-hop RTT (`Local -> Clash Candidate -> Residential Proxy -> HTTP 204`)
// with bounded concurrency (max 4 concurrent residential connections) and anti-flap hysteresis.
func EvaluateOptimalClashTransit(ctx context.Context, binPath, physNIC string, proxy model.ResidentialProxy, nodes []model.ClashNode) (OptimalTransitDecision, error) {
	if binPath == "" {
		return OptimalTransitDecision{}, errors.New("未找到代理内核可执行文件")
	}
	physNIC = FallbackPhysicalInterface(physNIC)
	candidates := SelectTransitProbeCandidates(proxy, nodes, 20)
	if len(candidates) == 0 {
		return OptimalTransitDecision{}, errors.New("当前订阅没有可用于优选的节点")
	}

	type wiredItem struct {
		node  model.ClashNode
		port  int
		inTag string
		tTag  string
		rTag  string
		tOb   map[string]any
		rOb   map[string]any
	}
	var wired []wiredItem
	for i, cn := range candidates {
		inTag := fmt.Sprintf("opt-in-%d", i)
		tTag := fmt.Sprintf("opt-t-%d", i)
		rTag := fmt.Sprintf("opt-r-%d", i)
		tOb, err := model.BuildClashNodeOutbound(cn, tTag, physNIC)
		if err != nil || tOb == nil {
			continue
		}
		rOb := buildResidentialOutbound(proxy, rTag, physNIC, tTag)
		wired = append(wired, wiredItem{
			node:  cn,
			inTag: inTag,
			tTag:  tTag,
			rTag:  rTag,
			tOb:   tOb,
			rOb:   rOb,
		})
	}
	if len(wired) == 0 {
		return OptimalTransitDecision{}, errors.New("候选前置节点配置无法解析")
	}

	listeners := make([]net.Listener, 0, len(wired))
	for i := range wired {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			for _, l := range listeners {
				_ = l.Close()
			}
			return OptimalTransitDecision{}, err
		}
		wired[i].port = ln.Addr().(*net.TCPAddr).Port
		listeners = append(listeners, ln)
	}
	for _, l := range listeners {
		_ = l.Close()
	}

	inbounds := make([]map[string]any, 0, len(wired))
	outbounds := []map[string]any{
		buildProbeDirectNicOutbound(physNIC),
	}
	rules := make([]map[string]any, 0, len(wired))
	for _, w := range wired {
		inbounds = append(inbounds, map[string]any{
			"type":        "mixed",
			"tag":         w.inTag,
			"listen":      "127.0.0.1",
			"listen_port": w.port,
		})
		outbounds = append(outbounds, w.tOb, w.rOb)
		rules = append(rules, map[string]any{
			"inbound":  []string{w.inTag},
			"outbound": w.rTag,
		})
	}

	sbCfg := map[string]any{
		"log": map[string]any{"level": "error"},
		"dns": map[string]any{
			"servers": []map[string]any{
				buildDirectDNSServer(),
			},
			"final": "dns-direct",
		},
		"inbounds":  inbounds,
		"outbounds": outbounds,
		"route": map[string]any{
			"default_domain_resolver": "dns-direct",
			"rules":                   rules,
			"final":                   "direct-nic",
		},
	}

	tmpDir, err := os.MkdirTemp("", "myhomeip-opttransit-*")
	if err != nil {
		return OptimalTransitDecision{}, err
	}
	defer os.RemoveAll(tmpDir)

	cfgFile := filepath.Join(tmpDir, "opt.json")
	raw, err := json.Marshal(sbCfg)
	if err != nil {
		return OptimalTransitDecision{}, err
	}
	if err := os.WriteFile(cfgFile, raw, 0o600); err != nil {
		return OptimalTransitDecision{}, err
	}

	proc := exec.CommandContext(ctx, binPath, "run", "-c", cfgFile)
	netenv.HideSubprocessWindow(proc)
	if err := proc.Start(); err != nil {
		return OptimalTransitDecision{}, fmt.Errorf("启动优选测速内核失败: %w", err)
	}
	defer func() {
		if proc.Process != nil {
			_ = proc.Process.Kill()
		}
		_ = proc.Wait()
	}()

	waitDeadline := time.Now().Add(3500 * time.Millisecond)
	lastPort := strconv.Itoa(wired[len(wired)-1].port)
	firstPort := strconv.Itoa(wired[0].port)
	for time.Now().Before(waitDeadline) {
		cFirst, errFirst := net.DialTimeout("tcp4", "127.0.0.1:"+firstPort, 80*time.Millisecond)
		if errFirst == nil {
			_ = cFirst.Close()
			if lastPort == firstPort {
				break
			}
			if cLast, errLast := net.DialTimeout("tcp4", "127.0.0.1:"+lastPort, 80*time.Millisecond); errLast == nil {
				_ = cLast.Close()
				break
			}
		}
		time.Sleep(45 * time.Millisecond)
	}

	type sample struct {
		item wiredItem
		lat  int64
	}
	samples := make([]sample, len(wired))
	sem := make(chan struct{}, 4) // Gentle bounded concurrency (max 4 simultaneous connections on residential router)
	var wg sync.WaitGroup
	for idx, w := range wired {
		wg.Add(1)
		go func(i int, item wiredItem) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				samples[i] = sample{item: item, lat: -1}
				return
			}
			pCtx, cancel := context.WithTimeout(ctx, 4500*time.Millisecond)
			lat := probeClashHTTP204(pCtx, item.port)
			cancel()
			samples[i] = sample{item: item, lat: lat}
		}(idx, w)
	}
	wg.Wait()

	var best *sample
	var incumbentSample *sample
	for i := range samples {
		s := &samples[i]
		if proxy.AutoTransitNodeID != "" && s.item.node.ID == proxy.AutoTransitNodeID {
			incumbentSample = s
		}
		if s.lat > 0 && (best == nil || s.lat < best.lat) {
			best = s
		}
	}

	if best == nil {
		return OptimalTransitDecision{
			Success:     false,
			TestedCount: len(wired),
			Error:       fmt.Sprintf("已检测 %d 个候选网关，暂未找到可连通 %s:%d 的前置节点", len(wired), proxy.Server, proxy.Port),
		}, nil
	}

	chosen := best
	switched := true
	if incumbentSample != nil && ShouldKeepIncumbentTransit(proxy.AutoTransitNodeID, incumbentSample.lat, best.item.node.ID, best.lat) {
		chosen = incumbentSample
		switched = false
	} else if proxy.AutoTransitNodeID == best.item.node.ID {
		switched = false
	}

	var extraProbe ProbeResult
	if proxy.LastCountry == "" || proxy.LastExitIP == "" {
		tCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		extraProbe = probeLocalPortTimeout(tCtx, chosen.item.port, true, 4)
		cancel()
	}

	return OptimalTransitDecision{
		Success:       true,
		WinnerNode:    chosen.item.node,
		WinnerLatency: chosen.lat,
		Switched:      switched,
		TestedCount:   len(wired),
		Probe:         extraProbe,
	}, nil
}

// ShouldSeverOnClashSwitch reports whether a kernel connection's outbound chain traverses
// the general Clash selector ("clash-select" / "clash-auto") or a specific failed Clash node ID,
// sparing direct traffic, corporate VPN tunnels, and residential proxies on independent transits.
func ShouldSeverOnClashSwitch(chains []string, failedNodeID string) bool {
	failedTag := ""
	if trimmed := strings.TrimSpace(failedNodeID); trimmed != "" {
		failedTag = clashNodeTag(trimmed)
	}
	for _, ch := range chains {
		if ch == "clash-select" || ch == "clash-auto" {
			return true
		}
		if failedTag != "" && ch == failedTag {
			return true
		}
	}
	return false
}

// CloseClashSelectorConnections selectively closes active connections traversing `clash-select` / `clash-auto`
// (or a specific failed Clash node) without interrupting independent residential long connections, direct downloads, or VPN tunnels.
func (m *Manager) CloseClashSelectorConnections(failedNodeID string) int {
	if !m.Running() {
		return 0
	}
	snap, ok := m.ActiveConnectionsSnapshot()
	if !ok {
		return 0
	}
	var targetIDs []string
	for _, c := range snap.Connections {
		if strings.TrimSpace(c.ID) == "" {
			continue
		}
		if ShouldSeverOnClashSwitch(c.Chains, failedNodeID) {
			targetIDs = append(targetIDs, strings.TrimSpace(c.ID))
		}
	}
	if len(targetIDs) == 0 {
		return 0
	}
	ctx, cancel := context.WithTimeout(context.Background(), 900*time.Millisecond)
	defer cancel()
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	var closedMu sync.Mutex
	closed := 0
	for _, cid := range targetIDs {
		wg.Add(1)
		go func(id string) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			code, _, err := m.clashAPIRequest(ctx, http.MethodDelete, "/connections/"+url.PathEscape(id), nil)
			if err == nil && code >= 200 && code < 300 {
				closedMu.Lock()
				closed++
				closedMu.Unlock()
			}
		}(cid)
	}
	wg.Wait()
	return closed
}

// CloseClashConnections severs active connections inside sing-box so Chrome immediately uses a newly chosen node/mode.
func (m *Manager) CloseClashConnections() {
	if !m.Running() {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
	defer cancel()
	_, _, _ = m.clashAPIRequest(ctx, http.MethodDelete, "/connections", nil)
}

// ResolveActiveClashNode queries clash_api to return the actual underlying node (ID and Name) currently selected for "clash-select".
func (m *Manager) ResolveActiveClashNode(nodes []model.ClashNode) (string, string) {
	if !m.Running() || len(nodes) == 0 {
		return "", ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	code, data, err := m.clashAPIRequest(ctx, http.MethodGet, "/proxies", nil)
	if err != nil || code != 200 {
		return "", ""
	}
	var parsed struct {
		Proxies map[string]struct {
			Now string `json:"now"`
		} `json:"proxies"`
	}
	if err := json.Unmarshal(data, &parsed); err != nil {
		return "", ""
	}
	nodeByTag := make(map[string]model.ClashNode, len(nodes))
	for _, n := range nodes {
		nodeByTag[clashNodeTag(n.ID)] = n
	}
	cur := "clash-select"
	for i := 0; i < 6; i++ {
		info, ok := parsed.Proxies[cur]
		if !ok || info.Now == "" {
			break
		}
		cur = info.Now
	}
	if matched, ok := nodeByTag[cur]; ok {
		return matched.ID, matched.Name
	}
	return "", ""
}

// ResolveActiveClashNodeID queries clash_api to return the underlying ClashNode.ID currently selected for "clash-select".
func (m *Manager) ResolveActiveClashNodeID(nodes []model.ClashNode) string {
	id, _ := m.ResolveActiveClashNode(nodes)
	return id
}

// ResolveActiveClashName queries clash_api to return the actual underlying node name currently selected for "clash-select".
func (m *Manager) ResolveActiveClashName(nodes []model.ClashNode) string {
	_, name := m.ResolveActiveClashNode(nodes)
	return name
}

// CloseConnectionByID closes a single active connection inside sing-box via clash_api.
func (m *Manager) CloseConnectionByID(id string) bool {
	if !m.Running() || strings.TrimSpace(id) == "" {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
	defer cancel()
	code, _, err := m.clashAPIRequest(ctx, http.MethodDelete, "/connections/"+url.PathEscape(strings.TrimSpace(id)), nil)
	return err == nil && code >= 200 && code < 300
}

// KernelConnection represents an active connection entry from sing-box experimental.clash_api (/connections).
type KernelConnection struct {
	ID          string   `json:"id"`
	Chains      []string `json:"chains"`
	Rule        string   `json:"rule"`
	RulePayload string   `json:"rulePayload"`
	Start       string   `json:"start"`
	Upload      int64    `json:"upload"`
	Download    int64    `json:"download"`
	Metadata    struct {
		Network         string `json:"network"`
		Type            string `json:"type"`
		SourceIP        string `json:"sourceIP"`
		SourcePort      string `json:"sourcePort"`
		DestinationIP   string `json:"destinationIP"`
		DestinationPort string `json:"destinationPort"`
		Host            string `json:"host"`
		ProcessPath     string `json:"processPath"`
	} `json:"metadata"`
}

// ConnectionsSnapshot represents a full snapshot from sing-box clash_api (/connections).
type ConnectionsSnapshot struct {
	Connections   []KernelConnection
	UploadTotal   int64
	DownloadTotal int64
	MemoryBytes   int64
}

// ActiveConnectionsSnapshot returns active connections along with kernel memory and total byte counters.
func (m *Manager) ActiveConnectionsSnapshot() (ConnectionsSnapshot, bool) {
	if !m.Running() {
		return ConnectionsSnapshot{}, false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 1200*time.Millisecond)
	defer cancel()
	code, data, err := m.clashAPIRequest(ctx, http.MethodGet, "/connections", nil)
	if err != nil || code != 200 {
		return ConnectionsSnapshot{}, false
	}
	var parsed struct {
		DownloadTotal int64              `json:"downloadTotal"`
		UploadTotal   int64              `json:"uploadTotal"`
		Memory        int64              `json:"memory"`
		Connections   []KernelConnection `json:"connections"`
	}
	if err := json.Unmarshal(data, &parsed); err != nil {
		return ConnectionsSnapshot{}, false
	}
	cur := parsed.UploadTotal + parsed.DownloadTotal
	m.stateMu.Lock()
	if cur < m.lastKernelBytes {
		m.carryTrafficBytes += m.lastKernelBytes
	}
	m.lastKernelBytes = cur
	if parsed.Memory > 0 {
		m.lastMemoryBytes = parsed.Memory
	}
	m.stateMu.Unlock()
	return ConnectionsSnapshot{
		Connections:   parsed.Connections,
		UploadTotal:   parsed.UploadTotal,
		DownloadTotal: parsed.DownloadTotal,
		MemoryBytes:   parsed.Memory,
	}, true
}

// ActiveConnections returns the active connections list from sing-box clash_api while updating monotonic traffic totals.
func (m *Manager) ActiveConnections() []KernelConnection {
	snap, ok := m.ActiveConnectionsSnapshot()
	if !ok {
		return nil
	}
	return snap.Connections
}

// ResolveClashTrafficBytes queries clash_api (/connections) and returns cumulative upload+download bytes
// monotonically preserved across sing-box reloads.
func (m *Manager) ResolveClashTrafficBytes() int64 {
	if !m.Running() {
		m.stateMu.RLock()
		defer m.stateMu.RUnlock()
		return m.carryTrafficBytes + m.lastKernelBytes
	}
	ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer cancel()
	code, data, err := m.clashAPIRequest(ctx, http.MethodGet, "/connections", nil)
	if err != nil || code != 200 {
		m.stateMu.RLock()
		defer m.stateMu.RUnlock()
		return m.carryTrafficBytes + m.lastKernelBytes
	}
	var parsed struct {
		DownloadTotal int64 `json:"downloadTotal"`
		UploadTotal   int64 `json:"uploadTotal"`
	}
	if err := json.Unmarshal(data, &parsed); err != nil {
		m.stateMu.RLock()
		defer m.stateMu.RUnlock()
		return m.carryTrafficBytes + m.lastKernelBytes
	}
	cur := parsed.UploadTotal + parsed.DownloadTotal
	m.stateMu.Lock()
	defer m.stateMu.Unlock()
	if cur < m.lastKernelBytes {
		m.carryTrafficBytes += m.lastKernelBytes
	}
	m.lastKernelBytes = cur
	return m.carryTrafficBytes + m.lastKernelBytes
}

// TestClashNodesViaAPI measures delay concurrently using the already-running sing-box clash_api.
// Returns (latencies, true) if clash_api is available for all targets, or (nil, false) to fall back.
func (m *Manager) TestClashNodesViaAPI(ctx context.Context, nodes []model.ClashNode) (map[string]int64, bool) {
	return m.TestClashNodesViaAPIStream(ctx, nodes, nil)
}

// TestClashNodesViaAPIStream measures Mihomo-style unified-delay (1-RTT warm tunnel HTTP 204) concurrently
// using the running sing-box `in-delay-probe` loopback SOCKS5 channel, invoking onResult as each node finishes.
func (m *Manager) TestClashNodesViaAPIStream(ctx context.Context, nodes []model.ClashNode, onResult func(nodeID string, latencyMs int64)) (map[string]int64, bool) {
	if !m.Running() || len(nodes) == 0 {
		return nil, false
	}
	m.stateMu.RLock()
	apiPort := m.clashAPIPort
	secret := m.clashAPISecret
	m.stateMu.RUnlock()
	if apiPort <= 0 || secret == "" {
		return nil, false
	}

	cctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	code, data, err := m.clashAPIRequest(cctx, http.MethodGet, "/proxies", nil)
	cancel()
	if err != nil || code != 200 {
		return nil, false
	}
	var parsed struct {
		Proxies map[string]any `json:"proxies"`
	}
	if err := json.Unmarshal(data, &parsed); err != nil {
		return nil, false
	}
	for _, n := range nodes {
		if _, ok := parsed.Proxies[clashNodeTag(n.ID)]; !ok {
			return nil, false
		}
	}

	probeAddr := fmt.Sprintf("127.0.0.1:%d", apiPort+1)
	if tc, dErr := net.DialTimeout("tcp4", probeAddr, 200*time.Millisecond); dErr != nil {
		return nil, false
	} else {
		_ = tc.Close()
	}

	out := make(map[string]int64, len(nodes))
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 10)

	for _, n := range nodes {
		wg.Add(1)
		go func(item model.ClashNode) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			lat := ProbeClashNodeHTTPS(ctx, probeAddr, clashNodeTag(item.ID), secret)
			mu.Lock()
			out[item.ID] = lat
			mu.Unlock()
			if onResult != nil {
				onResult(item.ID, lat)
			}
		}(n)
	}
	wg.Wait()
	return out, true
}

// OptimalClashDecision holds the result of dual-HTTPS verification and scoring for Clash automatic node selection.
type OptimalClashDecision struct {
	Success       bool
	WinnerNode    model.ClashNode
	WinnerLatency int64
	WinnerScore   int64
	Switched      bool
	TestedCount   int
	Backups       []model.ClashNode
	Latencies     map[string]int64
	Error         string
}

// ClashAutoProbeFunc probes a candidate ClashNode during Stage 0 (Cloudflare HTTPS) or Stage 1 (Google HTTPS),
// returning (warmMs, coldMs, ok).
type ClashAutoProbeFunc func(ctx context.Context, node model.ClashNode, stage int) (int64, int64, bool)

// SelectClashAutoCandidates deduplicates valid Clash nodes by `(protocol, server, port)`, skips non-proxy banner
// items and quarantined nodes/endpoints (automatically lifting quarantine if every node was quarantined),
// and ranks candidates up to maxCount with any non-quarantined incumbent placed first for hysteresis evaluation.
func SelectClashAutoCandidates(incumbentID string, nodes []model.ClashNode, quarantined map[string]bool, maxCount int) []model.ClashNode {
	if maxCount <= 0 {
		maxCount = 64
	}
	build := func(ignoreQuarantine bool) []model.ClashNode {
		type bucket struct {
			node  model.ClashNode
			score int
		}
		byEndpoint := map[string]bucket{}
		var orderKeys []string

		scoreNode := func(n model.ClashNode) int {
			s := 0
			if incumbentID != "" && n.ID == incumbentID {
				s += 10000
			}
			if strings.EqualFold(n.Protocol, "hysteria2") || strings.EqualFold(n.Protocol, "vless") || strings.EqualFold(n.Protocol, "trojan") || strings.EqualFold(n.Protocol, "tuic") || strings.EqualFold(n.Protocol, "anytls") {
				s += 50
			}
			if n.LatencyMs > 0 {
				bonus := 220 - int(n.LatencyMs/5)
				if bonus < 10 {
					bonus = 10
				}
				s += bonus
			} else if n.LatencyMs < 0 {
				s -= 400
			}
			return s
		}

		for _, n := range nodes {
			if strings.TrimSpace(n.Server) == "" || n.Port <= 0 || model.IsClashInfoBannerNode(n.Name) {
				continue
			}
			epKey := model.ClashNodeEndpointKey(n)
			if !ignoreQuarantine && len(quarantined) > 0 {
				if quarantined[n.ID] || quarantined[epKey] {
					continue
				}
			}
			sc := scoreNode(n)
			existing, exists := byEndpoint[epKey]
			if !exists {
				orderKeys = append(orderKeys, epKey)
				byEndpoint[epKey] = bucket{node: n, score: sc}
			} else if sc > existing.score {
				byEndpoint[epKey] = bucket{node: n, score: sc}
			}
		}

		list := make([]bucket, 0, len(orderKeys))
		for _, k := range orderKeys {
			list = append(list, byEndpoint[k])
		}
		sort.SliceStable(list, func(i, j int) bool {
			return list[i].score > list[j].score
		})
		if len(list) > maxCount {
			list = list[:maxCount]
		}
		out := make([]model.ClashNode, len(list))
		for i := range list {
			out[i] = list[i].node
		}
		return out
	}

	cands := build(false)
	if len(cands) == 0 && len(quarantined) > 0 {
		// Safety fallback: if a local Wi-Fi drop temporarily quarantined all endpoints, allow re-probing all nodes.
		cands = build(true)
	}
	return cands
}

func clashColdHandshakePenalty(coldMs int64) int64 {
	if coldMs <= 800 {
		return 0
	}
	return (coldMs - 800) / 4
}

// EvaluateOptimalClashNodeWithProber runs two-stage dual-HTTPS verification (Stage 0: Cloudflare HTTPS;
// Stage 1: Google HTTPS cross-check on top finalists) with cold-handshake stall penalties and anti-flap hysteresis.
func EvaluateOptimalClashNodeWithProber(
	ctx context.Context,
	incumbentID string,
	nodes []model.ClashNode,
	quarantined map[string]bool,
	maxCount int,
	probe ClashAutoProbeFunc,
) (OptimalClashDecision, error) {
	if probe == nil {
		return OptimalClashDecision{}, errors.New("probe function is nil")
	}
	incumbentQuarantined := incumbentID != "" && len(quarantined) > 0 && quarantined[incumbentID]
	if !incumbentQuarantined && incumbentID != "" && len(quarantined) > 0 {
		for _, n := range nodes {
			if n.ID == incumbentID && quarantined[model.ClashNodeEndpointKey(n)] {
				incumbentQuarantined = true
				break
			}
		}
	}
	effIncumbentID := incumbentID
	if incumbentQuarantined {
		effIncumbentID = ""
	}

	candidates := SelectClashAutoCandidates(effIncumbentID, nodes, quarantined, maxCount)
	if len(candidates) == 0 {
		return OptimalClashDecision{}, errors.New("当前订阅没有可用于自动优选的节点")
	}

	type candEval struct {
		node       model.ClashNode
		s0OK       bool
		s0Warm     int64
		s0Cold     int64
		s0PreScore int64
		s1OK       bool
		s1Warm     int64
		s1Cold     int64
		dualOK     bool
		finalLat   int64
		finalScore int64
	}

	evals := make([]candEval, len(candidates))
	for i, c := range candidates {
		evals[i].node = c
	}

	runStage0 := func(stageIdx int) int {
		var wg sync.WaitGroup
		sem := make(chan struct{}, 10)
		var passedMu sync.Mutex
		passed := 0
		for idx := range evals {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				select {
				case sem <- struct{}{}:
					defer func() { <-sem }()
				case <-ctx.Done():
					return
				}
				pCtx, cancel := context.WithTimeout(ctx, 3600*time.Millisecond)
				warm, cold, ok := probe(pCtx, evals[i].node, stageIdx)
				cancel()
				if ok && warm > 0 {
					evals[i].s0OK = true
					evals[i].s0Warm = warm
					evals[i].s0Cold = cold
					evals[i].s0PreScore = warm + clashColdHandshakePenalty(cold)
					passedMu.Lock()
					passed++
					passedMu.Unlock()
				}
			}(idx)
		}
		wg.Wait()
		return passed
	}

	usedFallbackStage := false
	passedCount := runStage0(0)
	if passedCount == 0 && ctx.Err() == nil {
		// If Cloudflare HTTPS probe endpoint itself is blocked across all nodes, fall back to Google HTTPS (Stage 1).
		usedFallbackStage = true
		passedCount = runStage0(1)
	}

	latencies := make(map[string]int64, len(candidates))
	for i := range evals {
		if evals[i].s0OK {
			latencies[evals[i].node.ID] = evals[i].s0Warm
		} else {
			latencies[evals[i].node.ID] = -1
		}
	}

	if passedCount == 0 {
		return OptimalClashDecision{
			Success:     false,
			TestedCount: len(candidates),
			Latencies:   latencies,
			Error:       fmt.Sprintf("已对 %d 个候选网关执行 HTTPS 真实探活，暂未找到可用节点", len(candidates)),
		}, nil
	}

	survivorIdxs := make([]int, 0, passedCount)
	incumbentEvalIdx := -1
	for i := range evals {
		if !evals[i].s0OK {
			continue
		}
		survivorIdxs = append(survivorIdxs, i)
		if effIncumbentID != "" && evals[i].node.ID == effIncumbentID {
			incumbentEvalIdx = i
		}
	}
	sort.SliceStable(survivorIdxs, func(i, j int) bool {
		return evals[survivorIdxs[i]].s0PreScore < evals[survivorIdxs[j]].s0PreScore
	})

	// Stage 1: Cross-verify top 5 Stage-0 finalists (+ incumbent if alive) against the second HTTPS ecosystem
	if !usedFallbackStage {
		finalistSet := map[int]bool{}
		var finalists []int
		for _, idx := range survivorIdxs {
			if len(finalists) >= 5 {
				break
			}
			finalistSet[idx] = true
			finalists = append(finalists, idx)
		}
		if incumbentEvalIdx >= 0 && !finalistSet[incumbentEvalIdx] {
			finalistSet[incumbentEvalIdx] = true
			finalists = append(finalists, incumbentEvalIdx)
		}

		var wg sync.WaitGroup
		sem := make(chan struct{}, 6)
		for _, fIdx := range finalists {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				select {
				case sem <- struct{}{}:
					defer func() { <-sem }()
				case <-ctx.Done():
					return
				}
				pCtx, cancel := context.WithTimeout(ctx, 3400*time.Millisecond)
				warm, cold, ok := probe(pCtx, evals[i].node, 1)
				cancel()
				if ok && warm > 0 {
					evals[i].s1OK = true
					evals[i].s1Warm = warm
					evals[i].s1Cold = cold
				}
			}(fIdx)
		}
		wg.Wait()
	}

	for _, idx := range survivorIdxs {
		ev := &evals[idx]
		if ev.s1OK {
			ev.dualOK = true
			ev.finalLat = (ev.s0Warm + ev.s1Warm) / 2
			if ev.finalLat < 1 {
				ev.finalLat = 1
			}
			maxCold := ev.s0Cold
			if ev.s1Cold > maxCold {
				maxCold = ev.s1Cold
			}
			ev.finalScore = ev.finalLat + clashColdHandshakePenalty(maxCold)
			latencies[ev.node.ID] = ev.finalLat
		} else {
			ev.dualOK = false
			ev.finalLat = ev.s0Warm
			if usedFallbackStage {
				ev.finalScore = ev.s0PreScore
			} else {
				ev.finalScore = ev.s0PreScore + 450
			}
		}
	}

	sort.SliceStable(survivorIdxs, func(i, j int) bool {
		a := &evals[survivorIdxs[i]]
		b := &evals[survivorIdxs[j]]
		if a.dualOK != b.dualOK {
			return a.dualOK
		}
		return a.finalScore < b.finalScore
	})

	best := &evals[survivorIdxs[0]]
	chosen := best
	if incumbentEvalIdx >= 0 {
		inc := &evals[incumbentEvalIdx]
		if inc.dualOK == best.dualOK && ShouldKeepIncumbentTransit(effIncumbentID, inc.finalScore, best.node.ID, best.finalScore) {
			chosen = inc
		}
	}

	// Propagate measured gateway latencies to sibling nodes sharing the exact same (protocol, server, port)
	epLatency := make(map[string]int64, len(evals))
	for i := range evals {
		epKey := model.ClashNodeEndpointKey(evals[i].node)
		if evals[i].s0OK {
			epLatency[epKey] = latencies[evals[i].node.ID]
		} else {
			epLatency[epKey] = -1
		}
	}
	for _, n := range nodes {
		if _, already := latencies[n.ID]; !already {
			if lat, ok := epLatency[model.ClashNodeEndpointKey(n)]; ok {
				latencies[n.ID] = lat
			}
		}
	}

	// Build up to 4 verified warm backup nodes on distinct gateway endpoints for <50ms instant runtime failover
	chosenEP := model.ClashNodeEndpointKey(chosen.node)
	seenBackupEP := map[string]bool{chosenEP: true}
	var backups []model.ClashNode
	for _, idx := range survivorIdxs {
		cand := &evals[idx]
		if cand.node.ID == chosen.node.ID {
			continue
		}
		if best.dualOK && !cand.dualOK {
			continue
		}
		ep := model.ClashNodeEndpointKey(cand.node)
		if seenBackupEP[ep] {
			continue
		}
		seenBackupEP[ep] = true
		backups = append(backups, cand.node)
		if len(backups) >= 4 {
			break
		}
	}

	return OptimalClashDecision{
		Success:       true,
		WinnerNode:    chosen.node,
		WinnerLatency: chosen.finalLat,
		WinnerScore:   chosen.finalScore,
		Switched:      incumbentID != chosen.node.ID,
		TestedCount:   len(candidates),
		Backups:       backups,
		Latencies:     latencies,
	}, nil
}

// EvaluateOptimalClashNode probes candidate Clash nodes concurrently through the running sing-box `in-delay-probe`
// loopback SOCKS5 channel using dual-HTTPS verification (Cloudflare + Google TLS 443) without interrupting traffic.
func (m *Manager) EvaluateOptimalClashNode(ctx context.Context, incumbentID string, nodes []model.ClashNode, quarantined map[string]bool) (OptimalClashDecision, error) {
	if !m.Running() {
		return OptimalClashDecision{}, errors.New("代理内核尚未运行")
	}
	if len(nodes) == 0 {
		return OptimalClashDecision{}, errors.New("当前订阅没有可用节点")
	}
	m.stateMu.RLock()
	apiPort := m.clashAPIPort
	secret := m.clashAPISecret
	m.stateMu.RUnlock()
	if apiPort <= 0 || secret == "" {
		return OptimalClashDecision{}, errors.New("测速通道尚未就绪")
	}
	probeAddr := fmt.Sprintf("127.0.0.1:%d", apiPort+1)
	if tc, dErr := net.DialTimeout("tcp4", probeAddr, 250*time.Millisecond); dErr != nil {
		return OptimalClashDecision{}, errors.New("本地测速通道不可达")
	} else {
		_ = tc.Close()
	}

	probeFn := func(pCtx context.Context, node model.ClashNode, stage int) (int64, int64, bool) {
		cTag := clashNodeTag(node.ID)
		if stage == 0 {
			return ProbeHTTPSDelaySOCKS5Target(pCtx, probeAddr, cTag, secret, "cp.cloudflare.com", 443, "/generate_204", nil)
		}
		return ProbeHTTPSDelaySOCKS5Target(pCtx, probeAddr, cTag, secret, "www.gstatic.com", 443, "/generate_204", nil)
	}
	return EvaluateOptimalClashNodeWithProber(ctx, incumbentID, nodes, quarantined, 64, probeFn)
}
