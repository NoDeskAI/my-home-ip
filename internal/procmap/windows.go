//go:build windows

package procmap

import (
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"my-home-ip/internal/model"
)

const (
	afInet                       = 2
	afInet6                      = 23
	tcpTableOwnerPIDConnections  = 4
	errorInsufficientBuffer      = 122
	processQueryLimitedInfo      = 0x1000
)

var (
	modIPHlpAPI                 = syscall.NewLazyDLL("iphlpapi.dll")
	procGetExtendedTcpTable     = modIPHlpAPI.NewProc("GetExtendedTcpTable")
	modKernel32                 = syscall.NewLazyDLL("kernel32.dll")
	procOpenProcess             = modKernel32.NewProc("OpenProcess")
	procQueryFullProcessImageW  = modKernel32.NewProc("QueryFullProcessImageNameW")
	procCloseHandle             = modKernel32.NewProc("CloseHandle")
)

type mibTCPRowOwnerPID struct {
	State      uint32
	LocalAddr  uint32
	LocalPort  uint32
	RemoteAddr uint32
	RemotePort uint32
	OwningPID  uint32
}

type mibTCP6RowOwnerPID struct {
	LocalAddr     [16]byte
	LocalScopeID  uint32
	LocalPort     uint32
	RemoteAddr    [16]byte
	RemoteScopeID uint32
	RemotePort    uint32
	State         uint32
	OwningPID     uint32
}

type pidPathCacheEntry struct {
	path      string
	expiresMs int64
}

var (
	pidCacheMu sync.Mutex
	pidCache   = map[uint32]pidPathCacheEntry{}
)

func findOwningPIDByLocalPort(clientPort uint16) uint32 {
	if clientPort == 0 {
		return 0
	}
	if pid := findOwningPIDIPv4(clientPort); pid > 0 {
		return pid
	}
	return findOwningPIDIPv6(clientPort)
}

func findOwningPIDIPv4(clientPort uint16) uint32 {
	var size uint32 = 65536
	for attempt := 0; attempt < 5; attempt++ {
		buf := make([]byte, size)
		ret, _, _ := procGetExtendedTcpTable.Call(
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&size)),
			0,
			afInet,
			tcpTableOwnerPIDConnections,
			0,
		)
		if ret == errorInsufficientBuffer {
			size += 16384
			continue
		}
		if ret != 0 || len(buf) < 4 {
			return 0
		}
		numEntries := *(*uint32)(unsafe.Pointer(&buf[0]))
		const rowSize = unsafe.Sizeof(mibTCPRowOwnerPID{})
		maxRows := uint32(uintptr(len(buf)-4) / rowSize)
		if numEntries > maxRows {
			numEntries = maxRows
		}
		if numEntries == 0 {
			return 0
		}
		rows := unsafe.Slice((*mibTCPRowOwnerPID)(unsafe.Pointer(&buf[4])), numEntries)
		var fallback uint32
		for i := range rows {
			if NtohsPort(rows[i].LocalPort) == clientPort && rows[i].OwningPID > 0 {
				// Prefer loopback (127.x.x.x -> first byte 127 in little-endian DWORD) to avoid colliding with external NIC ports.
				if byte(rows[i].LocalAddr) == 127 {
					return rows[i].OwningPID
				}
				if fallback == 0 {
					fallback = rows[i].OwningPID
				}
			}
		}
		return fallback
	}
	return 0
}

func isIPv6Loopback(addr [16]byte) bool {
	for i := 0; i < 15; i++ {
		if addr[i] != 0 {
			return false
		}
	}
	return addr[15] == 1
}

func findOwningPIDIPv6(clientPort uint16) uint32 {
	var size uint32 = 65536
	for attempt := 0; attempt < 5; attempt++ {
		buf := make([]byte, size)
		ret, _, _ := procGetExtendedTcpTable.Call(
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&size)),
			0,
			afInet6,
			tcpTableOwnerPIDConnections,
			0,
		)
		if ret == errorInsufficientBuffer {
			size += 16384
			continue
		}
		if ret != 0 || len(buf) < 4 {
			return 0
		}
		numEntries := *(*uint32)(unsafe.Pointer(&buf[0]))
		const rowSize = unsafe.Sizeof(mibTCP6RowOwnerPID{})
		maxRows := uint32(uintptr(len(buf)-4) / rowSize)
		if numEntries > maxRows {
			numEntries = maxRows
		}
		if numEntries == 0 {
			return 0
		}
		rows := unsafe.Slice((*mibTCP6RowOwnerPID)(unsafe.Pointer(&buf[4])), numEntries)
		var fallback uint32
		for i := range rows {
			if NtohsPort(rows[i].LocalPort) == clientPort && rows[i].OwningPID > 0 {
				if isIPv6Loopback(rows[i].LocalAddr) {
					return rows[i].OwningPID
				}
				if fallback == 0 {
					fallback = rows[i].OwningPID
				}
			}
		}
		return fallback
	}
	return 0
}

func queryProcessImagePath(pid uint32) string {
	if pid == 0 || pid == 4 {
		return ""
	}
	nowMs := time.Now().UnixMilli()
	pidCacheMu.Lock()
	if ent, ok := pidCache[pid]; ok && ent.expiresMs > nowMs {
		pidCacheMu.Unlock()
		return ent.path
	}
	if len(pidCache) > 256 {
		for k, v := range pidCache {
			if v.expiresMs <= nowMs {
				delete(pidCache, k)
			}
		}
	}
	pidCacheMu.Unlock()

	h, _, _ := procOpenProcess.Call(processQueryLimitedInfo, 0, uintptr(pid))
	if h == 0 {
		return ""
	}
	defer procCloseHandle.Call(h)

	var buf [1024]uint16
	sz := uint32(len(buf))
	ok, _, _ := procQueryFullProcessImageW.Call(
		h,
		0,
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&sz)),
	)
	if ok == 0 || sz == 0 {
		return ""
	}
	fullPath := syscall.UTF16ToString(buf[:sz])
	pidCacheMu.Lock()
	pidCache[pid] = pidPathCacheEntry{path: fullPath, expiresMs: nowMs + 5000}
	pidCacheMu.Unlock()
	return fullPath
}

// LookupClientProcess resolves the owning process executable path and display name for a local TCP source port.
func LookupClientProcess(clientPort uint16) ProcessInfo {
	pid := findOwningPIDByLocalPort(clientPort)
	if pid == 0 {
		return ProcessInfo{}
	}
	execPath := queryProcessImagePath(pid)
	bundle, name := ExtractOuterAppBundle(execPath)
	return ProcessInfo{
		PID:           int(pid),
		ProcessName:   name,
		AppBundlePath: bundle,
		ExecPath:      execPath,
	}
}

// MatchClientPort checks whether a loopback TCP client ephemeral port belongs to any enabled AppRule on Windows.
func MatchClientPort(clientPort uint16, rules []model.AppRule) MatchResult {
	if clientPort == 0 || len(rules) == 0 {
		return MatchResult{}
	}
	pid := findOwningPIDByLocalPort(clientPort)
	if pid == 0 {
		return MatchResult{}
	}
	execPath := queryProcessImagePath(pid)
	if execPath == "" {
		return MatchResult{}
	}
	normExec := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(execPath), "/", `\`))

	for _, r := range rules {
		if !r.Enabled || strings.TrimSpace(r.AppPath) == "" {
			continue
		}
		normRulePath := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(r.AppPath), "/", `\`))
		if normExec == normRulePath {
			return MatchResult{
				Matched:  true,
				Rule:     r,
				PID:      int(pid),
				ExecPath: execPath,
			}
		}
		if strings.Contains(normRulePath, `\microsoft\windowsapps\`) && strings.Contains(normExec, `\windowsapps\`) {
			if lastSlash := strings.LastIndexByte(normRulePath, '\\'); lastSlash >= 0 {
				ruleBase := normRulePath[lastSlash+1:]
				if ruleBase != "" && strings.HasSuffix(normExec, `\`+ruleBase) {
					return MatchResult{
						Matched:  true,
						Rule:     r,
						PID:      int(pid),
						ExecPath: execPath,
					}
				}
			}
		}
		if appDirPrefix := WindowsAppInstallDir(r.AppPath); appDirPrefix != "" && strings.HasPrefix(normExec, appDirPrefix) {
			return MatchResult{
				Matched:  true,
				Rule:     r,
				PID:      int(pid),
				ExecPath: execPath,
			}
		}
	}
	return MatchResult{}
}
