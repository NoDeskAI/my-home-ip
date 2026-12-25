//go:build windows

package singbox

import (
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"my-home-ip/internal/netenv"
)

const (
	jobObjectExtendedLimitInformation = 9
	jobObjectLimitBreakawayOK         = 0x00000800
	jobObjectLimitKillOnJobClose      = 0x00002000
	handleFlagInherit                 = 0x00000001

	processTerminate               = 0x0001
	processSetQuota                = 0x0100
	processQueryLimitedInformation = 0x1000
	processSynchronize             = 0x00100000

	spdrpDeviceDesc   = 0x00000000
	spdrpHardwareID   = 0x00000001
	spdrpFriendlyName = 0x0000000C
	difRemove         = 0x00000005
)

type winGUID struct {
	Data1 uint32
	Data2 uint16
	Data3 uint16
	Data4 [8]byte
}

type spDevInfoData struct {
	cbSize    uint32
	ClassGuid winGUID
	DevInst   uint32
	Reserved  uintptr
}

// Compile-time ABI check: Win64 SP_DEVINFO_DATA must be exactly 32 bytes.
var _ [32]byte = [unsafe.Sizeof(spDevInfoData{})]byte{}

var guidDevClassNet = winGUID{
	Data1: 0x4d36e972,
	Data2: 0xe325,
	Data3: 0x11ce,
	Data4: [8]byte{0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18},
}

type jobObjectBasicLimitInformation struct {
	PerProcessUserTimeLimit int64
	PerJobUserTimeLimit     int64
	LimitFlags              uint32
	MinimumWorkingSetSize   uintptr
	MaximumWorkingSetSize   uintptr
	ActiveProcessLimit      uint32
	Affinity                uintptr
	PriorityClass           uint32
	SchedulingClass         uint32
}

type jobObjectIOCounters struct {
	ReadOperationCount  uint64
	WriteOperationCount uint64
	OtherOperationCount uint64
	ReadTransferCount   uint64
	WriteTransferCount  uint64
	OtherTransferCount  uint64
}

type jobObjectExtendedLimitInfo struct {
	BasicLimitInformation jobObjectBasicLimitInformation
	IoInfo                jobObjectIOCounters
	ProcessMemoryLimit    uintptr
	JobMemoryLimit        uintptr
	PeakProcessMemoryUsed uintptr
	PeakJobMemoryUsed     uintptr
}

var (
	modKernel32                    = syscall.NewLazyDLL("kernel32.dll")
	procCreateJobObjectW           = modKernel32.NewProc("CreateJobObjectW")
	procSetInformationJobObject    = modKernel32.NewProc("SetInformationJobObject")
	procAssignProcessToJobObject   = modKernel32.NewProc("AssignProcessToJobObject")
	procSetHandleInformation       = modKernel32.NewProc("SetHandleInformation")
	procQueryFullProcessImageNameW = modKernel32.NewProc("QueryFullProcessImageNameW")
	procAttachConsole              = modKernel32.NewProc("AttachConsole")
	procFreeConsole                = modKernel32.NewProc("FreeConsole")
	procSetConsoleCtrlHandler      = modKernel32.NewProc("SetConsoleCtrlHandler")
	procGenerateConsoleCtrlEvent   = modKernel32.NewProc("GenerateConsoleCtrlEvent")

	modSetupAPI                        = syscall.NewLazyDLL("setupapi.dll")
	procSetupDiGetClassDevsW           = modSetupAPI.NewProc("SetupDiGetClassDevsW")
	procSetupDiEnumDeviceInfo          = modSetupAPI.NewProc("SetupDiEnumDeviceInfo")
	procSetupDiGetDeviceInstanceIdW    = modSetupAPI.NewProc("SetupDiGetDeviceInstanceIdW")
	procSetupDiGetDeviceRegistryPropW  = modSetupAPI.NewProc("SetupDiGetDeviceRegistryPropertyW")
	procSetupDiCallClassInstaller      = modSetupAPI.NewProc("SetupDiCallClassInstaller")
	procSetupDiDestroyDeviceInfoList   = modSetupAPI.NewProc("SetupDiDestroyDeviceInfoList")

	daemonJobOnce   sync.Once
	daemonJobHandle syscall.Handle
	consoleCtrlMu   sync.Mutex
)

func configureSingBoxCmdPlatform(cmd *exec.Cmd) {
	if cmd == nil {
		return
	}
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.CreationFlags |= syscall.CREATE_NEW_PROCESS_GROUP
}

func ensureDaemonJobObject() syscall.Handle {
	daemonJobOnce.Do(func() {
		h, _, _ := procCreateJobObjectW.Call(0, 0)
		if h == 0 {
			return
		}
		// Ensure handle is strictly non-inheritable so self-reloaded myhomeipd.exe children
		// never keep this job handle alive or inherit membership.
		_, _, _ = procSetHandleInformation.Call(h, handleFlagInherit, 0)

		var info jobObjectExtendedLimitInfo
		info.BasicLimitInformation.LimitFlags = jobObjectLimitKillOnJobClose | jobObjectLimitBreakawayOK
		r, _, _ := procSetInformationJobObject.Call(
			h,
			jobObjectExtendedLimitInformation,
			uintptr(unsafe.Pointer(&info)),
			unsafe.Sizeof(info),
		)
		if r == 0 {
			_ = syscall.CloseHandle(syscall.Handle(h))
			return
		}
		daemonJobHandle = syscall.Handle(h)
	})
	return daemonJobHandle
}

// bindProcessToDaemonJob assigns the newly spawned sing-box.exe child process to a non-inheritable
// KILL_ON_JOB_CLOSE Job Object owned by myhomeipd.exe so Windows automatically destroys sing-box.exe
// whenever myhomeipd.exe exits, crashes, or is terminated.
func bindProcessToDaemonJob(p *os.Process) {
	if p == nil || p.Pid <= 0 {
		return
	}
	hJob := ensureDaemonJobObject()
	if hJob == 0 {
		return
	}
	hProc, err := syscall.OpenProcess(processSetQuota|processTerminate, false, uint32(p.Pid))
	if err != nil || hProc == 0 {
		return
	}
	defer syscall.CloseHandle(hProc)
	_, _, _ = procAssignProcessToJobObject.Call(uintptr(hJob), uintptr(hProc))
}

func queryProcessFullPath(hProc syscall.Handle) string {
	buf := make([]uint16, 1024)
	size := uint32(len(buf))
	r, _, _ := procQueryFullProcessImageNameW.Call(
		uintptr(hProc),
		0,
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&size)),
	)
	if r == 0 || size == 0 {
		return ""
	}
	return syscall.UTF16ToString(buf[:size])
}

func readSetupDiStringProp(hDevInfo uintptr, devData *spDevInfoData, prop uint32) string {
	buf := make([]uint16, 512)
	var regType uint32
	var reqBytes uint32
	r, _, _ := procSetupDiGetDeviceRegistryPropW.Call(
		hDevInfo,
		uintptr(unsafe.Pointer(devData)),
		uintptr(prop),
		uintptr(unsafe.Pointer(&regType)),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)*2),
		uintptr(unsafe.Pointer(&reqBytes)),
	)
	if r == 0 || reqBytes < 2 {
		return ""
	}
	nChars := int(reqBytes / 2)
	if nChars > len(buf) {
		nChars = len(buf)
	}
	// Replace internal nulls in REG_MULTI_SZ (e.g. SPDRP_HARDWAREID) with spaces
	for i := 0; i < nChars-1; i++ {
		if buf[i] == 0 {
			buf[i] = ' '
		}
	}
	return strings.TrimSpace(syscall.UTF16ToString(buf[:nChars]))
}

func readSetupDiInstanceID(hDevInfo uintptr, devData *spDevInfoData) string {
	buf := make([]uint16, 512)
	var reqChars uint32
	r, _, _ := procSetupDiGetDeviceInstanceIdW.Call(
		hDevInfo,
		uintptr(unsafe.Pointer(devData)),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)),
		uintptr(unsafe.Pointer(&reqChars)),
	)
	if r == 0 {
		return ""
	}
	return strings.TrimSpace(syscall.UTF16ToString(buf))
}

// CleanupStaleMyHomeIPWinTunAdapters enumerates all present and non-present (hidden/ghost) Windows
// Network class device nodes via SetupAPI and removes any leftover MyHomeIP* SWD\WINTUN adapters
// left behind by previously crashed or force-killed sing-box processes. Never touches other adapters.
func CleanupStaleMyHomeIPWinTunAdapters() int {
	if !netenv.IsPrivileged() {
		return 0
	}
	if procSetupDiGetClassDevsW.Find() != nil || procSetupDiEnumDeviceInfo.Find() != nil {
		return 0
	}
	// Flags = 0 enumerates BOTH present and non-present (ghost/hidden) devices in GUID_DEVCLASS_NET.
	hDevInfo, _, _ := procSetupDiGetClassDevsW.Call(
		uintptr(unsafe.Pointer(&guidDevClassNet)),
		0,
		0,
		0,
	)
	if hDevInfo == 0 || hDevInfo == ^uintptr(0) { // INVALID_HANDLE_VALUE
		return 0
	}
	defer procSetupDiDestroyDeviceInfoList.Call(hDevInfo)

	removed := 0
	var fallbackInstanceIDs []string
	for idx := uint32(0); idx < 512; idx++ {
		var devData spDevInfoData
		devData.cbSize = uint32(unsafe.Sizeof(devData))
		r, _, _ := procSetupDiEnumDeviceInfo.Call(
			hDevInfo,
			uintptr(idx),
			uintptr(unsafe.Pointer(&devData)),
		)
		if r == 0 {
			break
		}
		instID := readSetupDiInstanceID(hDevInfo, &devData)
		hwID := readSetupDiStringProp(hDevInfo, &devData, spdrpHardwareID)
		friendly := readSetupDiStringProp(hDevInfo, &devData, spdrpFriendlyName)
		desc := readSetupDiStringProp(hDevInfo, &devData, spdrpDeviceDesc)
		if !IsMyHomeIPWinTunDevice(instID, hwID, friendly, desc) {
			continue
		}
		rmRet, _, _ := procSetupDiCallClassInstaller.Call(
			difRemove,
			hDevInfo,
			uintptr(unsafe.Pointer(&devData)),
		)
		if rmRet != 0 {
			removed++
		} else if instID != "" {
			fallbackInstanceIDs = append(fallbackInstanceIDs, instID)
		}
	}

	for _, instID := range fallbackInstanceIDs {
		ctx, cancel := context.WithTimeout(context.Background(), 2500*time.Millisecond)
		cmd := exec.CommandContext(ctx, "pnputil.exe", "/remove-device", instID)
		netenv.HideSubprocessWindow(cmd)
		if cmd.Run() == nil {
			removed++
		}
		cancel()
	}
	if removed > 0 {
		time.Sleep(150 * time.Millisecond)
	}
	return removed
}

func cleanupUnlockedOldBinaries(dirs []string) {
	for _, dir := range dirs {
		if dir == "" {
			continue
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			lower := strings.ToLower(e.Name())
			if strings.HasSuffix(lower, ".old") || strings.Contains(lower, ".exe.old.") {
				_ = os.Remove(filepath.Join(dir, e.Name()))
			}
		}
	}
}

// ReapOrphanedSingBox terminates any orphaned sing-box.exe (including renamed sing-box.exe.old* instances)
// running out of the same installation directory as binPath or the current executable, waits for WinTun
// adapter & IPv4 teardown, and removes unlocked .old binaries. Never touches sing-box processes in other directories.
func ReapOrphanedSingBox(binPath string, keepPID int) int {
	var targetDirs []string
	addDir := func(p string) {
		p = strings.TrimSpace(p)
		if p == "" {
			return
		}
		if resolved, err := filepath.EvalSymlinks(p); err == nil && resolved != "" {
			p = resolved
		}
		d := filepath.Clean(filepath.Dir(p))
		if d == "" || d == "." {
			return
		}
		for _, existing := range targetDirs {
			if strings.EqualFold(existing, d) {
				return
			}
		}
		targetDirs = append(targetDirs, d)
	}
	addDir(binPath)
	if selfExe, err := os.Executable(); err == nil {
		addDir(selfExe)
	}
	if len(targetDirs) == 0 {
		return 0
	}

	snap, err := syscall.CreateToolhelp32Snapshot(syscall.TH32CS_SNAPPROCESS, 0)
	if err != nil || snap == syscall.InvalidHandle {
		cleanupUnlockedOldBinaries(targetDirs)
		return 0
	}
	defer syscall.CloseHandle(snap)

	selfPID := os.Getpid()
	var pe syscall.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	if err := syscall.Process32First(snap, &pe); err != nil {
		cleanupUnlockedOldBinaries(targetDirs)
		return 0
	}

	killed := 0
	var oldFilesToRemove []string
	for {
		pid := int(pe.ProcessID)
		if pid > 4 && pid != selfPID && (keepPID <= 0 || pid != keepPID) {
			exeShort := strings.ToLower(syscall.UTF16ToString(pe.ExeFile[:]))
			if strings.Contains(exeShort, "sing-box") || strings.Contains(exeShort, "traffic-box") {
				hProc, oErr := syscall.OpenProcess(
					processQueryLimitedInformation|processTerminate|processSynchronize,
					false,
					pe.ProcessID,
				)
				if oErr != nil {
					hProc, oErr = syscall.OpenProcess(
						processQueryLimitedInformation|processTerminate,
						false,
						pe.ProcessID,
					)
				}
				if oErr == nil && hProc != 0 {
					fullPath := queryProcessFullPath(hProc)
					matched := false
					for _, dir := range targetDirs {
						if IsSameDirSingBoxExecutable(fullPath, dir) {
							matched = true
							break
						}
					}
					if matched {
						_ = sendCtrlBreakToSingBox(pid)
						waited, _ := syscall.WaitForSingleObject(hProc, 900)
						if waited != syscall.WAIT_OBJECT_0 {
							_ = syscall.TerminateProcess(hProc, 1)
							_, _ = syscall.WaitForSingleObject(hProc, 2000)
						}
						killed++
						lowerBase := strings.ToLower(filepath.Base(fullPath))
						if strings.Contains(lowerBase, ".old") {
							oldFilesToRemove = append(oldFilesToRemove, fullPath)
						}
					}
					_ = syscall.CloseHandle(hProc)
				}
			}
		}
		if err := syscall.Process32Next(snap, &pe); err != nil {
			break
		}
	}

	for _, f := range oldFilesToRemove {
		_ = os.Remove(f)
	}
	cleanupUnlockedOldBinaries(targetDirs)

	if killed > 0 {
		waitWindowsTUNTearDown(1800 * time.Millisecond)
	}
	return killed
}

// ReapOtherSameDirDaemons terminates any lingering older myhomeipd.exe (including renamed .old* instances)
// running out of the same installation directory (excluding the current process) when graceful port handoff stalls.
func ReapOtherSameDirDaemons(hintPath string) int {
	var targetDirs []string
	addDir := func(p string) {
		p = strings.TrimSpace(p)
		if p == "" {
			return
		}
		if resolved, err := filepath.EvalSymlinks(p); err == nil && resolved != "" {
			p = resolved
		}
		d := filepath.Clean(filepath.Dir(p))
		if d == "" || d == "." {
			return
		}
		for _, existing := range targetDirs {
			if strings.EqualFold(existing, d) {
				return
			}
		}
		targetDirs = append(targetDirs, d)
	}
	addDir(hintPath)
	if selfExe, err := os.Executable(); err == nil {
		addDir(selfExe)
	}
	if len(targetDirs) == 0 {
		return 0
	}

	snap, err := syscall.CreateToolhelp32Snapshot(syscall.TH32CS_SNAPPROCESS, 0)
	if err != nil || snap == syscall.InvalidHandle {
		return 0
	}
	defer syscall.CloseHandle(snap)

	selfPID := os.Getpid()
	var pe syscall.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	if err := syscall.Process32First(snap, &pe); err != nil {
		return 0
	}

	killed := 0
	for {
		pid := int(pe.ProcessID)
		if pid > 4 && pid != selfPID {
			exeShort := strings.ToLower(syscall.UTF16ToString(pe.ExeFile[:]))
			if strings.Contains(exeShort, "myhomeipd") {
				hProc, oErr := syscall.OpenProcess(
					processQueryLimitedInformation|processTerminate|processSynchronize,
					false,
					pe.ProcessID,
				)
				if oErr != nil {
					hProc, oErr = syscall.OpenProcess(
						processQueryLimitedInformation|processTerminate,
						false,
						pe.ProcessID,
					)
				}
				if oErr == nil && hProc != 0 {
					fullPath := queryProcessFullPath(hProc)
					matched := false
					for _, dir := range targetDirs {
						if IsSameDirDaemonExecutable(fullPath, dir) {
							matched = true
							break
						}
					}
					if matched {
						if syscall.TerminateProcess(hProc, 1) == nil {
							_, _ = syscall.WaitForSingleObject(hProc, 2000)
							killed++
						}
					}
					_ = syscall.CloseHandle(hProc)
				}
			}
		}
		if err := syscall.Process32Next(snap, &pe); err != nil {
			break
		}
	}
	cleanupUnlockedOldBinaries(targetDirs)
	return killed
}

func sendCtrlBreakToSingBox(pid int) bool {
	if pid <= 0 {
		return false
	}
	consoleCtrlMu.Lock()
	defer consoleCtrlMu.Unlock()

	_, _, _ = procFreeConsole.Call()
	r, _, _ := procAttachConsole.Call(uintptr(uint32(pid)))
	if r == 0 {
		return false
	}
	_, _, _ = procSetConsoleCtrlHandler.Call(0, 1)
	evRet, _, _ := procGenerateConsoleCtrlEvent.Call(syscall.CTRL_BREAK_EVENT, uintptr(uint32(pid)))
	_, _, _ = procFreeConsole.Call()
	return evRet != 0
}

// waitWindowsTUNTearDown waits briefly for Windows NDIS / IP Helper stack to finish tearing down
// a just-terminated sing-box WinTun MyHomeIP* adapter and releasing its 198.51.100.x /30 address.
// Returns immediately (<1ms) if no MyHomeIP* adapter or TUN IPv4 address is currently present.
func waitWindowsTUNTearDown(maxWait time.Duration) {
	deadline := time.Now().Add(maxWait)
	for time.Now().Before(deadline) {
		anyIfUp := false
		for _, cand := range knownMyHomeIPTUNNames {
			if ifi, iErr := net.InterfaceByName(cand); iErr == nil && ifi != nil && (ifi.Flags&net.FlagUp) != 0 {
				anyIfUp = true
				break
			}
		}
		ipHeld := isIPv4AssignedLocally("198.51.100.1") ||
			isIPv4AssignedLocally("198.51.100.5") ||
			isIPv4AssignedLocally("198.51.100.9") ||
			isIPv4AssignedLocally("198.51.100.13")
		if !anyIfUp && !ipHeld {
			return
		}
		time.Sleep(60 * time.Millisecond)
	}
}

func gracefulStopProcess(p *os.Process, done <-chan struct{}) {
	if p == nil {
		return
	}
	// First request graceful shutdown via CTRL_BREAK_EVENT so sing-box invokes WintunCloseAdapter
	// (SwDeviceClose) cleanly instead of leaving a ghost SWD\WINTUN node in Windows PnP.
	if sendCtrlBreakToSingBox(p.Pid) && done != nil {
		select {
		case <-done:
			waitWindowsTUNTearDown(1800 * time.Millisecond)
			return
		case <-time.After(1500 * time.Millisecond):
		}
	}
	_ = p.Kill()
	if done != nil {
		select {
		case <-done:
		case <-time.After(1800 * time.Millisecond):
		}
	}
	waitWindowsTUNTearDown(1800 * time.Millisecond)
}
