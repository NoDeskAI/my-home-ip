package procmap

import (
	"path"
	"path/filepath"
	"strings"

	"my-home-ip/internal/model"
)

type MatchResult struct {
	Matched  bool
	Rule     model.AppRule
	PID      int
	ExecPath string
}

type ProcessInfo struct {
	PID           int
	ProcessName   string
	AppBundlePath string
	ExecPath      string
}

func winOrUnixBase(p string) string {
	idxSlash := strings.LastIndexByte(p, '/')
	idxBack := strings.LastIndexByte(p, '\\')
	idx := idxSlash
	if idxBack > idx {
		idx = idxBack
	}
	if idx >= 0 {
		return p[idx+1:]
	}
	return p
}

// BaseName extracts the trailing filename from either a Windows ('\') or Unix ('/') path.
func BaseName(p string) string {
	trimmed := strings.TrimRight(strings.TrimSpace(p), `\/`)
	if trimmed == "" {
		return ""
	}
	return winOrUnixBase(trimmed)
}

// IsInternalEngineProcess reports whether a process name or executable path belongs to MyHomeIP's
// own daemon or sing-box kernel (e.g. myhomeipd, myhomeipd.exe, sing-box, sing-box.exe) across macOS and Windows.
func IsInternalEngineProcess(nameOrPath string) bool {
	base := strings.ToLower(strings.TrimSpace(BaseName(nameOrPath)))
	base = strings.TrimSuffix(base, ".exe")
	switch base {
	case "myhomeipd", "sing-box":
		return true
	default:
		return false
	}
}

// NtohsPort converts a Win32 MIB_TCPROW / MIB_TCP6ROW network-byte-order DWORD port into host uint16 port.
// Note: raw must be masked and widened to uint16 BEFORE shifting left by 8 bits so the high byte is never truncated.
func NtohsPort(raw uint32) uint16 {
	return uint16(raw&0xFF)<<8 | uint16((raw>>8)&0xFF)
}

// ExtractOuterAppBundle finds the outermost macOS ".app" bundle path (or Windows ".exe" path)
// and clean display name from an executable path.
func ExtractOuterAppBundle(execPath string) (bundlePath, displayName string) {
	trimmed := strings.TrimSpace(execPath)
	if trimmed == "" || trimmed == "." {
		return "", ""
	}
	// Handle Windows paths seamlessly even when tested on Unix
	if strings.Contains(trimmed, `\`) || (len(trimmed) >= 2 && trimmed[1] == ':') || strings.HasSuffix(strings.ToLower(trimmed), ".exe") {
		base := winOrUnixBase(strings.TrimRight(trimmed, `\/`))
		if base == "" {
			return "", ""
		}
		lowerBase := strings.ToLower(base)
		name := base
		if strings.HasSuffix(lowerBase, ".exe") {
			name = base[:len(base)-4]
		}
		return trimmed, name
	}

	clean := path.Clean(trimmed)
	if clean == "" || clean == "." {
		return "", ""
	}
	lower := strings.ToLower(clean)
	if strings.HasSuffix(lower, ".app") {
		base := path.Base(clean)
		return clean, strings.TrimSuffix(base, path.Ext(base))
	}
	if idx := strings.Index(lower, ".app/"); idx >= 0 {
		bundle := clean[:idx+4]
		base := path.Base(bundle)
		return bundle, strings.TrimSuffix(base, path.Ext(base))
	}
	return "", path.Base(clean)
}

// WindowsAppInstallDir returns the normalized lowercase directory prefix (with trailing '\')
// if a Windows executable resides in its own dedicated application directory rather than a shared system/user folder.
func WindowsAppInstallDir(appPath string) string {
	s := strings.ReplaceAll(strings.TrimSpace(appPath), "/", `\`)
	s = strings.TrimRight(s, `\`)
	if s == "" {
		return ""
	}
	dir := s
	if strings.HasSuffix(strings.ToLower(s), ".exe") {
		idx := strings.LastIndexByte(s, '\\')
		if idx <= 2 {
			return ""
		}
		dir = s[:idx]
	}
	lowerDir := strings.ToLower(dir)
	// Reject drive roots or shared OS / user folders where unrelated binaries coexist
	parts := strings.Split(lowerDir, `\`)
	if len(parts) <= 2 {
		// e.g. "c:\windows", "c:\program files", "c:\program files (x86)", "c:\users"
		return ""
	}
	leaf := parts[len(parts)-1]
	switch leaf {
	case "system32", "syswow64", "windows", "windowsapps", "downloads", "desktop", "documents", "temp", "tmp", "local", "roaming", "programs":
		return ""
	case "bin", "client":
		// Step up to parent app directory for layouts like "Android Studio\bin\studio64.exe" or "Google Earth Pro\client\googleearth.exe"
		if len(parts) >= 4 {
			parent := parts[len(parts)-2]
			switch parent {
			case "windows", "program files", "program files (x86)", "programs", "local", "roaming", "users", "appdata":
			default:
				return strings.Join(parts[:len(parts)-1], `\`) + `\`
			}
		}
	}
	if len(parts) == 3 && parts[1] == "users" {
		// e.g. "c:\users\alice"
		return ""
	}
	return lowerDir + `\`
}

// MatchesBypassApps reports whether a resolved client process (ProcessInfo) matches any user-configured
// forced-direct application, executable/directory path, install folder, or bare process name.
func MatchesBypassApps(pinfo ProcessInfo, bypassApps []model.SeriesApp) (bool, model.SeriesApp) {
	if len(bypassApps) == 0 {
		return false, model.SeriesApp{}
	}
	execTrim := strings.TrimSpace(pinfo.ExecPath)
	procTrim := strings.TrimSpace(pinfo.ProcessName)
	bundleTrim := strings.TrimSpace(pinfo.AppBundlePath)
	if execTrim == "" && procTrim == "" && bundleTrim == "" {
		return false, model.SeriesApp{}
	}

	execBaseLower := strings.ToLower(BaseName(execTrim))
	execStemLower := strings.TrimSuffix(execBaseLower, ".exe")
	procLower := strings.ToLower(procTrim)
	procStemLower := strings.TrimSuffix(procLower, ".exe")
	bundleBaseLower := strings.ToLower(BaseName(bundleTrim))
	bundleStemLower := strings.TrimSuffix(strings.TrimSuffix(bundleBaseLower, ".app"), ".exe")

	normWinExec := strings.ToLower(strings.ReplaceAll(execTrim, "/", `\`))
	cleanUnixExec := ""
	if execTrim != "" && !strings.Contains(execTrim, `\`) {
		cleanUnixExec = path.Clean(execTrim)
	}
	cleanUnixBundle := ""
	if bundleTrim != "" && !strings.Contains(bundleTrim, `\`) {
		cleanUnixBundle = path.Clean(bundleTrim)
	}

	for _, entry := range bypassApps {
		target := strings.Trim(strings.TrimSpace(entry.AppPath), `"'`)
		if target == "" {
			continue
		}
		if model.IsBareProcessName(target) {
			tLower := strings.ToLower(target)
			tStem := strings.TrimSuffix(strings.TrimSuffix(tLower, ".app"), ".exe")
			if tLower != "" && (execBaseLower == tLower || procLower == tLower || bundleBaseLower == tLower) {
				return true, entry
			}
			if tStem != "" && (execStemLower == tStem || procStemLower == tStem || bundleStemLower == tStem) {
				return true, entry
			}
			continue
		}

		// Windows path matching (exact .exe, directory prefix, WindowsApps execution alias, or dedicated install folder)
		if strings.Contains(target, `\`) || (len(target) >= 2 && target[1] == ':') || strings.HasSuffix(strings.ToLower(target), ".exe") {
			if normWinExec == "" {
				continue
			}
			normTarget := strings.ToLower(strings.TrimRight(strings.ReplaceAll(target, "/", `\`), `\`))
			if normTarget == "" {
				continue
			}
			if normWinExec == normTarget || strings.HasPrefix(normWinExec, normTarget+`\`) {
				return true, entry
			}
			if strings.Contains(normTarget, `\microsoft\windowsapps\`) && strings.Contains(normWinExec, `\windowsapps\`) {
				if lastSlash := strings.LastIndexByte(normTarget, '\\'); lastSlash >= 0 {
					ruleBase := normTarget[lastSlash+1:]
					if ruleBase != "" && strings.HasSuffix(normWinExec, `\`+ruleBase) {
						return true, entry
					}
				}
			}
			if appDirPrefix := WindowsAppInstallDir(target); appDirPrefix != "" && strings.HasPrefix(normWinExec, appDirPrefix) {
				return true, entry
			}
			continue
		}

		// Unix / macOS path matching (.app bundle + helper binaries, exact binary, directory prefix, or resolved symlink target)
		cleanTarget := path.Clean(target)
		if idx := strings.Index(strings.ToLower(cleanTarget), ".app/"); idx >= 0 {
			cleanTarget = cleanTarget[:idx+4]
		}
		if cleanTarget == "" || cleanTarget == "." || cleanTarget == "/" {
			continue
		}
		candidates := []string{cleanTarget}
		if resolved, err := filepath.EvalSymlinks(cleanTarget); err == nil && resolved != "" {
			resClean := path.Clean(filepath.ToSlash(resolved))
			if idx := strings.Index(strings.ToLower(resClean), ".app/"); idx >= 0 {
				resClean = resClean[:idx+4]
			}
			if resClean != "" && resClean != "/" && !strings.EqualFold(resClean, cleanTarget) {
				candidates = append(candidates, resClean)
			}
		}
		execCandidates := []string{}
		if cleanUnixExec != "" {
			execCandidates = append(execCandidates, cleanUnixExec)
			if resExec, err := filepath.EvalSymlinks(cleanUnixExec); err == nil && resExec != "" && !strings.EqualFold(resExec, cleanUnixExec) {
				execCandidates = append(execCandidates, path.Clean(filepath.ToSlash(resExec)))
			}
		}
		for _, candTarget := range candidates {
			if cleanUnixBundle != "" && strings.EqualFold(cleanUnixBundle, candTarget) {
				return true, entry
			}
			for _, candExec := range execCandidates {
				if strings.EqualFold(candExec, candTarget) {
					return true, entry
				}
				if len(candExec) > len(candTarget) &&
					candExec[len(candTarget)] == '/' &&
					strings.EqualFold(candExec[:len(candTarget)], candTarget) {
					return true, entry
				}
			}
		}
	}
	return false, model.SeriesApp{}
}
