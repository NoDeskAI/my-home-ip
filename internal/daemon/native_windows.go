//go:build windows

package daemon

import (
	"bytes"
	"encoding/json"
	"errors"
	"image"
	"image/png"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"my-home-ip/internal/netenv"
	"my-home-ip/internal/procmap"
)

const (
	wmTrayUpdateRestartMsg = 0x8000 + 13
	wmTrayOpenConfigDirMsg = 0x8000 + 15
)

var (
	modShell32  = syscall.NewLazyDLL("shell32.dll")
	modUser32   = syscall.NewLazyDLL("user32.dll")
	modGdi32    = syscall.NewLazyDLL("gdi32.dll")
	modComdlg32 = syscall.NewLazyDLL("comdlg32.dll")

	procExtractIconExW      = modShell32.NewProc("ExtractIconExW")
	procSHGetFileInfoW      = modShell32.NewProc("SHGetFileInfoW")
	procGetIconInfo         = modUser32.NewProc("GetIconInfo")
	procDestroyIcon         = modUser32.NewProc("DestroyIcon")
	procGetDC               = modUser32.NewProc("GetDC")
	procReleaseDC           = modUser32.NewProc("ReleaseDC")
	procGetForegroundWindow = modUser32.NewProc("GetForegroundWindow")
	procFindWindowW         = modUser32.NewProc("FindWindowW")
	procPostMessageW        = modUser32.NewProc("PostMessageW")
	procGetObjectW          = modGdi32.NewProc("GetObjectW")
	procGetDIBits           = modGdi32.NewProc("GetDIBits")
	procDeleteObject        = modGdi32.NewProc("DeleteObject")
	procGetOpenFileNameW    = modComdlg32.NewProc("GetOpenFileNameW")

	appIconCache sync.Map // string -> []byte (PNG)
)

type winIconInfo struct {
	fIcon    int32
	xHotspot uint32
	yHotspot uint32
	hbmMask  uintptr
	hbmColor uintptr
}

type winBitmap struct {
	bmType       int32
	bmWidth      int32
	bmHeight     int32
	bmWidthBytes int32
	bmPlanes     uint16
	bmBitsPixel  uint16
	_            uint32
	bmBits       uintptr
}

type winBitmapInfoHeader struct {
	biSize          uint32
	biWidth         int32
	biHeight        int32
	biPlanes        uint16
	biBitCount      uint16
	biCompression   uint32
	biSizeImage     uint32
	biXPelsPerMeter int32
	biYPelsPerMeter int32
	biClrUsed       uint32
	biClrImportant  uint32
}

type winSHFileInfoW struct {
	hIcon         uintptr
	iIcon         int32
	dwAttributes  uint32
	szDisplayName [260]uint16
	szTypeName    [80]uint16
}

type winOpenFileNameW struct {
	lStructSize       uint32
	hwndOwner         uintptr
	hInstance         uintptr
	lpstrFilter       *uint16
	lpstrCustomFilter *uint16
	nMaxCustFilter    uint32
	nFilterIndex      uint32
	lpstrFile         *uint16
	nMaxFile          uint32
	lpstrFileTitle    *uint16
	nMaxFileTitle     uint32
	lpstrInitialDir   *uint16
	lpstrTitle        *uint16
	flags             uint32
	nFileOffset       uint16
	nFileExtension    uint16
	lpstrDefExt       *uint16
	lCustData         uintptr
	lpfnHook          uintptr
	lpTemplateName    *uint16
	pvReserved        uintptr
	dwReserved        uint32
	flagsEx           uint32
}

func (s *Server) buildDaemonArgs(extraFlags ...string) []string {
	args := append([]string(nil), extraFlags...)
	args = append(args, "--config-dir", s.store.Dir())
	if s.userHome != "" {
		args = append(args, "--user-home", s.userHome)
	}
	if bin := s.sb.BinPath(); bin != "" {
		args = append(args, "--singbox-bin", bin)
	}
	return args
}

func (s *Server) isAutoStartEnabled() bool {
	return s.store.Snapshot().AutoStart
}

func (s *Server) setAutoStartEnabled(_ bool) error {
	// Managed by the desktop tray shell (MyHomeIP.exe) and synced into store.AutoStart.
	return nil
}

func notifyWindowsTrayUpdateRestart() bool {
	clsPtr, err := syscall.UTF16PtrFromString("MyHomeIPTrayHostClass")
	if err != nil {
		return false
	}
	hwnd, _, _ := procFindWindowW.Call(uintptr(unsafe.Pointer(clsPtr)), 0)
	if hwnd == 0 {
		return false
	}
	r, _, _ := procPostMessageW.Call(hwnd, wmTrayUpdateRestartMsg, 0, 0)
	return r != 0
}

func (s *Server) reloadSelfProcess() {
	exe, err := os.Executable()
	if err == nil {
		args := s.buildDaemonArgs("--wait-port-handoff")
		cmd := exec.Command(exe, args...)
		netenv.HideSubprocessWindow(cmd)
		_ = cmd.Start()
	}
	s.Shutdown()
	os.Exit(0)
}

func extractExeIconPNG(exePath string) ([]byte, error) {
	clean := filepath.Clean(strings.TrimSpace(exePath))
	if clean == "" || clean == "." {
		return nil, errors.New("empty path")
	}
	if !strings.HasSuffix(strings.ToLower(clean), ".exe") {
		if st, err := os.Stat(clean); err == nil && st.IsDir() {
			entries, _ := os.ReadDir(clean)
			for _, e := range entries {
				if !e.IsDir() && strings.HasSuffix(strings.ToLower(e.Name()), ".exe") {
					clean = filepath.Join(clean, e.Name())
					break
				}
			}
		}
	}
	pathPtr, err := syscall.UTF16PtrFromString(clean)
	if err != nil {
		return nil, err
	}

	var hIcon uintptr
	var hSmall uintptr
	cnt, _, _ := procExtractIconExW.Call(
		uintptr(unsafe.Pointer(pathPtr)),
		0,
		uintptr(unsafe.Pointer(&hIcon)),
		uintptr(unsafe.Pointer(&hSmall)),
		1,
	)
	if hSmall != 0 {
		procDestroyIcon.Call(hSmall)
	}
	if cnt == 0 || hIcon == 0 {
		const (
			shgfiIcon      = 0x000000100
			shgfiLargeIcon = 0x000000000
		)
		var shfi winSHFileInfoW
		ret, _, _ := procSHGetFileInfoW.Call(
			uintptr(unsafe.Pointer(pathPtr)),
			0x80, // FILE_ATTRIBUTE_NORMAL
			uintptr(unsafe.Pointer(&shfi)),
			unsafe.Sizeof(shfi),
			shgfiIcon|shgfiLargeIcon,
		)
		if ret != 0 && shfi.hIcon != 0 {
			hIcon = shfi.hIcon
		}
	}
	if hIcon == 0 {
		return nil, errors.New("no icon found")
	}
	defer procDestroyIcon.Call(hIcon)

	var ii winIconInfo
	if ok, _, _ := procGetIconInfo.Call(hIcon, uintptr(unsafe.Pointer(&ii))); ok == 0 {
		return nil, errors.New("GetIconInfo failed")
	}
	if ii.hbmMask != 0 {
		defer procDeleteObject.Call(ii.hbmMask)
	}
	if ii.hbmColor != 0 {
		defer procDeleteObject.Call(ii.hbmColor)
	}
	if ii.hbmColor == 0 {
		return nil, errors.New("monochrome icon unsupported")
	}

	var bmp winBitmap
	if got, _, _ := procGetObjectW.Call(ii.hbmColor, unsafe.Sizeof(bmp), uintptr(unsafe.Pointer(&bmp))); got == 0 {
		return nil, errors.New("GetObjectW failed")
	}
	w := int(bmp.bmWidth)
	h := int(bmp.bmHeight)
	if w <= 0 || h <= 0 || w > 512 || h > 512 {
		return nil, errors.New("invalid icon dimensions")
	}

	hdc, _, _ := procGetDC.Call(0)
	if hdc == 0 {
		return nil, errors.New("GetDC failed")
	}
	defer procReleaseDC.Call(0, hdc)

	bmi := winBitmapInfoHeader{
		biSize:        uint32(unsafe.Sizeof(winBitmapInfoHeader{})),
		biWidth:       int32(w),
		biHeight:      -int32(h), // top-down DIB
		biPlanes:      1,
		biBitCount:    32,
		biCompression: 0, // BI_RGB
	}
	pixels := make([]byte, w*h*4)
	lines, _, _ := procGetDIBits.Call(
		hdc,
		ii.hbmColor,
		0,
		uintptr(h),
		uintptr(unsafe.Pointer(&pixels[0])),
		uintptr(unsafe.Pointer(&bmi)),
		0, // DIB_RGB_COLORS
	)
	if lines == 0 {
		return nil, errors.New("GetDIBits failed")
	}

	hasAlpha := false
	for i := 3; i < len(pixels); i += 4 {
		if pixels[i] != 0 {
			hasAlpha = true
			break
		}
	}

	var maskPixels []byte
	if !hasAlpha && ii.hbmMask != 0 {
		maskPixels = make([]byte, w*h*4)
		maskBMI := bmi
		procGetDIBits.Call(
			hdc,
			ii.hbmMask,
			0,
			uintptr(h),
			uintptr(unsafe.Pointer(&maskPixels[0])),
			uintptr(unsafe.Pointer(&maskBMI)),
			0,
		)
	}

	img := image.NewNRGBA(image.Rect(0, 0, w, h))
	for i := 0; i < w*h; i++ {
		b := pixels[i*4+0]
		g := pixels[i*4+1]
		r := pixels[i*4+2]
		a := pixels[i*4+3]
		if !hasAlpha {
			if len(maskPixels) == len(pixels) && maskPixels[i*4] != 0 {
				a = 0
			} else {
				a = 255
			}
		}
		img.Pix[i*4+0] = r
		img.Pix[i*4+1] = g
		img.Pix[i*4+2] = b
		img.Pix[i*4+3] = a
	}

	var out bytes.Buffer
	if err := png.Encode(&out, img); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

func (s *Server) handleAppIcon(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	rawPath := strings.TrimSpace(r.URL.Query().Get("path"))
	if rawPath == "" {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	cacheKey := strings.ToLower(filepath.Clean(rawPath))
	if cached, ok := appIconCache.Load(cacheKey); ok {
		pngBytes := cached.([]byte)
		if len(pngBytes) == 0 {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.Header().Set("Content-Type", "image/png")
		w.Header().Set("Cache-Control", "private, max-age=3600")
		_, _ = w.Write(pngBytes)
		return
	}

	pngBytes, err := extractExeIconPNG(rawPath)
	if err != nil || len(pngBytes) == 0 {
		appIconCache.Store(cacheKey, []byte(nil))
		w.WriteHeader(http.StatusNoContent)
		return
	}
	appIconCache.Store(cacheKey, pngBytes)
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "private, max-age=3600")
	_, _ = w.Write(pngBytes)
}

func encodeUTF16WithNulls(s string) []uint16 {
	out := make([]uint16, 0, len(s)+2)
	for _, r := range s {
		if r == 0 {
			out = append(out, 0)
		} else {
			u := syscall.StringToUTF16(string(r))
			if len(u) > 0 {
				out = append(out, u[:len(u)-1]...)
			}
		}
	}
	out = append(out, 0)
	return out
}

func (s *Server) handlePickApp(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var reqBody struct {
		Title string `json:"title"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&reqBody)
	dlgTitle := strings.TrimSpace(reqBody.Title)
	if dlgTitle == "" {
		dlgTitle = "选择要分流的 Windows 应用程序 (.exe)"
	}

	type pickResult struct {
		path      string
		cancelled bool
		err       error
	}
	ch := make(chan pickResult, 1)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()

		fileBuf := make([]uint16, 4096)
		filter := encodeUTF16WithNulls("应用程序 (*.exe)\x00*.exe\x00所有文件 (*.*)\x00*.*\x00")
		titlePtr, _ := syscall.UTF16PtrFromString(dlgTitle)
		var initDirPtr *uint16
		if pf := os.Getenv("ProgramFiles"); pf != "" {
			initDirPtr, _ = syscall.UTF16PtrFromString(pf)
		}
		hwnd, _, _ := procGetForegroundWindow.Call()

		const (
			ofnPathMustExist = 0x00000800
			ofnFileMustExist = 0x00001000
			ofnNoChangeDir   = 0x00000008
			ofnExplorer      = 0x00080000
		)
		ofn := winOpenFileNameW{
			lStructSize:     uint32(unsafe.Sizeof(winOpenFileNameW{})),
			hwndOwner:       hwnd,
			lpstrFilter:     &filter[0],
			nFilterIndex:    1,
			lpstrFile:       &fileBuf[0],
			nMaxFile:        uint32(len(fileBuf)),
			lpstrInitialDir: initDirPtr,
			lpstrTitle:      titlePtr,
			flags:           ofnPathMustExist | ofnFileMustExist | ofnNoChangeDir | ofnExplorer,
		}
		ret, _, _ := procGetOpenFileNameW.Call(uintptr(unsafe.Pointer(&ofn)))
		if ret == 0 {
			ch <- pickResult{cancelled: true}
			return
		}
		selected := syscall.UTF16ToString(fileBuf)
		ch <- pickResult{path: selected}
	}()

	res := <-ch
	if res.err != nil {
		writeErr(w, http.StatusInternalServerError, res.err)
		return
	}
	if res.cancelled || strings.TrimSpace(res.path) == "" {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "cancelled": true})
		return
	}
	_, dispName := procmap.ExtractOuterAppBundle(res.path)
	if dispName == "" {
		dispName = strings.TrimSuffix(filepath.Base(res.path), filepath.Ext(res.path))
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":   true,
		"name": dispName,
		"path": res.path,
	})
}

func (s *Server) handlePrivilege(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          false,
		"unsupported": true,
	})
}

func (s *Server) openConfigDirectoryNative(_ string) (bool, error) {
	clsPtr, err := syscall.UTF16PtrFromString("MyHomeIPTrayHostClass")
	if err != nil {
		return false, err
	}
	hwnd, _, _ := procFindWindowW.Call(uintptr(unsafe.Pointer(clsPtr)), 0)
	if hwnd == 0 {
		return false, nil
	}
	r, _, _ := procPostMessageW.Call(hwnd, wmTrayOpenConfigDirMsg, 0, 0)
	return r != 0, nil
}

func (s *Server) windowsLocalDataRoot() string {
	if localAppData := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); localAppData != "" {
		return filepath.Join(localAppData, "MyHomeIP")
	}
	if home := strings.TrimSpace(s.userHome); home != "" {
		return filepath.Join(home, "AppData", "Local", "MyHomeIP")
	}
	return ""
}

func (s *Server) platformCacheDirs() ([]string, []string) {
	root := s.windowsLocalDataRoot()
	if root == "" {
		return nil, nil
	}
	eb := filepath.Join(root, "WebView2Data", "EBWebView")
	def := filepath.Join(eb, "Default")
	dirs := []string{
		filepath.Join(def, "Cache"),
		filepath.Join(def, "Code Cache"),
		filepath.Join(def, "GPUCache"),
		filepath.Join(def, "DawnCache"),
		filepath.Join(def, "DawnGraphiteCache"),
		filepath.Join(def, "DawnWebGPUCache"),
		filepath.Join(def, "Service Worker", "CacheStorage"),
		filepath.Join(eb, "GrShaderCache"),
		filepath.Join(eb, "ShaderCache"),
		filepath.Join(eb, "GraphiteDawnCache"),
		filepath.Join(root, "FallbackBrowserProfile"),
		filepath.Join(root, "AppWindowProfile"),
	}
	return dirs, nil
}

func (s *Server) clearPlatformCaches() int64 {
	appIconCache.Range(func(k, _ any) bool {
		appIconCache.Delete(k)
		return true
	})
	var freed int64
	dirs, logs := s.platformCacheDirs()
	for _, d := range dirs {
		freed += removeUnlockedFilesInDir(d)
	}
	for _, lp := range logs {
		freed += truncateFileBytes(lp)
	}
	if root := s.windowsLocalDataRoot(); root != "" {
		_ = os.MkdirAll(root, 0o700)
		_ = os.WriteFile(filepath.Join(root, ".purge_webview_cache"), []byte("1"), 0o600)
	}
	return freed
}
