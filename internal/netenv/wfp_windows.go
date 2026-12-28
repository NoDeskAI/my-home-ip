//go:build windows

package netenv

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

var (
	modFwpuclnt                    = syscall.NewLazyDLL("fwpuclnt.dll")
	procFwpmEngineOpen0            = modFwpuclnt.NewProc("FwpmEngineOpen0")
	procFwpmEngineClose0           = modFwpuclnt.NewProc("FwpmEngineClose0")
	procFwpmTransactionBegin0      = modFwpuclnt.NewProc("FwpmTransactionBegin0")
	procFwpmTransactionCommit0     = modFwpuclnt.NewProc("FwpmTransactionCommit0")
	procFwpmTransactionAbort0      = modFwpuclnt.NewProc("FwpmTransactionAbort0")
	procFwpmSubLayerAdd0           = modFwpuclnt.NewProc("FwpmSubLayerAdd0")
	procFwpmFilterAdd0             = modFwpuclnt.NewProc("FwpmFilterAdd0")
	procFwpmGetAppIdFromFileName0  = modFwpuclnt.NewProc("FwpmGetAppIdFromFileName0")
	procFwpmFreeMemory0            = modFwpuclnt.NewProc("FwpmFreeMemory0")
	procConvertInterfaceIndexToLuid = modIPHlpAPI.NewProc("ConvertInterfaceIndexToLuid")
)

const (
	rpcCAuthnWinNT          = 10
	fwpmSessionFlagDynamic  = 0x00000001
	fwpActionFlagTerm       = 0x00001000
	fwpActionBlock          = 0x00000001 | fwpActionFlagTerm
	fwpActionPermit         = 0x00000002 | fwpActionFlagTerm
	fwpConditionFlagLoopback = 0x00000001

	fwpEmpty        = 0
	fwpUint8        = 1
	fwpUint16       = 2
	fwpUint32       = 3
	fwpUint64       = 4
	fwpByteBlobType = 12
	fwpV4AddrMask   = 0x100
	fwpV6AddrMask   = 0x101

	fwpMatchEqual       = 0
	fwpMatchFlagsAllSet = 6

	ipProtoTCP = 6
	ipProtoUDP = 17
)

type winGUID struct {
	Data1 uint32
	Data2 uint16
	Data3 uint16
	Data4 [8]byte
}

var (
	guidLayerALEAuthConnectV4 = winGUID{0xc38d57d1, 0x05a7, 0x4c33, [8]byte{0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82}}
	guidLayerALEAuthConnectV6 = winGUID{0x4a72393b, 0x319f, 0x44bc, [8]byte{0x84, 0xc3, 0xba, 0x54, 0xdc, 0xb3, 0xb6, 0xb4}}

	guidCondALEAppID         = winGUID{0xd78e1e87, 0x8644, 0x4ea5, [8]byte{0x94, 0x37, 0xd8, 0x09, 0xec, 0xef, 0xc9, 0x71}}
	guidCondIPLocalInterface = winGUID{0x4cd62a49, 0x59c3, 0x4969, [8]byte{0xb7, 0xf3, 0xbd, 0xa5, 0xd3, 0x28, 0x90, 0xa4}}
	guidCondIPRemoteAddress  = winGUID{0xb235ae9a, 0x1d64, 0x49b8, [8]byte{0xa4, 0x4c, 0x5f, 0xf3, 0xd9, 0x09, 0x50, 0x45}}
	guidCondIPRemotePort     = winGUID{0xc35a604d, 0xd22b, 0x4e1a, [8]byte{0x91, 0xb4, 0x68, 0xf6, 0x74, 0xee, 0x67, 0x4b}}
	guidCondIPProtocol       = winGUID{0x3971ef2b, 0x623e, 0x4f9a, [8]byte{0x8c, 0xb1, 0x6e, 0x79, 0xb8, 0x06, 0xb9, 0xa7}}
	guidCondFlags            = winGUID{0x632ce23b, 0x5167, 0x435c, [8]byte{0x86, 0xd7, 0xe9, 0x03, 0x68, 0x4a, 0xa8, 0x0c}}
)

type fwpmDisplayData0 struct {
	Name        *uint16
	Description *uint16
}

type fwpByteBlob struct {
	Size uint32
	_    uint32
	Data *byte
}

type fwpValue0 struct {
	Type  uint32
	_     uint32
	Value uintptr
}

type fwpV4AddrAndMask struct {
	Addr uint32
	Mask uint32
}

type fwpV6AddrAndMask struct {
	Addr         [16]byte
	PrefixLength uint8
}

type fwpmSession0 struct {
	SessionKey           winGUID
	DisplayData          fwpmDisplayData0
	Flags                uint32
	TxnWaitTimeoutInMSec uint32
	ProcessID            uint32
	_                    uint32
	Sid                  uintptr
	Username             *uint16
	KernelMode           int32
	_                    uint32
}

type fwpmSubLayer0 struct {
	SubLayerKey  winGUID
	DisplayData  fwpmDisplayData0
	Flags        uint32
	_            uint32
	ProviderKey  *winGUID
	ProviderData fwpByteBlob
	Weight       uint16
	_            [6]byte
}

type fwpmFilterCondition0 struct {
	FieldKey       winGUID
	MatchType      uint32
	_              uint32
	ConditionValue fwpValue0
}

type fwpmAction0 struct {
	Type       uint32
	FilterType winGUID
}

type fwpmFilter0 struct {
	FilterKey           winGUID
	DisplayData         fwpmDisplayData0
	Flags               uint32
	_                   uint32
	ProviderKey         *winGUID
	ProviderData        fwpByteBlob
	LayerKey            winGUID
	SubLayerKey         winGUID
	Weight              fwpValue0
	NumFilterConditions uint32
	_                   uint32
	FilterCondition     *fwpmFilterCondition0
	Action              fwpmAction0
	_                   uint32
	RawContext          [2]uint64
	Reserved            *winGUID
	FilterID            uint64
	EffectiveWeight     fwpValue0
}

// Compile-time Win64 C ABI struct size assertions against Windows 11 SDK (fwpmtypes.h / fwptypes.h).
var (
	_ [16]byte  = [unsafe.Sizeof(winGUID{})]byte{}
	_ [16]byte  = [unsafe.Sizeof(fwpmDisplayData0{})]byte{}
	_ [16]byte  = [unsafe.Sizeof(fwpByteBlob{})]byte{}
	_ [16]byte  = [unsafe.Sizeof(fwpValue0{})]byte{}
	_ [72]byte  = [unsafe.Sizeof(fwpmSession0{})]byte{}
	_ [72]byte  = [unsafe.Sizeof(fwpmSubLayer0{})]byte{}
	_ [40]byte  = [unsafe.Sizeof(fwpmFilterCondition0{})]byte{}
	_ [20]byte  = [unsafe.Sizeof(fwpmAction0{})]byte{}
	_ [200]byte = [unsafe.Sizeof(fwpmFilter0{})]byte{}
)

func randomWinGUID() winGUID {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return winGUID{
		Data1: binary.LittleEndian.Uint32(b[0:4]),
		Data2: binary.LittleEndian.Uint16(b[4:6]),
		Data3: binary.LittleEndian.Uint16(b[6:8]),
		Data4: [8]byte{b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]},
	}
}

func interfaceIndexToLUID(ifIndex int) (uint64, error) {
	if ifIndex <= 0 {
		return 0, fmt.Errorf("invalid interface index %d", ifIndex)
	}
	if err := procConvertInterfaceIndexToLuid.Find(); err != nil {
		return 0, err
	}
	var luid uint64
	rc, _, _ := procConvertInterfaceIndexToLuid.Call(uintptr(uint32(ifIndex)), uintptr(unsafe.Pointer(&luid)))
	if rc != 0 {
		return 0, fmt.Errorf("ConvertInterfaceIndexToLuid(%d) failed: 0x%x", ifIndex, rc)
	}
	return luid, nil
}

func waitInterfaceLUID(ifName string, maxWait time.Duration) (uint64, error) {
	clean := strings.TrimSpace(ifName)
	if clean == "" {
		return 0, fmt.Errorf("empty TUN interface name")
	}
	deadline := time.Now().Add(maxWait)
	for {
		if ifi, err := net.InterfaceByName(clean); err == nil && ifi != nil && ifi.Index > 0 {
			if luid, lErr := interfaceIndexToLUID(ifi.Index); lErr == nil && luid != 0 {
				return luid, nil
			}
		}
		if time.Now().After(deadline) {
			break
		}
		time.Sleep(45 * time.Millisecond)
	}
	return 0, fmt.Errorf("unable to resolve LUID for TUN interface %q", clean)
}

func expandAllowedExecutables(rawPaths []string) []string {
	seen := map[string]bool{}
	var out []string
	addExe := func(p string) {
		clean := filepath.Clean(strings.TrimSpace(p))
		if clean == "" || clean == "." || len(out) >= 48 {
			return
		}
		low := strings.ToLower(clean)
		if !strings.HasSuffix(low, ".exe") || seen[low] {
			return
		}
		st, err := os.Stat(clean)
		if err != nil || st.IsDir() {
			return
		}
		seen[low] = true
		out = append(out, clean)
	}

	if selfExe, err := os.Executable(); err == nil && selfExe != "" {
		addExe(selfExe)
	}
	for _, raw := range rawPaths {
		p := filepath.Clean(strings.TrimSpace(raw))
		if p == "" || p == "." {
			continue
		}
		st, err := os.Stat(p)
		if err != nil {
			continue
		}
		if !st.IsDir() {
			addExe(p)
			continue
		}
		baseDepth := strings.Count(p, string(os.PathSeparator))
		_ = filepath.WalkDir(p, func(cur string, d fs.DirEntry, wErr error) error {
			if wErr != nil {
				return nil
			}
			if len(out) >= 48 {
				return filepath.SkipAll
			}
			if d.IsDir() {
				if strings.Count(cur, string(os.PathSeparator))-baseDepth > 2 {
					return filepath.SkipDir
				}
				return nil
			}
			if strings.HasSuffix(strings.ToLower(d.Name()), ".exe") {
				addExe(cur)
			}
			return nil
		})
	}
	return out
}

type windowsTUNLeakGuard struct {
	mu     sync.Mutex
	engine uintptr
}

func (g *windowsTUNLeakGuard) Close() error {
	if g == nil {
		return nil
	}
	g.mu.Lock()
	h := g.engine
	g.engine = 0
	g.mu.Unlock()
	if h != 0 {
		rc, _, _ := procFwpmEngineClose0.Call(h)
		if rc != 0 {
			return fmt.Errorf("FwpmEngineClose0 failed: 0x%x", rc)
		}
	}
	return nil
}

func addWFPFilter(engine uintptr, subLayerKey, layerKey winGUID, name string, weight uint8, action uint32, conds []fwpmFilterCondition0) error {
	namePtr, _ := syscall.UTF16PtrFromString(name)
	var f fwpmFilter0
	f.FilterKey = randomWinGUID()
	f.DisplayData.Name = namePtr
	f.LayerKey = layerKey
	f.SubLayerKey = subLayerKey
	f.Weight = fwpValue0{Type: fwpUint8, Value: uintptr(weight)}
	f.Action = fwpmAction0{Type: action}
	if len(conds) > 0 {
		f.NumFilterConditions = uint32(len(conds))
		f.FilterCondition = &conds[0]
	}
	var filterID uint64
	rc, _, _ := procFwpmFilterAdd0.Call(
		engine,
		uintptr(unsafe.Pointer(&f)),
		0,
		uintptr(unsafe.Pointer(&filterID)),
	)
	runtime.KeepAlive(namePtr)
	runtime.KeepAlive(conds)
	if rc != 0 {
		return fmt.Errorf("FwpmFilterAdd0(%s) failed: 0x%x", name, rc)
	}
	return nil
}

// OpenTUNLeakGuard activates a dynamic Windows Filtering Platform (WFP) session that:
//  1. Permits MyHomeIP's own daemon, proxy kernels (traffic-box / sing-box), and forced-direct BypassApps;
//  2. Permits loopback traffic, the active MyHomeIP WinTun interface, and any Split-DNS corporate VPN servers;
//  3. Blocks non-TUN TCP/UDP port 53 & 853 (stopping Windows SMHNR / router 192.168.x.1 / IPv6 RA DNS leaks & GFW poisoning);
//  4. Blocks non-TUN global/ULA/site-local IPv6 connections so IPv4-only TUN never leaks or blackholes over ISP IPv6.
//
// Because FWPM_SESSION_FLAG_DYNAMIC is set, Windows automatically removes all filters if the process exits or crashes.
func OpenTUNLeakGuard(opts TUNLeakGuardOptions) (TUNLeakGuard, error) {
	if !IsPrivileged() {
		return nil, fmt.Errorf("WFP TUN leak guard requires Administrator privileges")
	}
	for _, p := range []*syscall.LazyProc{
		procFwpmEngineOpen0, procFwpmEngineClose0,
		procFwpmTransactionBegin0, procFwpmTransactionCommit0, procFwpmTransactionAbort0,
		procFwpmSubLayerAdd0, procFwpmFilterAdd0,
		procFwpmGetAppIdFromFileName0, procFwpmFreeMemory0,
	} {
		if err := p.Find(); err != nil {
			return nil, err
		}
	}

	tunLUID, err := waitInterfaceLUID(opts.TUNInterfaceName, 1500*time.Millisecond)
	if err != nil {
		return nil, err
	}

	sessName, _ := syscall.UTF16PtrFromString("MyHomeIP Dynamic TUN Leak Guard")
	sessDesc, _ := syscall.UTF16PtrFromString("Prevents non-TUN DNS and IPv6 leaks while MyHomeIP TUN is active")
	sess := fwpmSession0{
		SessionKey: randomWinGUID(),
		DisplayData: fwpmDisplayData0{
			Name:        sessName,
			Description: sessDesc,
		},
		Flags:                fwpmSessionFlagDynamic,
		TxnWaitTimeoutInMSec: 4000,
	}

	var engine uintptr
	rc, _, _ := procFwpmEngineOpen0.Call(
		0,
		rpcCAuthnWinNT,
		0,
		uintptr(unsafe.Pointer(&sess)),
		uintptr(unsafe.Pointer(&engine)),
	)
	runtime.KeepAlive(sessName)
	runtime.KeepAlive(sessDesc)
	if rc != 0 || engine == 0 {
		return nil, fmt.Errorf("FwpmEngineOpen0 failed: 0x%x", rc)
	}

	committed := false
	txStarted := false
	defer func() {
		if !committed {
			if txStarted {
				_, _, _ = procFwpmTransactionAbort0.Call(engine)
			}
			_, _, _ = procFwpmEngineClose0.Call(engine)
		}
	}()

	if rc, _, _ = procFwpmTransactionBegin0.Call(engine, 0); rc != 0 {
		return nil, fmt.Errorf("FwpmTransactionBegin0 failed: 0x%x", rc)
	}
	txStarted = true

	subLayerKey := randomWinGUID()
	slName, _ := syscall.UTF16PtrFromString("MyHomeIP TUN Leak Guard Sublayer")
	subLayer := fwpmSubLayer0{
		SubLayerKey: subLayerKey,
		DisplayData: fwpmDisplayData0{Name: slName},
		Weight:      0x7FFF,
	}
	rc, _, _ = procFwpmSubLayerAdd0.Call(engine, uintptr(unsafe.Pointer(&subLayer)), 0)
	runtime.KeepAlive(slName)
	if rc != 0 {
		return nil, fmt.Errorf("FwpmSubLayerAdd0 failed: 0x%x", rc)
	}

	// 1. Permit MyHomeIP daemon, proxy kernels (traffic-box / sing-box), and BypassApps (weight 15).
	for _, exePath := range expandAllowedExecutables(opts.AllowedAppPaths) {
		pathUTF16, uErr := syscall.UTF16PtrFromString(exePath)
		if uErr != nil {
			continue
		}
		var appBlob *fwpByteBlob
		grc, _, _ := procFwpmGetAppIdFromFileName0.Call(
			uintptr(unsafe.Pointer(pathUTF16)),
			uintptr(unsafe.Pointer(&appBlob)),
		)
		runtime.KeepAlive(pathUTF16)
		if grc != 0 || appBlob == nil {
			continue
		}
		conds := []fwpmFilterCondition0{
			{
				FieldKey:  guidCondALEAppID,
				MatchType: fwpMatchEqual,
				ConditionValue: fwpValue0{
					Type:  fwpByteBlobType,
					Value: uintptr(unsafe.Pointer(appBlob)),
				},
			},
		}
		errV4 := addWFPFilter(engine, subLayerKey, guidLayerALEAuthConnectV4, "MyHomeIP Permit App V4", 15, fwpActionPermit, conds)
		errV6 := addWFPFilter(engine, subLayerKey, guidLayerALEAuthConnectV6, "MyHomeIP Permit App V6", 15, fwpActionPermit, conds)
		_, _, _ = procFwpmFreeMemory0.Call(uintptr(unsafe.Pointer(&appBlob)))
		if errV4 != nil {
			return nil, errV4
		}
		if errV6 != nil {
			return nil, errV6
		}
	}

	// 2. Permit loopback connections on V4 & V6 (weight 14).
	loopCond := []fwpmFilterCondition0{
		{
			FieldKey:  guidCondFlags,
			MatchType: fwpMatchFlagsAllSet,
			ConditionValue: fwpValue0{
				Type:  fwpUint32,
				Value: uintptr(fwpConditionFlagLoopback),
			},
		},
	}
	if err := addWFPFilter(engine, subLayerKey, guidLayerALEAuthConnectV4, "MyHomeIP Permit Loopback V4", 14, fwpActionPermit, loopCond); err != nil {
		return nil, err
	}
	if err := addWFPFilter(engine, subLayerKey, guidLayerALEAuthConnectV6, "MyHomeIP Permit Loopback V6", 14, fwpActionPermit, loopCond); err != nil {
		return nil, err
	}

	// 3. Permit all connections traversing the MyHomeIP WinTun interface (weight 14).
	tunCond := []fwpmFilterCondition0{
		{
			FieldKey:  guidCondIPLocalInterface,
			MatchType: fwpMatchEqual,
			ConditionValue: fwpValue0{
				Type:  fwpUint64,
				Value: uintptr(unsafe.Pointer(&tunLUID)),
			},
		},
	}
	if err := addWFPFilter(engine, subLayerKey, guidLayerALEAuthConnectV4, "MyHomeIP Permit TUN V4", 14, fwpActionPermit, tunCond); err != nil {
		return nil, err
	}
	if err := addWFPFilter(engine, subLayerKey, guidLayerALEAuthConnectV6, "MyHomeIP Permit TUN V6", 14, fwpActionPermit, tunCond); err != nil {
		return nil, err
	}
	runtime.KeepAlive(&tunLUID)

	// 4. Permit Split-DNS corporate VPN interfaces and explicit corporate DNS server IPs (weight 13).
	for _, ifName := range opts.AllowedInterfaces {
		ifi, iErr := net.InterfaceByName(strings.TrimSpace(ifName))
		if iErr != nil || ifi == nil || ifi.Index <= 0 {
			continue
		}
		vLUID, lErr := interfaceIndexToLUID(ifi.Index)
		if lErr != nil || vLUID == 0 {
			continue
		}
		vCond := []fwpmFilterCondition0{
			{
				FieldKey:  guidCondIPLocalInterface,
				MatchType: fwpMatchEqual,
				ConditionValue: fwpValue0{
					Type:  fwpUint64,
					Value: uintptr(unsafe.Pointer(&vLUID)),
				},
			},
		}
		if err := addWFPFilter(engine, subLayerKey, guidLayerALEAuthConnectV4, "MyHomeIP Permit SplitVPN V4", 13, fwpActionPermit, vCond); err != nil {
			return nil, err
		}
		runtime.KeepAlive(&vLUID)
	}
	for _, rawIP := range opts.AllowedDNSServers {
		ip := net.ParseIP(strings.TrimSpace(rawIP))
		if ip == nil {
			continue
		}
		if ip4 := ip.To4(); ip4 != nil {
			hostOrderIP := binary.BigEndian.Uint32(ip4)
			c := []fwpmFilterCondition0{
				{
					FieldKey:  guidCondIPRemoteAddress,
					MatchType: fwpMatchEqual,
					ConditionValue: fwpValue0{
						Type:  fwpUint32,
						Value: uintptr(hostOrderIP),
					},
				},
			}
			if err := addWFPFilter(engine, subLayerKey, guidLayerALEAuthConnectV4, "MyHomeIP Permit SplitDNS IP V4", 13, fwpActionPermit, c); err != nil {
				return nil, err
			}
		} else if ip16 := ip.To16(); ip16 != nil {
			var v6m fwpV6AddrAndMask
			copy(v6m.Addr[:], ip16)
			v6m.PrefixLength = 128
			c := []fwpmFilterCondition0{
				{
					FieldKey:  guidCondIPRemoteAddress,
					MatchType: fwpMatchEqual,
					ConditionValue: fwpValue0{
						Type:  fwpV6AddrMask,
						Value: uintptr(unsafe.Pointer(&v6m)),
					},
				},
			}
			if err := addWFPFilter(engine, subLayerKey, guidLayerALEAuthConnectV6, "MyHomeIP Permit SplitDNS IP V6", 13, fwpActionPermit, c); err != nil {
				return nil, err
			}
			runtime.KeepAlive(&v6m)
		}
	}

	// 5. Block all remaining non-TUN TCP & UDP port 53 (DNS) and port 853 (DoT) on IPv4 & IPv6 (weight 10).
	for _, proto := range []uint8{ipProtoUDP, ipProtoTCP} {
		for _, port := range []uint16{53, 853} {
			dnsCond := []fwpmFilterCondition0{
				{
					FieldKey:  guidCondIPProtocol,
					MatchType: fwpMatchEqual,
					ConditionValue: fwpValue0{
						Type:  fwpUint8,
						Value: uintptr(proto),
					},
				},
				{
					FieldKey:  guidCondIPRemotePort,
					MatchType: fwpMatchEqual,
					ConditionValue: fwpValue0{
						Type:  fwpUint16,
						Value: uintptr(port),
					},
				},
			}
			if err := addWFPFilter(engine, subLayerKey, guidLayerALEAuthConnectV4, "MyHomeIP Block NonTUN DNS V4", 10, fwpActionBlock, dnsCond); err != nil {
				return nil, err
			}
			if err := addWFPFilter(engine, subLayerKey, guidLayerALEAuthConnectV6, "MyHomeIP Block NonTUN DNS V6", 10, fwpActionBlock, dnsCond); err != nil {
				return nil, err
			}
		}
	}

	// 6. Block non-TUN global-unicast (2000::/3), ULA (fc00::/7), and site-local (fec0::/10) IPv6 (weight 9)
	// while keeping IPv6 loopback (::1, weight 14) and LAN link-local (fe80::/10, non-DNS) functional.
	v6Prefixes := []struct {
		name   string
		first0 byte
		first1 byte
		prefix uint8
	}{
		{name: "MyHomeIP Block Global IPv6", first0: 0x20, first1: 0x00, prefix: 3},
		{name: "MyHomeIP Block ULA IPv6", first0: 0xfc, first1: 0x00, prefix: 7},
		{name: "MyHomeIP Block SiteLocal IPv6", first0: 0xfe, first1: 0xc0, prefix: 10},
	}
	for _, pfx := range v6Prefixes {
		var mask fwpV6AddrAndMask
		mask.Addr[0] = pfx.first0
		mask.Addr[1] = pfx.first1
		mask.PrefixLength = pfx.prefix
		v6Cond := []fwpmFilterCondition0{
			{
				FieldKey:  guidCondIPRemoteAddress,
				MatchType: fwpMatchEqual,
				ConditionValue: fwpValue0{
					Type:  fwpV6AddrMask,
					Value: uintptr(unsafe.Pointer(&mask)),
				},
			},
		}
		if err := addWFPFilter(engine, subLayerKey, guidLayerALEAuthConnectV6, pfx.name, 9, fwpActionBlock, v6Cond); err != nil {
			return nil, err
		}
		runtime.KeepAlive(&mask)
	}

	if rc, _, _ = procFwpmTransactionCommit0.Call(engine); rc != 0 {
		return nil, fmt.Errorf("FwpmTransactionCommit0 failed: 0x%x", rc)
	}
	committed = true
	return &windowsTUNLeakGuard{engine: engine}, nil
}
