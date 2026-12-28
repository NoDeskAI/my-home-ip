package daemon

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"my-home-ip/internal/model"
	"my-home-ip/internal/netenv"
	"my-home-ip/internal/procmap"
)

type SpeedPoint struct {
	Time          string `json:"time"`
	UpBps         int64  `json:"up_bps"`
	DownBps       int64  `json:"down_bps"`
	ResUpBps      int64  `json:"res_up_bps"`
	ResDownBps    int64  `json:"res_down_bps"`
	ProxyUpBps    int64  `json:"proxy_up_bps"`
	ProxyDownBps  int64  `json:"proxy_down_bps"`
	DirectUpBps   int64  `json:"direct_up_bps"`
	DirectDownBps int64  `json:"direct_down_bps"`
}

type SeriesUsageView struct {
	UploadBytes   int64 `json:"upload_bytes"`
	DownloadBytes int64 `json:"download_bytes"`
	UpBps         int64 `json:"up_bps"`
	DownBps       int64 `json:"down_bps"`
	ActiveCount   int   `json:"active_count"`
}

type ActiveConnectionItem struct {
	ID            string   `json:"id"`
	Category      string   `json:"category"`   // "residential" | "proxy" | "direct"
	MatchType     string   `json:"match_type"` // "domain" | "app" | "tun" | "proxy" | "direct"
	Network       string   `json:"network"`    // "tcp" | "udp"
	Inbound       string   `json:"inbound"`
	SourceApp     string   `json:"source_app"`
	SourceIcon    string   `json:"source_icon,omitempty"`
	ProcessPath   string   `json:"process_path,omitempty"`
	PID           int      `json:"pid,omitempty"`
	SourceAddr    string   `json:"source_addr"`
	Host          string   `json:"host,omitempty"`
	DestIP        string   `json:"dest_ip,omitempty"`
	DestPort      string   `json:"dest_port"`
	Target        string   `json:"target"`
	SeriesID      string   `json:"series_id,omitempty"`
	SeriesName    string   `json:"series_name"`
	RuleRaw       string   `json:"rule_raw"`
	ExitName      string   `json:"exit_name"`
	RouteChain    []string `json:"route_chain"`
	UploadBytes   int64    `json:"upload_bytes"`
	DownloadBytes int64    `json:"download_bytes"`
	UpBps         int64    `json:"up_bps"`
	DownBps       int64    `json:"down_bps"`
	StartAt       string   `json:"start_at"`
	DurationSec   int64    `json:"duration_sec"`
}

type MonitorSnapshot struct {
	UpBps             int64                      `json:"up_bps"`
	DownBps           int64                      `json:"down_bps"`
	ResUpBps          int64                      `json:"res_up_bps"`
	ResDownBps        int64                      `json:"res_down_bps"`
	ProxyUpBps        int64                      `json:"proxy_up_bps"`
	ProxyDownBps      int64                      `json:"proxy_down_bps"`
	DirectUpBps       int64                      `json:"direct_up_bps"`
	DirectDownBps     int64                      `json:"direct_down_bps"`
	TotalUpBytes      int64                      `json:"total_up_bytes"`
	TotalDownBytes    int64                      `json:"total_down_bytes"`
	ResUpBytes        int64                      `json:"res_up_bytes"`
	ResDownBytes      int64                      `json:"res_down_bytes"`
	ProxyUpBytes      int64                      `json:"proxy_up_bytes"`
	ProxyDownBytes    int64                      `json:"proxy_down_bytes"`
	DirectUpBytes     int64                      `json:"direct_up_bytes"`
	DirectDownBytes   int64                      `json:"direct_down_bytes"`
	MemoryBytes       int64                      `json:"memory_bytes"`
	ActiveTotal       int                        `json:"active_total"`
	ActiveResidential int                        `json:"active_residential"`
	ActiveProxy       int                        `json:"active_proxy"`
	ActiveDirect      int                        `json:"active_direct"`
	SeriesUsage       map[string]SeriesUsageView `json:"series_usage"`
	History           []SpeedPoint               `json:"history"`
	Connections       []ActiveConnectionItem     `json:"connections"`
}

type connByteSample struct {
	up   int64
	down int64
}

type seriesCumulative struct {
	upBytes   int64
	downBytes int64
}

type runtimeOutboundHealth struct {
	failStreak   int
	lastFailUnix int64
	lastHealUnix int64
	summary      string
}

type MonitorTracker struct {
	mu              sync.Mutex
	seeded          bool
	resetBaseline   bool
	lastTickMs      int64
	prevConns       map[string]connByteSample
	resUpBytes      int64
	resDownBytes    int64
	proxyUpBytes    int64
	proxyDownBytes  int64
	directUpBytes   int64
	directDownBytes int64
	seriesTotals    map[string]*seriesCumulative
	observedApps    map[string]netenv.DiscoveredApp
	resHealth       map[string]*runtimeOutboundHealth
	clashHealth     runtimeOutboundHealth
	history         []SpeedPoint
	latest          MonitorSnapshot
}

func newMonitorTracker() *MonitorTracker {
	return &MonitorTracker{
		prevConns:    map[string]connByteSample{},
		seriesTotals: map[string]*seriesCumulative{},
		observedApps: map[string]netenv.DiscoveredApp{},
		resHealth:    map[string]*runtimeOutboundHealth{},
		latest: MonitorSnapshot{
			SeriesUsage: map[string]SeriesUsageView{},
			History:     []SpeedPoint{},
			Connections: []ActiveConnectionItem{},
		},
	}
}

func (m *MonitorTracker) ClearProxyRuntimeError(proxyID string) {
	if proxyID == "" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.resHealth, proxyID)
}

func (m *MonitorTracker) ClearClashRuntimeError() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.clashHealth.failStreak = 0
	m.clashHealth.lastFailUnix = 0
	m.clashHealth.summary = ""
}

func (m *MonitorTracker) ClearAllRuntimeErrors() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.resHealth = map[string]*runtimeOutboundHealth{}
	m.clashHealth = runtimeOutboundHealth{}
}

// ActiveRuntimeErrors returns active residential outbound error summaries (by proxyID) and any active Clash outbound error.
func (m *MonitorTracker) ActiveRuntimeErrors(nowUnix int64) (resErrs map[string]string, clashErr string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for pid, h := range m.resHealth {
		if h != nil && h.failStreak >= 2 && h.summary != "" && nowUnix-h.lastFailUnix <= 90 {
			if resErrs == nil {
				resErrs = map[string]string{}
			}
			resErrs[pid] = h.summary
		}
	}
	if m.clashHealth.failStreak >= 4 && m.clashHealth.summary != "" && nowUnix-m.clashHealth.lastFailUnix <= 60 {
		clashErr = m.clashHealth.summary
	}
	return resErrs, clashErr
}

func (m *MonitorTracker) Reset() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.resetBaseline = true
	m.resUpBytes = 0
	m.resDownBytes = 0
	m.proxyUpBytes = 0
	m.proxyDownBytes = 0
	m.directUpBytes = 0
	m.directDownBytes = 0
	m.seriesTotals = map[string]*seriesCumulative{}
	m.history = nil
	m.latest.UpBps = 0
	m.latest.DownBps = 0
	m.latest.ResUpBps = 0
	m.latest.ResDownBps = 0
	m.latest.ProxyUpBps = 0
	m.latest.ProxyDownBps = 0
	m.latest.DirectUpBps = 0
	m.latest.DirectDownBps = 0
	m.latest.TotalUpBytes = 0
	m.latest.TotalDownBytes = 0
	m.latest.ResUpBytes = 0
	m.latest.ResDownBytes = 0
	m.latest.ProxyUpBytes = 0
	m.latest.ProxyDownBytes = 0
	m.latest.DirectUpBytes = 0
	m.latest.DirectDownBytes = 0
	m.latest.SeriesUsage = map[string]SeriesUsageView{}
	m.latest.History = []SpeedPoint{}
}

func (m *MonitorTracker) Snapshot() MonitorSnapshot {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := m.latest
	su := make(map[string]SeriesUsageView, len(m.latest.SeriesUsage))
	for k, v := range m.latest.SeriesUsage {
		su[k] = v
	}
	out.SeriesUsage = su
	hist := make([]SpeedPoint, len(m.latest.History))
	copy(hist, m.latest.History)
	out.History = hist
	conns := make([]ActiveConnectionItem, len(m.latest.Connections))
	copy(conns, m.latest.Connections)
	out.Connections = conns
	return out
}

func stripKernelProcUser(raw string) string {
	clean := strings.TrimSpace(raw)
	if idx := strings.LastIndex(clean, " ("); idx > 0 && strings.HasSuffix(clean, ")") {
		clean = strings.TrimSpace(clean[:idx])
	}
	return clean
}

// isKernelTUNMetaType recognizes TUN inbound connection metadata across both sing-box ("tun/tun-myhomeip")
// and traffic-box ("tun-myhomeip (TUN)").
func isKernelTUNMetaType(metaType string) bool {
	low := strings.ToLower(strings.TrimSpace(metaType))
	return strings.HasPrefix(low, "tun/") || strings.HasPrefix(low, "tun-") || strings.Contains(low, "(tun)")
}

// isKernelResInboundMetaType recognizes internal residential mixed/SOCKS5 inbound hops across both
// sing-box ("mixed/in-res-<id>") and traffic-box ("in-res-<id> (SOCKS5)" / "in-res-<id> (HTTP)").
func isKernelResInboundMetaType(metaType string) bool {
	low := strings.ToLower(strings.TrimSpace(metaType))
	return strings.HasPrefix(low, "mixed/in-res-") || strings.HasPrefix(low, "in-res-")
}

func (s *Server) sampleMonitorTick() {
	now := time.Now()
	nowMs := now.UnixMilli()

	m := s.monitor
	m.mu.Lock()
	if m.lastTickMs > 0 && nowMs-m.lastTickMs < 400 {
		m.mu.Unlock()
		return
	}
	m.mu.Unlock()

	rawSnap, ok := s.sb.ActiveConnectionsSnapshot()
	cfg := s.store.Snapshot()
	model.NormalizeClashConfig(&cfg.Clash)
	cnDomains := model.EffectiveCNDomains(cfg.Clash)
	s.mu.Lock()
	physNIC := s.lastPhysicalNIC
	s.mu.Unlock()
	if physNIC == "" {
		env := netenv.Detect(21899, 21999, s.userHome)
		physNIC = env.PhysicalInterface
	}
	if physNIC == "" {
		physNIC = defaultPhysNICFallback()
	}

	if !ok {
		m.mu.Lock()
		defer m.mu.Unlock()
		m.lastTickMs = nowMs
		m.prevConns = map[string]connByteSample{}
		pt := SpeedPoint{Time: now.Format("15:04:05")}
		m.history = append(m.history, pt)
		if len(m.history) > 60 {
			m.history = m.history[len(m.history)-60:]
		}
		su := make(map[string]SeriesUsageView, len(m.seriesTotals))
		for sid, tot := range m.seriesTotals {
			su[sid] = SeriesUsageView{
				UploadBytes:   tot.upBytes,
				DownloadBytes: tot.downBytes,
			}
		}
		m.latest = MonitorSnapshot{
			TotalUpBytes:    m.resUpBytes + m.proxyUpBytes + m.directUpBytes,
			TotalDownBytes:  m.resDownBytes + m.proxyDownBytes + m.directDownBytes,
			ResUpBytes:      m.resUpBytes,
			ResDownBytes:    m.resDownBytes,
			ProxyUpBytes:    m.proxyUpBytes,
			ProxyDownBytes:  m.proxyDownBytes,
			DirectUpBytes:   m.directUpBytes,
			DirectDownBytes: m.directDownBytes,
			SeriesUsage:     su,
			History:         append([]SpeedPoint(nil), m.history...),
			Connections:     []ActiveConnectionItem{},
		}
		return
	}

	// Feed new general connections into the historical hit ring buffers as well
	logErrEvents := s.sb.PollOutboundErrors()
	s.ingestGeneralHistoryFromKernel(rawSnap.Connections, cfg, cnDomains, physNIC)

	proxyByID := make(map[string]model.ResidentialProxy, len(cfg.Proxies))
	for _, p := range cfg.Proxies {
		proxyByID[p.ID] = p
	}
	seriesByID := make(map[string]model.Series, len(cfg.Series))
	for _, ser := range cfg.Series {
		seriesByID[ser.ID] = ser
	}
	domGroups := model.EffectiveDomainRules(cfg)
	nodeNameByTag := make(map[string]string, len(cfg.Clash.Nodes))
	nodeIDByTag := make(map[string]string, len(cfg.Clash.Nodes))
	for _, n := range cfg.Clash.Nodes {
		tag := n.ID
		if !strings.HasPrefix(tag, "cnode-") {
			tag = "cnode-" + tag
		}
		nodeNameByTag[tag] = n.Name
		nodeIDByTag[tag] = n.ID
	}
	activeClashID, genActiveNode := s.sb.ResolveActiveClashNode(cfg.Clash.Nodes)
	if activeClashID == "" && model.IsClashAutoSelected(cfg.Clash) && cfg.Clash.AutoNodeID != "" {
		activeClashID = cfg.Clash.AutoNodeID
		if genActiveNode == "" {
			genActiveNode = cfg.Clash.AutoNodeName
		}
	}

	// Pass 1: Index TUN -> SNIBridge inner process paths so downstream in-res / in-clash hops inherit real app icons & binaries
	type bridgeHint struct {
		appName  string
		iconPath string
		execPath string
	}
	bridgeHints := map[string]bridgeHint{}
	for _, c := range rawSnap.Connections {
		if len(c.Chains) == 0 || !strings.HasPrefix(c.Chains[0], "sni-bridge-") {
			continue
		}
		cleanExec := stripKernelProcUser(c.Metadata.ProcessPath)
		if cleanExec == "" || procmap.IsInternalEngineProcess(cleanExec) {
			continue
		}
		bundle, dispName := procmap.ExtractOuterAppBundle(cleanExec)
		if dispName == "" {
			dispName = procmap.BaseName(cleanExec)
		}
		key := strings.TrimPrefix(c.Chains[0], "sni-bridge-")
		bridgeHints[key] = bridgeHint{appName: dispName, iconPath: bundle, execPath: cleanExec}
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	dtMs := nowMs - m.lastTickMs
	isFirstSeed := !m.seeded
	isResetSeed := m.resetBaseline
	if dtMs <= 0 {
		dtMs = 1000
	}
	m.lastTickMs = nowMs
	m.seeded = true
	m.resetBaseline = false

	nextPrev := make(map[string]connByteSample, len(rawSnap.Connections))
	var resUpDelta, resDownDelta int64
	var proxyUpDelta, proxyDownDelta int64
	var directUpDelta, directDownDelta int64
	var activeRes, activeProxy, activeDirect int

	type seriesTickRate struct {
		upDelta   int64
		downDelta int64
		active    int
	}
	seriesTick := map[string]*seriesTickRate{}

	activeItems := make([]ActiveConnectionItem, 0, len(rawSnap.Connections))
	nowUnix := now.Unix()
	if m.resHealth == nil {
		m.resHealth = map[string]*runtimeOutboundHealth{}
	}
	var emergencyHealProxyIDs []string
	var recoveredProxyIDs []string
	var emergencyHealClash bool
	var emergencyHealClashNodeID string
	var emergencyHealClashReason string
	stalledClashHandshakes := 0

	autoTransitProxiesByNode := map[string][]string{}
	for _, p := range cfg.Proxies {
		if model.EffectiveTransitMode(p) == model.TransitModeAuto && strings.TrimSpace(p.AutoTransitNodeID) != "" {
			nid := strings.TrimSpace(p.AutoTransitNodeID)
			autoTransitProxiesByNode[nid] = append(autoTransitProxiesByNode[nid], p.ID)
		}
	}

	recordResProxyFail := func(pid, summary string) {
		h := m.resHealth[pid]
		if h == nil {
			h = &runtimeOutboundHealth{}
			m.resHealth[pid] = h
		}
		if nowUnix-h.lastFailUnix > 45 {
			h.failStreak = 0
		}
		h.failStreak++
		h.lastFailUnix = nowUnix
		h.summary = summary
		if h.failStreak >= 2 {
			s.disp.MarkProxyUnhealthy(pid, 60*time.Second)
			if nowUnix-h.lastHealUnix >= 25 {
				if p, exists := proxyByID[pid]; exists && model.EffectiveTransitMode(p) == model.TransitModeAuto {
					h.lastHealUnix = nowUnix
					emergencyHealProxyIDs = append(emergencyHealProxyIDs, pid)
				}
			}
		}
	}

	for _, ev := range logErrEvents {
		if strings.HasPrefix(ev.OutboundTag, "out-") && !strings.HasPrefix(ev.OutboundTag, "out-ser-") {
			pid := strings.TrimPrefix(ev.OutboundTag, "out-")
			recordResProxyFail(pid, ev.Summary)
		} else if strings.HasPrefix(ev.OutboundTag, "clash-") || strings.HasPrefix(ev.OutboundTag, "cnode-") {
			evNodeID := ""
			if strings.HasPrefix(ev.OutboundTag, "cnode-") {
				evNodeID = nodeIDByTag[ev.OutboundTag]
				// If an active residential proxy uses this Clash node as its independent AutoTransit hop,
				// attribute the transit dial failure so triggerAutoTransitAsync immediately switches transit!
				if evNodeID != "" {
					for _, pid := range autoTransitProxiesByNode[evNodeID] {
						recordResProxyFail(pid, ev.Summary)
					}
				}
				if activeClashID != "" && evNodeID != "" && evNodeID != activeClashID {
					// Do not disturb general Clash auto-node selection for a non-active Clash node
					continue
				}
			}
			if nowUnix-m.clashHealth.lastFailUnix > 30 {
				m.clashHealth.failStreak = 0
			}
			m.clashHealth.failStreak++
			m.clashHealth.lastFailUnix = nowUnix
			m.clashHealth.summary = ev.Summary
			if cfg.Clash.Enabled && cfg.Clash.Mode != "direct" && model.IsClashAutoSelected(cfg.Clash) {
				if m.clashHealth.failStreak >= 2 && nowUnix-m.clashHealth.lastHealUnix >= 8 {
					m.clashHealth.lastHealUnix = nowUnix
					m.clashHealth.failStreak = 0
					healTarget := activeClashID
					if evNodeID != "" {
						healTarget = evNodeID
					}
					emergencyHealClash = true
					emergencyHealClashNodeID = healTarget
					emergencyHealClashReason = ev.Summary
				}
			}
		}
	}
	resDownByProxy := map[string]int64{}

	for _, c := range rawSnap.Connections {
		if c.ID == "" || len(c.Chains) == 0 {
			continue
		}
		leaf := c.Chains[0]
		if strings.HasPrefix(leaf, "sni-bridge-") || strings.HasPrefix(leaf, "dns-") || c.Metadata.DestinationPort == "53" {
			continue
		}

		nextPrev[c.ID] = connByteSample{up: c.Upload, down: c.Download}

		var dUp, dDown int64
		var rateUp, rateDown int64
		if isResetSeed {
			dUp, dDown = 0, 0
		} else if prev, existed := m.prevConns[c.ID]; existed {
			if c.Upload > prev.up {
				dUp = c.Upload - prev.up
			}
			if c.Download > prev.down {
				dDown = c.Download - prev.down
			}
			rateUp = dUp * 1000 / dtMs
			rateDown = dDown * 1000 / dtMs
		} else if isFirstSeed {
			// Seed cumulative byte totals from already-open sockets without creating an artificial first-tick speed spike
			dUp = c.Upload
			dDown = c.Download
			rateUp = 0
			rateDown = 0
		} else {
			dUp = c.Upload
			dDown = c.Download
			rateUp = dUp * 1000 / dtMs
			rateDown = dDown * 1000 / dtMs
		}

		var startAt string
		var durSec int64
		if t, err := time.Parse(time.RFC3339Nano, c.Start); err == nil {
			lt := t.Local()
			startAt = lt.Format("15:04:05")
			if nowUnix > lt.Unix() {
				durSec = nowUnix - lt.Unix()
			}
		}

		netProto := strings.ToLower(strings.TrimSpace(c.Metadata.Network))
		if netProto == "" {
			netProto = "tcp"
		}
		dstPort := strings.TrimSpace(c.Metadata.DestinationPort)
		host := strings.TrimSpace(c.Metadata.Host)
		dip := strings.TrimSpace(c.Metadata.DestinationIP)
		srcAddr := strings.TrimSpace(c.Metadata.SourceIP)
		if c.Metadata.SourcePort != "" {
			srcAddr = srcAddr + ":" + c.Metadata.SourcePort
		}

		// --- Category 1: Residential Proxy (out-res-*) ---
		if strings.HasPrefix(leaf, "out-res-") {
			activeRes++
			resUpDelta += dUp
			resDownDelta += dDown

			proxyID := strings.TrimPrefix(leaf, "out-")
			pCfg, hasProxyCfg := proxyByID[proxyID]
			if !hasProxyCfg {
				altID := strings.TrimPrefix(leaf, "out-res-")
				if altCfg, okAlt := proxyByID[altID]; okAlt {
					proxyID = altID
					pCfg = altCfg
					hasProxyCfg = true
				}
			}
			resDownByProxy[proxyID] += dDown
			exitLabel := proxyID
			if hasProxyCfg {
				exitLabel = pCfg.Name
				if pCfg.LastExitIP != "" && !strings.Contains(exitLabel, pCfg.LastExitIP) {
					exitLabel = fmt.Sprintf("%s (%s)", pCfg.Name, pCfg.LastExitIP)
				}
			}

			isTunMeta := isKernelTUNMetaType(c.Metadata.Type)
			matchType := "domain"
			resolvedResPort := false
			if isTunMeta {
				matchType = "tun"
			}
			var seriesID, seriesName, srcApp, srcIcon, execPath string
			var pid int

			if c.Metadata.SourceIP == "127.0.0.1" {
				if sp, err := strconv.Atoi(c.Metadata.SourcePort); err == nil && sp > 0 && sp <= 65535 {
					if rmeta, ok := s.disp.ResolveResidentialPort(uint16(sp)); ok {
						resolvedResPort = true
						if rmeta.MatchType != "" {
							matchType = rmeta.MatchType
						}
						seriesID = rmeta.SeriesID
						seriesName = rmeta.SeriesName
						if host == "" && rmeta.Host != "" {
							host = rmeta.Host
						}
						srcApp = rmeta.Proc.ProcessName
						srcIcon = rmeta.Proc.AppBundlePath
						execPath = rmeta.Proc.ExecPath
						pid = rmeta.Proc.PID
					}
				}
			}

			if srcApp == "" && c.Metadata.ProcessPath != "" {
				cleanProc := stripKernelProcUser(c.Metadata.ProcessPath)
				if cleanProc != "" && !procmap.IsInternalEngineProcess(cleanProc) {
					bundle, dispName := procmap.ExtractOuterAppBundle(cleanProc)
					if dispName == "" {
						dispName = procmap.BaseName(cleanProc)
					}
					srcApp = dispName
					srcIcon = bundle
					execPath = cleanProc
				}
			}

			if seriesID == "" && host != "" {
				if matched, grp := model.MatchDomain(host, domGroups); matched {
					seriesID = grp.SeriesID
					seriesName = grp.SeriesName
				}
			}
			if srcApp == "" && seriesID != "" {
				if bh, ok := bridgeHints[seriesID]; ok {
					srcApp = bh.appName
					srcIcon = bh.iconPath
					execPath = bh.execPath
				} else if bh, ok := bridgeHints["dom-"+seriesID]; ok {
					srcApp = bh.appName
					srcIcon = bh.iconPath
					execPath = bh.execPath
				} else if ser, ok := seriesByID[seriesID]; ok && len(ser.Apps) == 1 {
					srcApp = ser.Apps[0].AppName
					srcIcon = ser.Apps[0].AppPath
					execPath = ser.Apps[0].AppPath
				}
			}
			if seriesName == "" {
				seriesName = "家宽锁定"
			}

			if seriesID != "" {
				tot := m.seriesTotals[seriesID]
				if tot == nil {
					tot = &seriesCumulative{}
					m.seriesTotals[seriesID] = tot
				}
				tot.upBytes += dUp
				tot.downBytes += dDown
				st := seriesTick[seriesID]
				if st == nil {
					st = &seriesTickRate{}
					seriesTick[seriesID] = st
				}
				st.upDelta += dUp
				st.downDelta += dDown
				st.active++
			}

			target := host
			if target == "" {
				target = dip
			}
			if target == "" {
				target = exitLabel
			}
			targetWithPort := target
			if dstPort != "" && !strings.Contains(targetWithPort, ":") {
				targetWithPort = targetWithPort + ":" + dstPort
			}

			if !isTunMeta && matchType == "tun" && !s.sb.TUNRunning() {
				matchType = "domain"
			}

			inboundLabel := fmt.Sprintf("系统代理 :%d", cfg.DispatcherPort)
			if (matchType == "tun" && s.sb.TUNRunning()) || isTunMeta {
				inboundLabel = "TUN (" + s.sb.TUNInterfaceName() + ")"
			} else if !resolvedResPort && hasProxyCfg && pCfg.LocalPort > 0 {
				inboundLabel = fmt.Sprintf("本地端口 :%d", pCfg.LocalPort)
			}

			clientHop := srcApp
			if clientHop == "" {
				clientHop = "本机进程"
			}
			chain := []string{clientHop, inboundLabel}
			if hasProxyCfg {
				effT := model.EffectiveTransitMode(pCfg)
				if effT == model.TransitModeAuto {
					if pCfg.AutoTransitNodeName != "" {
						chain = append(chain, "智能前置: "+pCfg.AutoTransitNodeName)
					} else if genActiveNode != "" {
						chain = append(chain, "智能前置: "+genActiveNode)
					}
				} else if effT == model.TransitModeClash && genActiveNode != "" {
					chain = append(chain, "前置: "+genActiveNode)
				} else if effT == model.TransitModeCustom {
					chain = append(chain, "自定义固定前置")
				}
			}
			chain = append(chain, exitLabel, targetWithPort)

			activeItems = append(activeItems, ActiveConnectionItem{
				ID:            c.ID,
				Category:      "residential",
				MatchType:     matchType,
				Network:       netProto,
				Inbound:       inboundLabel,
				SourceApp:     srcApp,
				SourceIcon:    srcIcon,
				ProcessPath:   execPath,
				PID:           pid,
				SourceAddr:    srcAddr,
				Host:          host,
				DestIP:        dip,
				DestPort:      dstPort,
				Target:        target,
				SeriesID:      seriesID,
				SeriesName:    seriesName,
				RuleRaw:       c.Rule,
				ExitName:      exitLabel,
				RouteChain:    chain,
				UploadBytes:   c.Upload,
				DownloadBytes: c.Download,
				UpBps:         rateUp,
				DownBps:       rateDown,
				StartAt:       startAt,
				DurationSec:   durSec,
			})
			continue
		}

		// --- Resolve process & target for General (Proxy / Direct) connections ---
		target := host
		if target == "" {
			if dip == "" || dip == "127.0.0.1" || strings.HasPrefix(dip, "198.51.100.") {
				continue
			}
			if dstPort != "" && dstPort != "443" && dstPort != "80" {
				target = dip + ":" + dstPort
			} else {
				target = dip
			}
		}
		targetWithPort := target
		if dstPort != "" && !strings.Contains(targetWithPort, ":") {
			targetWithPort = targetWithPort + ":" + dstPort
		}

		var srcApp, srcIcon, execPath string
		var pid int
		if c.Metadata.SourceIP == "127.0.0.1" || c.Metadata.SourceIP == "127.0.0.2" {
			if sp, err := strconv.Atoi(c.Metadata.SourcePort); err == nil && sp > 0 && sp <= 65535 {
				if pinfo, ok := s.disp.ResolvePassthroughPort(uint16(sp)); ok && pinfo.ProcessName != "" {
					srcApp = pinfo.ProcessName
					srcIcon = pinfo.AppBundlePath
					execPath = pinfo.ExecPath
					pid = pinfo.PID
				} else {
					pinfo := procmap.LookupClientProcess(uint16(sp))
					if pinfo.ProcessName != "" && !procmap.IsInternalEngineProcess(pinfo.ProcessName) && !procmap.IsInternalEngineProcess(pinfo.ExecPath) {
						srcApp = pinfo.ProcessName
						srcIcon = pinfo.AppBundlePath
						execPath = pinfo.ExecPath
						pid = pinfo.PID
					}
				}
			}
		}
		if srcApp == "" && c.Metadata.ProcessPath != "" {
			cleanProc := stripKernelProcUser(c.Metadata.ProcessPath)
			if cleanProc != "" && !procmap.IsInternalEngineProcess(cleanProc) {
				bundle, dispName := procmap.ExtractOuterAppBundle(cleanProc)
				if dispName == "" {
					dispName = procmap.BaseName(cleanProc)
				}
				srcApp = dispName
				srcIcon = bundle
				execPath = cleanProc
			}
		}
		if srcApp == "" {
			if bh, ok := bridgeHints["clash"]; ok {
				srcApp = bh.appName
				srcIcon = bh.iconPath
				execPath = bh.execPath
			}
		}

		inboundLabel := fmt.Sprintf("系统代理 :%d", cfg.DispatcherPort)
		if isKernelTUNMetaType(c.Metadata.Type) {
			inboundLabel = "TUN (" + s.sb.TUNInterfaceName() + ")"
		}
		clientHop := srcApp
		if clientHop == "" {
			clientHop = "本机进程"
		}

		// --- Category 2: Direct / Corporate VPN ---
		if leaf == "direct-nic" || strings.HasPrefix(leaf, "direct-vpn-") {
			activeDirect++
			directUpDelta += dUp
			directDownDelta += dDown

			var exitName, ruleLabel string
			if strings.HasPrefix(leaf, "direct-vpn-") {
				iface := strings.TrimPrefix(leaf, "direct-vpn-")
				exitName = "企业 VPN (" + iface + ")"
				ruleLabel = "企业 VPN"
			} else {
				exitName = "直连 (" + physNIC + ")"
				if matched, _ := procmap.MatchesBypassApps(procmap.ProcessInfo{
					PID:           pid,
					ProcessName:   srcApp,
					AppBundlePath: srcIcon,
					ExecPath:      execPath,
				}, cfg.BypassApps); matched {
					ruleLabel = "强制直连"
				} else {
					ruleLabel = summarizeDirectRule(c.Rule, cfg.Clash.Mode, cnDomains)
				}
			}

			activeItems = append(activeItems, ActiveConnectionItem{
				ID:            c.ID,
				Category:      "direct",
				MatchType:     "direct",
				Network:       netProto,
				Inbound:       inboundLabel,
				SourceApp:     srcApp,
				SourceIcon:    srcIcon,
				ProcessPath:   execPath,
				PID:           pid,
				SourceAddr:    srcAddr,
				Host:          host,
				DestIP:        dip,
				DestPort:      dstPort,
				Target:        target,
				SeriesName:    ruleLabel,
				RuleRaw:       c.Rule,
				ExitName:      exitName,
				RouteChain:    []string{clientHop, inboundLabel, exitName, targetWithPort},
				UploadBytes:   c.Upload,
				DownloadBytes: c.Download,
				UpBps:         rateUp,
				DownBps:       rateDown,
				StartAt:       startAt,
				DurationSec:   durSec,
			})
			continue
		}

		// --- Category 3: General Clash Proxy ---
		activeProxy++
		proxyUpDelta += dUp
		proxyDownDelta += dDown
		if c.Download == 0 && (dstPort == "443" || dstPort == "80") && durSec >= 5 && durSec <= 20 {
			if activeClashID == "" || nodeIDByTag[leaf] == activeClashID {
				stalledClashHandshakes++
			}
		}

		exitName := nodeNameByTag[leaf]
		if exitName == "" {
			exitName = genActiveNode
		}
		if exitName == "" {
			exitName = "常规代理"
		}
		ruleLabel := summarizeProxyRule(c.Chains, c.Rule, cfg.Clash.Mode)

		activeItems = append(activeItems, ActiveConnectionItem{
			ID:            c.ID,
			Category:      "proxy",
			MatchType:     "proxy",
			Network:       netProto,
			Inbound:       inboundLabel,
			SourceApp:     srcApp,
			SourceIcon:    srcIcon,
			ProcessPath:   execPath,
			PID:           pid,
			SourceAddr:    srcAddr,
			Host:          host,
			DestIP:        dip,
			DestPort:      dstPort,
			Target:        target,
			SeriesName:    ruleLabel,
			RuleRaw:       c.Rule,
			ExitName:      exitName,
			RouteChain:    []string{clientHop, inboundLabel, exitName, targetWithPort},
			UploadBytes:   c.Upload,
			DownloadBytes: c.Download,
			UpBps:         rateUp,
			DownBps:       rateDown,
			StartAt:       startAt,
			DurationSec:   durSec,
		})
	}

	m.prevConns = nextPrev
	m.resUpBytes += resUpDelta
	m.resDownBytes += resDownDelta
	m.proxyUpBytes += proxyUpDelta
	m.proxyDownBytes += proxyDownDelta
	m.directUpBytes += directUpDelta
	m.directDownBytes += directDownDelta

	if !isFirstSeed && !isResetSeed {
		for pid, downBytes := range resDownByProxy {
			if downBytes >= 2048 {
				delete(m.resHealth, pid)
				s.disp.ClearProxyUnhealthy(pid)
				if pCfg, okP := proxyByID[pid]; okP && pCfg.LastError != "" {
					recoveredProxyIDs = append(recoveredProxyIDs, pid)
				}
			}
		}
		if proxyDownDelta >= 2048 {
			m.clashHealth.failStreak = 0
			m.clashHealth.lastFailUnix = 0
			m.clashHealth.summary = ""
		}
	}
	if !isFirstSeed && !isResetSeed && !emergencyHealClash &&
		cfg.Clash.Enabled && cfg.Clash.Mode != "direct" && model.IsClashAutoSelected(cfg.Clash) &&
		stalledClashHandshakes >= 2 && proxyDownDelta == 0 && nowUnix-m.clashHealth.lastHealUnix >= 15 {
		m.clashHealth.lastHealUnix = nowUnix
		go s.triggerAutoClashAsync(false)
	}
	if len(recoveredProxyIDs) > 0 {
		go s.clearPersistedProxyErrors(recoveredProxyIDs)
	}
	if len(emergencyHealProxyIDs) > 0 {
		go s.triggerAutoTransitAsync()
	}
	if emergencyHealClash {
		go s.healAutoClashOnFailure(emergencyHealClashNodeID, emergencyHealClashReason)
	}

	var resUpBps, resDownBps, proxyUpBps, proxyDownBps, directUpBps, directDownBps int64
	if !isFirstSeed && !isResetSeed {
		resUpBps = resUpDelta * 1000 / dtMs
		resDownBps = resDownDelta * 1000 / dtMs
		proxyUpBps = proxyUpDelta * 1000 / dtMs
		proxyDownBps = proxyDownDelta * 1000 / dtMs
		directUpBps = directUpDelta * 1000 / dtMs
		directDownBps = directDownDelta * 1000 / dtMs
	}
	totalUpBps := resUpBps + proxyUpBps + directUpBps
	totalDownBps := resDownBps + proxyDownBps + directDownBps

	pt := SpeedPoint{
		Time:          now.Format("15:04:05"),
		UpBps:         totalUpBps,
		DownBps:       totalDownBps,
		ResUpBps:      resUpBps,
		ResDownBps:    resDownBps,
		ProxyUpBps:    proxyUpBps,
		ProxyDownBps:  proxyDownBps,
		DirectUpBps:   directUpBps,
		DirectDownBps: directDownBps,
	}
	m.history = append(m.history, pt)
	if len(m.history) > 60 {
		m.history = m.history[len(m.history)-60:]
	}

	su := make(map[string]SeriesUsageView, len(m.seriesTotals)+len(seriesTick))
	for sid, tot := range m.seriesTotals {
		v := SeriesUsageView{
			UploadBytes:   tot.upBytes,
			DownloadBytes: tot.downBytes,
		}
		if st := seriesTick[sid]; st != nil {
			if !isFirstSeed && !isResetSeed {
				v.UpBps = st.upDelta * 1000 / dtMs
				v.DownBps = st.downDelta * 1000 / dtMs
			}
			v.ActiveCount = st.active
		}
		su[sid] = v
	}

	// Default sort: active traffic speed descending, then total bytes descending
	sort.Slice(activeItems, func(i, j int) bool {
		si := activeItems[i].UpBps + activeItems[i].DownBps
		sj := activeItems[j].UpBps + activeItems[j].DownBps
		if si != sj {
			return si > sj
		}
		bi := activeItems[i].UploadBytes + activeItems[i].DownloadBytes
		bj := activeItems[j].UploadBytes + activeItems[j].DownloadBytes
		if bi != bj {
			return bi > bj
		}
		return activeItems[i].DurationSec < activeItems[j].DurationSec
	})

	m.latest = MonitorSnapshot{
		UpBps:             totalUpBps,
		DownBps:           totalDownBps,
		ResUpBps:          resUpBps,
		ResDownBps:        resDownBps,
		ProxyUpBps:        proxyUpBps,
		ProxyDownBps:      proxyDownBps,
		DirectUpBps:       directUpBps,
		DirectDownBps:     directDownBps,
		TotalUpBytes:      m.resUpBytes + m.proxyUpBytes + m.directUpBytes,
		TotalDownBytes:    m.resDownBytes + m.proxyDownBytes + m.directDownBytes,
		ResUpBytes:        m.resUpBytes,
		ResDownBytes:      m.resDownBytes,
		ProxyUpBytes:      m.proxyUpBytes,
		ProxyDownBytes:    m.proxyDownBytes,
		DirectUpBytes:     m.directUpBytes,
		DirectDownBytes:   m.directDownBytes,
		MemoryBytes:       rawSnap.MemoryBytes,
		ActiveTotal:       len(activeItems),
		ActiveResidential: activeRes,
		ActiveProxy:       activeProxy,
		ActiveDirect:      activeDirect,
		SeriesUsage:       su,
		History:           append([]SpeedPoint(nil), m.history...),
		Connections:       activeItems,
	}

	if m.observedApps == nil {
		m.observedApps = map[string]netenv.DiscoveredApp{}
	}
	winSysRoot := strings.ToLower(strings.TrimSpace(os.Getenv("SystemRoot")))
	if winSysRoot != "" {
		winSysRoot = strings.TrimRight(filepath.Clean(winSysRoot), `\`) + `\`
	}
	for _, item := range activeItems {
		rawP := strings.TrimSpace(item.ProcessPath)
		if rawP == "" {
			rawP = strings.TrimSpace(item.SourceIcon)
		}
		if rawP == "" {
			continue
		}
		bundle, disp := procmap.ExtractOuterAppBundle(rawP)
		targetPath := bundle
		if targetPath == "" {
			targetPath = filepath.Clean(rawP)
		}
		lp := strings.ToLower(targetPath)
		if !(strings.HasSuffix(lp, ".app") || strings.HasSuffix(lp, ".exe")) {
			continue
		}
		if strings.Contains(lp, "myhomeip") || strings.Contains(lp, "sing-box") || strings.Contains(lp, "traffic-box") ||
			(winSysRoot != "" && strings.HasPrefix(lp, winSysRoot)) ||
			strings.HasPrefix(lp, "/system/library/") || strings.HasPrefix(lp, "/usr/") ||
			strings.HasPrefix(lp, "/sbin/") || strings.HasPrefix(lp, "/bin/") {
			continue
		}
		if _, exists := m.observedApps[lp]; !exists {
			if _, sErr := os.Stat(targetPath); sErr == nil {
				name := strings.TrimSpace(item.SourceApp)
				if name == "" || name == "系统进程" {
					name = disp
				}
				if name == "" {
					base := filepath.Base(targetPath)
					name = strings.TrimSuffix(base, filepath.Ext(base))
				}
				m.observedApps[lp] = netenv.DiscoveredApp{Name: name, Path: targetPath}
			}
		}
	}
}

func (m *MonitorTracker) ObservedApps() []netenv.DiscoveredApp {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.observedApps) == 0 {
		return nil
	}
	out := make([]netenv.DiscoveredApp, 0, len(m.observedApps))
	for _, a := range m.observedApps {
		out = append(out, a)
	}
	return out
}

func (s *Server) handleMonitor(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.monitor.mu.Lock()
	stale := s.monitor.lastTickMs == 0 || time.Now().UnixMilli()-s.monitor.lastTickMs > 1800
	s.monitor.mu.Unlock()
	if stale {
		s.sampleMonitorTick()
	}
	writeJSON(w, http.StatusOK, s.monitor.Snapshot())
}

func (s *Server) handleMonitorCloseConn(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete && r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	id := strings.TrimSpace(r.URL.Query().Get("id"))
	if id != "" {
		ok := s.sb.CloseConnectionByID(id)
		writeJSON(w, http.StatusOK, map[string]any{"ok": ok})
		return
	}
	s.sb.CloseClashConnections()
	s.disp.ClosePassthroughConnections()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
