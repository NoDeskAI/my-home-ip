package intercept

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"my-home-ip/internal/model"
	"my-home-ip/internal/procmap"
)

type RecentEvent struct {
	Seq        uint64 `json:"seq,omitempty"`
	Category   string `json:"category,omitempty"` // "residential", "proxy", "direct"
	Time       string `json:"time"`
	MatchType  string `json:"match_type"` // "domain", "app", "tun", "proxy", "direct"
	SeriesID   string `json:"series_id,omitempty"`
	SeriesName string `json:"series_name"`
	SourceApp  string `json:"source_app,omitempty"`
	SourceIcon string `json:"source_icon,omitempty"`
	Target     string `json:"target"`
	ProxyName  string `json:"proxy_name"`
	PID        int    `json:"pid"`
}

type PassthroughPortMeta struct {
	Host         string
	Proc         procmap.ProcessInfo
	SeenByKernel bool
	ClosedAtUnix int64
}

type ResidentialPortMeta struct {
	MatchType    string
	SeriesID     string
	SeriesName   string
	Host         string
	ProxyID      string
	ProxyName    string
	Proc         procmap.ProcessInfo
	ClosedAtUnix int64
}

type Dispatcher struct {
	mu                 sync.RWMutex
	ln                 net.Listener
	listenPort         int
	rules              []model.AppRule
	domainGroups       []model.DomainRuleGroup
	customRules        []model.ClashCustomRule
	cnDomains          []string
	bypassDomains      []string
	bypassApps         []model.SeriesApp
	physNIC            string
	proxies            map[string]model.ResidentialProxy
	upstreamHTTPPort   int
	upstreamSOCKSPort  int
	useLoopback2       bool
	eventSeq           atomic.Uint64
	pinnedHits         atomic.Uint64
	passthroughHits    atomic.Uint64
	proxyHits          atomic.Uint64
	directHits         atomic.Uint64
	ruleHits           map[string]uint64
	recent             []RecentEvent // Dedicated Buffer 1: Residential Series hits (never evicted by Clash/Direct)
	proxyRecent        []RecentEvent // Dedicated Buffer 2a: General Clash proxy hits
	directRecent       []RecentEvent // Dedicated Buffer 2b: Direct / VPN hits
	ptMu                sync.Mutex
	ptConns             map[net.Conn]struct{}
	directConns         map[net.Conn]struct{}
	ptPortMeta          map[uint16]*PassthroughPortMeta
	resPortMeta         map[uint16]*ResidentialPortMeta
	unhealthyUntil      map[string]int64
	directHTTPTransport *http.Transport
	onShortPassthrough  func(host string, proc procmap.ProcessInfo)
	onHealthChanged     func()
}

func newForcedDirectHTTPTransport() *http.Transport {
	dialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	return &http.Transport{
		Proxy:                 nil,
		DialContext:           dialer.DialContext,
		ForceAttemptHTTP2:     false,
		DisableCompression:    true,
		MaxIdleConns:          64,
		MaxIdleConnsPerHost:   8,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
}

func NewDispatcher() *Dispatcher {
	return &Dispatcher{
		proxies:             map[string]model.ResidentialProxy{},
		cnDomains:           append([]string(nil), model.DefaultCNDomainSuffixes...),
		ruleHits:            map[string]uint64{},
		ptConns:             map[net.Conn]struct{}{},
		directConns:         map[net.Conn]struct{}{},
		ptPortMeta:          map[uint16]*PassthroughPortMeta{},
		resPortMeta:         map[uint16]*ResidentialPortMeta{},
		unhealthyUntil:      map[string]int64{},
		directHTTPTransport: newForcedDirectHTTPTransport(),
	}
}

func (d *Dispatcher) SetHealthChangeHandler(fn func()) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.onHealthChanged = fn
}

func (d *Dispatcher) notifyHealthChanged() {
	d.mu.RLock()
	fn := d.onHealthChanged
	d.mu.RUnlock()
	if fn != nil {
		go fn()
	}
}

// MarkProxyUnhealthy flags a residential proxy as temporarily unhealthy so subsequent requests
// immediately prefer any configured BackupProxyID.
func (d *Dispatcher) MarkProxyUnhealthy(proxyID string, dur time.Duration) {
	if proxyID == "" {
		return
	}
	if dur <= 0 {
		dur = 60 * time.Second
	}
	exp := time.Now().Add(dur).Unix()
	changed := false
	d.ptMu.Lock()
	if d.unhealthyUntil == nil {
		d.unhealthyUntil = map[string]int64{}
	}
	prev := d.unhealthyUntil[proxyID]
	if prev < time.Now().Unix() {
		changed = true
	}
	if exp > prev {
		d.unhealthyUntil[proxyID] = exp
	}
	d.ptMu.Unlock()
	if changed {
		d.notifyHealthChanged()
	}
}

// ClearProxyUnhealthy clears any temporary unhealthy flag for a recovered residential proxy.
func (d *Dispatcher) ClearProxyUnhealthy(proxyID string) {
	if proxyID == "" {
		return
	}
	changed := false
	d.ptMu.Lock()
	if d.unhealthyUntil != nil {
		if _, ok := d.unhealthyUntil[proxyID]; ok {
			delete(d.unhealthyUntil, proxyID)
			changed = true
		}
	}
	d.ptMu.Unlock()
	if changed {
		d.notifyHealthChanged()
	}
}

// IsProxyUnhealthy reports whether proxyID is currently flagged unhealthy.
func (d *Dispatcher) IsProxyUnhealthy(proxyID string) bool {
	if proxyID == "" {
		return false
	}
	now := time.Now().Unix()
	d.ptMu.Lock()
	defer d.ptMu.Unlock()
	exp, ok := d.unhealthyUntil[proxyID]
	if !ok {
		return false
	}
	if exp <= now {
		delete(d.unhealthyUntil, proxyID)
		return false
	}
	return true
}

// UnhealthyProxySet returns a snapshot of currently unhealthy residential proxy IDs.
func (d *Dispatcher) UnhealthyProxySet() map[string]bool {
	now := time.Now().Unix()
	out := map[string]bool{}
	d.ptMu.Lock()
	for k, exp := range d.unhealthyUntil {
		if exp > now {
			out[k] = true
		} else {
			delete(d.unhealthyUntil, k)
		}
	}
	d.ptMu.Unlock()
	return out
}

// ResolveResidentialCandidates returns the ordered [primary, backup] residential proxy candidates,
// promoting backup ahead of primary while primary is flagged unhealthy (with LastError fallback).
func (d *Dispatcher) ResolveResidentialCandidates(
	proxies map[string]model.ResidentialProxy,
	primaryID, backupID string,
) []model.ResidentialProxy {
	pPrimary, hasPrimary := proxies[primaryID]
	if hasPrimary && pPrimary.LocalPort <= 0 {
		hasPrimary = false
	}
	var pBackup model.ResidentialProxy
	hasBackup := false
	if backupID != "" && backupID != primaryID {
		if bp, ok := proxies[backupID]; ok && bp.LocalPort > 0 {
			pBackup = bp
			hasBackup = true
		}
	}
	if !hasPrimary && !hasBackup {
		return nil
	}
	if hasPrimary && !hasBackup {
		return []model.ResidentialProxy{pPrimary}
	}
	if !hasPrimary && hasBackup {
		return []model.ResidentialProxy{pBackup}
	}
	primaryBad := d.IsProxyUnhealthy(pPrimary.ID) || (pPrimary.LastError != "" && pBackup.LastError == "")
	backupBad := d.IsProxyUnhealthy(pBackup.ID)
	if primaryBad && !backupBad {
		return []model.ResidentialProxy{pBackup, pPrimary}
	}
	return []model.ResidentialProxy{pPrimary, pBackup}
}

func (d *Dispatcher) SetShortPassthroughHandler(fn func(host string, proc procmap.ProcessInfo)) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.onShortPassthrough = fn
}

func (d *Dispatcher) Port() int {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.ln == nil {
		return 0
	}
	return d.listenPort
}

func (d *Dispatcher) Start(port int) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.ln != nil && d.listenPort == port {
		return nil
	}
	if d.ln != nil {
		_ = d.ln.Close()
		d.ln = nil
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:"+strconv.Itoa(port))
	if err != nil {
		return fmt.Errorf("监听本地分流端口 %d 失败: %w", port, err)
	}
	d.ln = ln
	d.listenPort = port
	go d.acceptLoop(ln)
	return nil
}

func (d *Dispatcher) Stop() {
	d.mu.Lock()
	if d.ln != nil {
		_ = d.ln.Close()
		d.ln = nil
	}
	tr := d.directHTTPTransport
	d.mu.Unlock()
	if tr != nil {
		tr.CloseIdleConnections()
	}
	d.ClosePassthroughConnections()
	d.closeForcedDirectConnections()
}

func (d *Dispatcher) directTransport() *http.Transport {
	d.mu.RLock()
	tr := d.directHTTPTransport
	d.mu.RUnlock()
	if tr != nil {
		return tr
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.directHTTPTransport == nil {
		d.directHTTPTransport = newForcedDirectHTTPTransport()
	}
	return d.directHTTPTransport
}

func (d *Dispatcher) SetCustomRules(customRules []model.ClashCustomRule) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.customRules = append([]model.ClashCustomRule(nil), customRules...)
}

func (d *Dispatcher) SetCNDomains(cnDomains []string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.cnDomains = append([]string(nil), cnDomains...)
}

func (d *Dispatcher) SetBypassDomains(bypassDomains []string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.bypassDomains = append([]string(nil), bypassDomains...)
}

func (d *Dispatcher) SetBypassApps(apps []model.SeriesApp) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.bypassApps = model.NormalizeBypassApps(apps)
}

func (d *Dispatcher) SetPhysicalInterface(nic string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.physNIC = strings.TrimSpace(nic)
}

func (d *Dispatcher) UpdateRouting(appRules []model.AppRule, domainGroups []model.DomainRuleGroup, proxies []model.ResidentialProxy, upstreamHTTPPort, upstreamSOCKSPort int, useLoopback2 bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.rules = append([]model.AppRule(nil), appRules...)
	d.domainGroups = append([]model.DomainRuleGroup(nil), domainGroups...)
	pm := make(map[string]model.ResidentialProxy, len(proxies))
	for _, p := range proxies {
		pm[p.ID] = p
	}
	d.proxies = pm
	d.upstreamHTTPPort = upstreamHTTPPort
	d.upstreamSOCKSPort = upstreamSOCKSPort
	d.useLoopback2 = useLoopback2
}

func (d *Dispatcher) ClearStats() {
	d.pinnedHits.Store(0)
	d.passthroughHits.Store(0)
	d.proxyHits.Store(0)
	d.directHits.Store(0)
	d.mu.Lock()
	defer d.mu.Unlock()
	d.ruleHits = map[string]uint64{}
	d.recent = nil
	d.proxyRecent = nil
	d.directRecent = nil
}

type StatsSnapshot struct {
	PinnedHits      uint64            `json:"pinned_hits"`
	PassthroughHits uint64            `json:"passthrough_hits"`
	ProxyHits       uint64            `json:"proxy_hits"`
	DirectHits      uint64            `json:"direct_hits"`
	RuleHits        map[string]uint64 `json:"rule_hits"`
	RecentEvents    []RecentEvent     `json:"recent_events"`
	GeneralEvents   []RecentEvent     `json:"general_events"`
}

func (d *Dispatcher) Stats() StatsSnapshot {
	d.mu.RLock()
	defer d.mu.RUnlock()
	rh := make(map[string]uint64, len(d.ruleHits))
	for k, v := range d.ruleHits {
		rh[k] = v
	}
	ev := append([]RecentEvent(nil), d.recent...)
	gen := make([]RecentEvent, 0, len(d.proxyRecent)+len(d.directRecent))
	gen = append(gen, d.proxyRecent...)
	gen = append(gen, d.directRecent...)
	sort.Slice(gen, func(i, j int) bool {
		return gen[i].Seq > gen[j].Seq
	})
	return StatsSnapshot{
		PinnedHits:      d.pinnedHits.Load(),
		PassthroughHits: d.passthroughHits.Load(),
		ProxyHits:       d.proxyHits.Load(),
		DirectHits:      d.directHits.Load(),
		RuleHits:        rh,
		RecentEvents:    ev,
		GeneralEvents:   gen,
	}
}

func (d *Dispatcher) acceptLoop(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go d.handleConn(conn)
	}
}

func (d *Dispatcher) handleConn(client net.Conn) {
	defer client.Close()

	tcpAddr, ok := client.RemoteAddr().(*net.TCPAddr)
	if !ok {
		return
	}
	clientPort := uint16(tcpAddr.Port)

	d.mu.RLock()
	rules := d.rules
	domainGroups := d.domainGroups
	customRules := d.customRules
	cnDomains := d.cnDomains
	bypassDomains := d.bypassDomains
	bypassApps := d.bypassApps
	physNIC := d.physNIC
	proxies := d.proxies
	httpPort := d.upstreamHTTPPort
	socksPort := d.upstreamSOCKSPort
	useLo2 := d.useLoopback2
	d.mu.RUnlock()

	var clientReader io.Reader = client
	var passthroughHost string
	var cachedProc *procmap.ProcessInfo

	// 0. Highest-Priority Forced-Direct Apps & Processes (bypass Residential Series, Clash Global/Rule, and TUN)
	if len(bypassApps) > 0 {
		pinfo := procmap.LookupClientProcess(clientPort)
		if matched, bypassEntry := procmap.MatchesBypassApps(pinfo, bypassApps); matched {
			d.handleForcedDirectBypass(client, pinfo, bypassEntry, physNIC)
			return
		}
		cachedProc = &pinfo
	}

	targetPort := httpPort
	if targetPort <= 0 {
		targetPort = socksPort
	}

	// 1. Pinned App attribution first (with safe CN / private-IP bypass, primary/backup failover, and strict Kill-Switch)
	match := procmap.MatchClientPort(clientPort, rules)
	if match.Matched {
		candidates := d.ResolveResidentialCandidates(proxies, match.Rule.ProxyID, match.Rule.BackupProxyID)
		effFailMode := model.EffectiveSeriesFailMode(match.Rule.FailMode)
		bundle, dispName := procmap.ExtractOuterAppBundle(match.ExecPath)
		procInfo := procmap.ProcessInfo{
			PID:           match.PID,
			ProcessName:   dispName,
			AppBundlePath: bundle,
			ExecPath:      match.ExecPath,
		}

		useRes := true
		br := bufio.NewReaderSize(client, 8192)
		_ = client.SetReadDeadline(time.Now().Add(40 * time.Millisecond))
		first, peekErr := br.Peek(1)
		_ = client.SetReadDeadline(time.Time{})
		clientReader = br
		var prefixBytes []byte
		isSOCKS5 := peekErr == nil && len(first) == 1 && first[0] == 0x05

		if peekErr == nil && len(first) == 1 && first[0] != 0x05 && first[0] != 0x04 {
			prefixBytes, passthroughHost = peekHTTPProxyHost(br)
			clientReader = io.MultiReader(bytes.NewReader(prefixBytes), br)
			if targetPort > 0 && isSafeCNOrPrivateHost(passthroughHost, bypassDomains, domainGroups, customRules, cnDomains) {
				useRes = false
				cachedProc = &procInfo
			}
		}

		if useRes {
			targetLabel := passthroughHost
			if targetLabel == "" {
				targetLabel = filepath.Base(match.ExecPath)
			}
			if isSOCKS5 {
				handled, nextReader := d.dispatchPinnedSOCKS5WithFailover(
					client, br, candidates, match.Rule.ProxyID, effFailMode,
					match.Rule.ID, match.Rule.AppName, targetLabel, procInfo,
				)
				if handled {
					return
				}
				clientReader = nextReader
				cachedProc = &procInfo
			} else {
				handled := d.dispatchResidentialHTTPWithFailover(
					client, br, prefixBytes, candidates, match.Rule.ProxyID, effFailMode,
					"app", match.Rule.ID, match.Rule.AppName, passthroughHost, targetLabel, procInfo,
				)
				if handled {
					return
				}
				clientReader = io.MultiReader(bytes.NewReader(prefixBytes), br)
				cachedProc = &procInfo
			}
		}
	}

	// 2. Domain-based routing (from enabled Series) for unpinned apps such as browsers
	if len(domainGroups) > 0 && passthroughHost == "" {
		br := bufio.NewReaderSize(client, 8192)
		_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
		first, peekErr := br.Peek(1)
		if peekErr == nil && len(first) == 1 {
			if first[0] == 0x05 {
				handled := d.handleSOCKS5DomainDispatch(client, br, clientPort, bypassDomains, domainGroups, proxies, socksPort, httpPort, useLo2)
				if handled {
					return
				}
				_ = client.SetReadDeadline(time.Time{})
				clientReader = br
			} else if first[0] != 0x04 {
				prefixBytes, host := peekHTTPProxyHost(br)
				passthroughHost = host
				_ = client.SetReadDeadline(time.Time{})
				clientReader = io.MultiReader(bytes.NewReader(prefixBytes), br)
				if host != "" && !model.MatchDomainSuffixList(host, bypassDomains) {
					if matched, grp := model.MatchDomain(host, domainGroups); matched {
						pinfo := procmap.LookupClientProcess(clientPort)
						candidates := d.ResolveResidentialCandidates(proxies, grp.ProxyID, grp.BackupProxyID)
						effFailMode := model.EffectiveSeriesFailMode(grp.FailMode)
						handled := d.dispatchResidentialHTTPWithFailover(
							client, br, prefixBytes, candidates, grp.ProxyID, effFailMode,
							"domain", grp.SeriesID, grp.SeriesName, host, host, pinfo,
						)
						if handled {
							return
						}
						cachedProc = &pinfo
					}
				}
			} else {
				_ = client.SetReadDeadline(time.Time{})
				if socksPort > 0 {
					targetPort = socksPort
				}
				clientReader = br
			}
		} else {
			_ = client.SetReadDeadline(time.Time{})
			clientReader = br
		}
	} else if len(domainGroups) == 0 && passthroughHost == "" && targetPort > 0 {
		br := bufio.NewReaderSize(client, 8192)
		_ = client.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		if b, err := br.Peek(1); err == nil && len(b) == 1 {
			if b[0] == 0x04 || b[0] == 0x05 {
				if socksPort > 0 {
					targetPort = socksPort
				}
				_ = client.SetReadDeadline(time.Time{})
				clientReader = br
			} else {
				prefixBytes, host := peekHTTPProxyHost(br)
				passthroughHost = host
				_ = client.SetReadDeadline(time.Time{})
				clientReader = io.MultiReader(bytes.NewReader(prefixBytes), br)
			}
		} else {
			_ = client.SetReadDeadline(time.Time{})
			clientReader = br
		}
	}

	if targetPort <= 0 {
		return
	}
	d.passthroughHits.Add(1)
	var pinfo procmap.ProcessInfo
	if cachedProc != nil {
		pinfo = *cachedProc
	} else {
		pinfo = procmap.LookupClientProcess(clientPort)
	}
	dialer := net.Dialer{Timeout: 5 * time.Second}
	if useLo2 {
		dialer.LocalAddr = &net.TCPAddr{IP: net.IPv4(127, 0, 0, 2), Port: 0}
	}
	upstream, err := dialer.Dial("tcp4", "127.0.0.1:"+strconv.Itoa(targetPort))
	if err != nil {
		return
	}
	var upPort uint16
	if la, ok := upstream.LocalAddr().(*net.TCPAddr); ok {
		upPort = uint16(la.Port)
	}
	meta := d.registerPassthroughPort(upPort, passthroughHost, pinfo)
	d.trackPassthrough(client, upstream, true)
	defer func() {
		d.trackPassthrough(client, upstream, false)
		_ = upstream.Close()
		d.finishPassthroughPort(upPort, meta)
	}()
	pipeBidirectional(client, upstream, clientReader)
}

func (d *Dispatcher) trackPassthrough(c1, c2 net.Conn, add bool) {
	d.ptMu.Lock()
	defer d.ptMu.Unlock()
	if d.ptConns == nil {
		d.ptConns = map[net.Conn]struct{}{}
	}
	if add {
		d.ptConns[c1] = struct{}{}
		d.ptConns[c2] = struct{}{}
	} else {
		delete(d.ptConns, c1)
		delete(d.ptConns, c2)
	}
}

// ClosePassthroughConnections closes idle/pooled passthrough connections so browsers cut over immediately when switching nodes/modes.
// Forced-direct bypass connections (trackForcedDirect) are strictly excluded so switching Clash nodes never drops direct apps/games.
func (d *Dispatcher) ClosePassthroughConnections() {
	d.ptMu.Lock()
	conns := make([]net.Conn, 0, len(d.ptConns))
	for c := range d.ptConns {
		conns = append(conns, c)
	}
	d.ptConns = map[net.Conn]struct{}{}
	d.ptMu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

func (d *Dispatcher) trackForcedDirect(c1, c2 net.Conn, add bool) {
	d.ptMu.Lock()
	defer d.ptMu.Unlock()
	if d.directConns == nil {
		d.directConns = map[net.Conn]struct{}{}
	}
	if add {
		d.directConns[c1] = struct{}{}
		d.directConns[c2] = struct{}{}
	} else {
		delete(d.directConns, c1)
		delete(d.directConns, c2)
	}
}

func (d *Dispatcher) closeForcedDirectConnections() {
	d.ptMu.Lock()
	conns := make([]net.Conn, 0, len(d.directConns))
	for c := range d.directConns {
		conns = append(conns, c)
	}
	d.directConns = map[net.Conn]struct{}{}
	d.ptMu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

func headerHasToken(values []string, want string) bool {
	for _, raw := range values {
		for _, part := range strings.Split(raw, ",") {
			if strings.EqualFold(strings.TrimSpace(part), want) {
				return true
			}
		}
	}
	return false
}

func isHTTPUpgradeRequest(req *http.Request) bool {
	if req == nil || strings.TrimSpace(req.Header.Get("Upgrade")) == "" {
		return false
	}
	return headerHasToken(req.Header.Values("Connection"), "upgrade") ||
		headerHasToken(req.Header.Values("Proxy-Connection"), "upgrade")
}

func (d *Dispatcher) handleForcedDirectBypass(client net.Conn, pinfo procmap.ProcessInfo, entry model.SeriesApp, physNIC string) {
	br := bufio.NewReaderSize(client, 32*1024)
	_ = client.SetReadDeadline(time.Now().Add(5 * time.Second))
	first, err := br.Peek(1)
	if err != nil || len(first) == 0 {
		return
	}

	dispName := strings.TrimSpace(pinfo.ProcessName)
	if dispName == "" {
		dispName = strings.TrimSpace(entry.AppName)
	}
	iconPath := strings.TrimSpace(pinfo.AppBundlePath)
	if iconPath == "" && !model.IsBareProcessName(entry.AppPath) {
		iconPath = strings.TrimSpace(entry.AppPath)
	}
	exitLabel := "直连"
	if physNIC != "" {
		exitLabel = "直连 (" + physNIC + ")"
	}

	if first[0] == 0x05 {
		d.handleForcedDirectSOCKS5(client, br, pinfo.PID, dispName, iconPath, exitLabel)
		return
	}

	tr := d.directTransport()
	var lastRecordedHost string

	for reqIdx := 0; ; reqIdx++ {
		if reqIdx > 0 {
			_ = client.SetReadDeadline(time.Now().Add(90 * time.Second))
			if _, pErr := br.Peek(1); pErr != nil {
				return
			}
			_ = client.SetReadDeadline(time.Now().Add(15 * time.Second))
		}
		req, rErr := http.ReadRequest(br)
		_ = client.SetReadDeadline(time.Time{})
		if rErr != nil {
			return
		}

		if strings.EqualFold(req.Method, http.MethodConnect) {
			authority := strings.TrimSpace(req.Host)
			if authority == "" {
				authority = strings.TrimSpace(req.URL.Host)
			}
			if authority == "" {
				return
			}
			targetAddr := authority
			if _, _, sErr := net.SplitHostPort(targetAddr); sErr != nil {
				targetAddr = net.JoinHostPort(strings.Trim(targetAddr, "[]"), "443")
			}
			hostLabel := stripPortFromHost(authority)
			if hostLabel == "" {
				hostLabel = targetAddr
			}
			upstream, dErr := net.DialTimeout("tcp", targetAddr, 10*time.Second)
			if dErr != nil {
				_, _ = io.WriteString(client, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
				return
			}
			d.RecordGeneralHit("direct", "强制直连", dispName, iconPath, hostLabel, exitLabel, pinfo.PID)
			d.trackForcedDirect(client, upstream, true)
			defer func() {
				d.trackForcedDirect(client, upstream, false)
				_ = upstream.Close()
			}()
			if _, wErr := io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); wErr != nil {
				return
			}
			pipeBidirectional(client, upstream, br)
			return
		}

		// Standard HTTP proxy request (supports persistent HTTP/1.1 Keep-Alive, pipelined requests,
		// cross-host CDN redirects on the same proxy socket, and HTTP Upgrade tunnels such as WebSocket).
		authority := strings.TrimSpace(req.URL.Host)
		if authority == "" {
			authority = strings.TrimSpace(req.Host)
		}
		if authority == "" {
			return
		}
		scheme := "http"
		defaultPort := "80"
		if strings.EqualFold(req.URL.Scheme, "https") {
			scheme = "https"
			defaultPort = "443"
		}
		targetAddr := authority
		if _, _, sErr := net.SplitHostPort(targetAddr); sErr != nil {
			targetAddr = net.JoinHostPort(strings.Trim(targetAddr, "[]"), defaultPort)
		}
		hostHdr := strings.TrimSpace(req.Host)
		if hostHdr == "" {
			hostHdr = authority
		}
		hostLabel := stripPortFromHost(hostHdr)
		if hostLabel == "" {
			hostLabel = stripPortFromHost(authority)
		}
		if hostLabel == "" {
			hostLabel = targetAddr
		}

		if isHTTPUpgradeRequest(req) {
			upstream, dErr := net.DialTimeout("tcp", targetAddr, 10*time.Second)
			if dErr != nil {
				_, _ = io.WriteString(client, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
				return
			}
			d.RecordGeneralHit("direct", "强制直连", dispName, iconPath, hostLabel, exitLabel, pinfo.PID)
			d.trackForcedDirect(client, upstream, true)
			defer func() {
				d.trackForcedDirect(client, upstream, false)
				_ = upstream.Close()
			}()
			req.RequestURI = ""
			req.Host = hostHdr
			if !headerHasToken(req.Header.Values("Connection"), "upgrade") {
				req.Header.Set("Connection", "Upgrade")
			}
			req.Header.Del("Proxy-Connection")
			req.Header.Del("Proxy-Authorization")
			req.Header.Del("Proxy-Authenticate")
			if wErr := req.Write(upstream); wErr != nil {
				return
			}
			pipeBidirectional(client, upstream, br)
			return
		}

		wantClose := req.Close ||
			headerHasToken(req.Header.Values("Proxy-Connection"), "close") ||
			headerHasToken(req.Header.Values("Connection"), "close")

		outReq := req.Clone(context.Background())
		outReq.RequestURI = ""
		outReq.Close = false
		if outReq.ContentLength == 0 && len(outReq.TransferEncoding) == 0 {
			outReq.Body = nil
		}
		outReq.URL.Scheme = scheme
		outReq.URL.Host = authority
		if outReq.URL.Path == "" && outReq.URL.Opaque == "" {
			outReq.URL.Path = "/"
		}
		outReq.Host = hostHdr
		outReq.Header.Del("Proxy-Connection")
		outReq.Header.Del("Proxy-Authorization")
		outReq.Header.Del("Proxy-Authenticate")
		if headerHasToken(outReq.Header.Values("Connection"), "close") {
			outReq.Header.Del("Connection")
		}

		resp, dErr := tr.RoundTrip(outReq)
		if req.Body != nil {
			_ = req.Body.Close()
		}
		if dErr != nil {
			_, _ = io.WriteString(client, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
			return
		}
		if reqIdx == 0 || hostLabel != lastRecordedHost {
			d.RecordGeneralHit("direct", "强制直连", dispName, iconPath, hostLabel, exitLabel, pinfo.PID)
			lastRecordedHost = hostLabel
		}
		resp.Header.Del("Proxy-Connection")
		if wantClose {
			resp.Close = true
			resp.Header.Set("Connection", "close")
		}
		wErr := resp.Write(client)
		_ = resp.Body.Close()
		if wErr != nil || wantClose || resp.Close {
			return
		}
	}
}

func (d *Dispatcher) handleForcedDirectSOCKS5(
	client net.Conn,
	br *bufio.Reader,
	pid int,
	dispName, iconPath, exitLabel string,
) {
	var hdr [2]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil || hdr[0] != 0x05 || hdr[1] == 0 {
		return
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}
	supportsNoAuth := false
	for _, m := range methods {
		if m == 0x00 {
			supportsNoAuth = true
			break
		}
	}
	if !supportsNoAuth {
		_, _ = client.Write([]byte{0x05, 0xFF})
		return
	}
	if _, err := client.Write([]byte{0x05, 0x00}); err != nil {
		return
	}

	var reqHdr [4]byte
	if _, err := io.ReadFull(br, reqHdr[:]); err != nil {
		return
	}
	var host string
	switch reqHdr[3] {
	case 0x01:
		var ip4 [4]byte
		if _, err := io.ReadFull(br, ip4[:]); err != nil {
			return
		}
		host = net.IP(ip4[:]).String()
	case 0x03:
		var l [1]byte
		if _, err := io.ReadFull(br, l[:]); err != nil {
			return
		}
		dom := make([]byte, l[0])
		if _, err := io.ReadFull(br, dom); err != nil {
			return
		}
		host = string(dom)
	case 0x04:
		var ip6 [16]byte
		if _, err := io.ReadFull(br, ip6[:]); err != nil {
			return
		}
		host = net.IP(ip6[:]).String()
	default:
		_, _ = client.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	var pBytes [2]byte
	if _, err := io.ReadFull(br, pBytes[:]); err != nil {
		return
	}
	_ = client.SetReadDeadline(time.Time{})

	if reqHdr[1] != 0x01 {
		_, _ = client.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	dstPort := int(pBytes[0])<<8 | int(pBytes[1])
	targetAddr := net.JoinHostPort(host, strconv.Itoa(dstPort))
	upstream, dErr := net.DialTimeout("tcp", targetAddr, 10*time.Second)
	if dErr != nil {
		_, _ = client.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	if _, wErr := client.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); wErr != nil {
		_ = upstream.Close()
		return
	}
	hostLabel := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if hostLabel == "" {
		hostLabel = targetAddr
	}
	d.RecordGeneralHit("direct", "强制直连", dispName, iconPath, hostLabel, exitLabel, pid)
	d.trackForcedDirect(client, upstream, true)
	defer func() {
		d.trackForcedDirect(client, upstream, false)
		_ = upstream.Close()
	}()
	pipeBidirectional(client, upstream, br)
}

func isSafeCNOrPrivateHost(host string, bypassDomains []string, domainGroups []model.DomainRuleGroup, customRules []model.ClashCustomRule, cnDomains []string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "" {
		return false
	}
	if h == "localhost" {
		return true
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast()
	}
	if model.MatchDomainSuffixList(h, bypassDomains) {
		return true
	}
	if matched, _ := model.MatchDomain(h, domainGroups); matched {
		return false
	}
	if model.MatchCustomDirectHost(h, customRules) {
		return true
	}
	return model.MatchCNDomain(h, cnDomains)
}

func (d *Dispatcher) handleSOCKS5DomainDispatch(
	client net.Conn,
	br *bufio.Reader,
	clientPort uint16,
	bypassDomains []string,
	domainGroups []model.DomainRuleGroup,
	proxies map[string]model.ResidentialProxy,
	socksPort, httpPort int,
	useLo2 bool,
) bool {
	var hdr [2]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil || hdr[0] != 0x05 || hdr[1] == 0 {
		return false
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(br, methods); err != nil {
		return false
	}
	supportsNoAuth := false
	for _, m := range methods {
		if m == 0x00 {
			supportsNoAuth = true
			break
		}
	}
	if !supportsNoAuth {
		_, _ = client.Write([]byte{0x05, 0xFF})
		return true
	}
	if _, err := client.Write([]byte{0x05, 0x00}); err != nil {
		return true
	}

	var reqHdr [4]byte
	if _, err := io.ReadFull(br, reqHdr[:]); err != nil {
		return true
	}
	var rawReq bytes.Buffer
	rawReq.Write(reqHdr[:])

	var host string
	switch reqHdr[3] {
	case 0x01:
		var ip4 [4]byte
		if _, err := io.ReadFull(br, ip4[:]); err != nil {
			return true
		}
		rawReq.Write(ip4[:])
		host = net.IP(ip4[:]).String()
	case 0x03:
		var l [1]byte
		if _, err := io.ReadFull(br, l[:]); err != nil {
			return true
		}
		dom := make([]byte, l[0])
		if _, err := io.ReadFull(br, dom); err != nil {
			return true
		}
		rawReq.WriteByte(l[0])
		rawReq.Write(dom)
		host = string(dom)
	case 0x04:
		var ip6 [16]byte
		if _, err := io.ReadFull(br, ip6[:]); err != nil {
			return true
		}
		rawReq.Write(ip6[:])
		host = net.IP(ip6[:]).String()
	default:
		return true
	}
	var pBytes [2]byte
	if _, err := io.ReadFull(br, pBytes[:]); err != nil {
		return true
	}
	rawReq.Write(pBytes[:])
	_ = client.SetReadDeadline(time.Time{})

	if reqHdr[1] == 0x01 && !model.MatchDomainSuffixList(host, bypassDomains) {
		if matched, grp := model.MatchDomain(host, domainGroups); matched {
			pinfo := procmap.LookupClientProcess(clientPort)
			candidates := d.ResolveResidentialCandidates(proxies, grp.ProxyID, grp.BackupProxyID)
			effFailMode := model.EffectiveSeriesFailMode(grp.FailMode)
			handled := d.dialResidentialSOCKS5Candidates(
				client, br, rawReq.Bytes(), candidates, grp.ProxyID, effFailMode,
				"domain", grp.SeriesID, grp.SeriesName, host, host, pinfo,
			)
			if handled {
				return true
			}
		}
	}

	fbPort := socksPort
	if fbPort <= 0 {
		fbPort = httpPort
	}
	if fbPort <= 0 {
		return true
	}
	d.passthroughHits.Add(1)
	pinfo := procmap.LookupClientProcess(clientPort)
	dialer := net.Dialer{Timeout: 5 * time.Second}
	if useLo2 {
		dialer.LocalAddr = &net.TCPAddr{IP: net.IPv4(127, 0, 0, 2), Port: 0}
	}
	upstream, err := dialer.Dial("tcp4", "127.0.0.1:"+strconv.Itoa(fbPort))
	if err != nil {
		return true
	}
	var upPort uint16
	if la, ok := upstream.LocalAddr().(*net.TCPAddr); ok {
		upPort = uint16(la.Port)
	}
	meta := d.registerPassthroughPort(upPort, host, pinfo)
	defer func() {
		_ = upstream.Close()
		d.finishPassthroughPort(upPort, meta)
	}()
	if !forwardSOCKS5Request(upstream, rawReq.Bytes()) {
		return true
	}
	pipeBidirectional(client, upstream, br)
	return true
}

func forwardSOCKS5Request(upstream net.Conn, rawReq []byte) bool {
	if _, err := upstream.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		return false
	}
	var resp [2]byte
	if _, err := io.ReadFull(upstream, resp[:]); err != nil || resp[0] != 0x05 || resp[1] != 0x00 {
		return false
	}
	_, err := upstream.Write(rawReq)
	return err == nil
}

// forwardSOCKS5AndReadReply negotiates SOCKS5 No-Auth with upstream, sends rawReq, and reads back the full
// SOCKS5 reply packet so callers can inspect REP==0x00 before forwarding the reply to the client.
func forwardSOCKS5AndReadReply(upstream net.Conn, rawReq []byte) ([]byte, bool) {
	_ = upstream.SetDeadline(time.Now().Add(8 * time.Second))
	defer upstream.SetDeadline(time.Time{})

	if _, err := upstream.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		return nil, false
	}
	var resp [2]byte
	if _, err := io.ReadFull(upstream, resp[:]); err != nil || resp[0] != 0x05 || resp[1] != 0x00 {
		return nil, false
	}
	if _, err := upstream.Write(rawReq); err != nil {
		return nil, false
	}
	var repHdr [4]byte
	if _, err := io.ReadFull(upstream, repHdr[:]); err != nil || repHdr[0] != 0x05 {
		return nil, false
	}
	var full bytes.Buffer
	full.Write(repHdr[:])
	switch repHdr[3] {
	case 0x01:
		var b [6]byte
		if _, err := io.ReadFull(upstream, b[:]); err != nil {
			return nil, false
		}
		full.Write(b[:])
	case 0x03:
		var l [1]byte
		if _, err := io.ReadFull(upstream, l[:]); err != nil {
			return nil, false
		}
		rest := make([]byte, int(l[0])+2)
		if _, err := io.ReadFull(upstream, rest); err != nil {
			return nil, false
		}
		full.WriteByte(l[0])
		full.Write(rest)
	case 0x04:
		var b [18]byte
		if _, err := io.ReadFull(upstream, b[:]); err != nil {
			return nil, false
		}
		full.Write(b[:])
	default:
		return nil, false
	}
	return full.Bytes(), repHdr[1] == 0x00
}

func (d *Dispatcher) dispatchPinnedSOCKS5WithFailover(
	client net.Conn,
	br *bufio.Reader,
	candidates []model.ResidentialProxy,
	primaryID, failMode, seriesID, seriesName, fallbackLabel string,
	pinfo procmap.ProcessInfo,
) (bool, io.Reader) {
	_ = client.SetReadDeadline(time.Now().Add(3 * time.Second))
	var hdr [2]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil || hdr[0] != 0x05 || hdr[1] == 0 {
		_ = client.SetReadDeadline(time.Time{})
		return true, br
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(br, methods); err != nil {
		_ = client.SetReadDeadline(time.Time{})
		return true, br
	}
	supportsNoAuth := false
	for _, m := range methods {
		if m == 0x00 {
			supportsNoAuth = true
			break
		}
	}
	if !supportsNoAuth {
		_, _ = client.Write([]byte{0x05, 0xFF})
		return true, br
	}
	if _, err := client.Write([]byte{0x05, 0x00}); err != nil {
		return true, br
	}
	var reqHdr [4]byte
	if _, err := io.ReadFull(br, reqHdr[:]); err != nil {
		return true, br
	}
	var rawReq bytes.Buffer
	rawReq.Write(reqHdr[:])
	var host string
	switch reqHdr[3] {
	case 0x01:
		var ip4 [4]byte
		if _, err := io.ReadFull(br, ip4[:]); err != nil {
			return true, br
		}
		rawReq.Write(ip4[:])
		host = net.IP(ip4[:]).String()
	case 0x03:
		var l [1]byte
		if _, err := io.ReadFull(br, l[:]); err != nil {
			return true, br
		}
		dom := make([]byte, l[0])
		if _, err := io.ReadFull(br, dom); err != nil {
			return true, br
		}
		rawReq.WriteByte(l[0])
		rawReq.Write(dom)
		host = string(dom)
	case 0x04:
		var ip6 [16]byte
		if _, err := io.ReadFull(br, ip6[:]); err != nil {
			return true, br
		}
		rawReq.Write(ip6[:])
		host = net.IP(ip6[:]).String()
	default:
		return true, br
	}
	var pBytes [2]byte
	if _, err := io.ReadFull(br, pBytes[:]); err != nil {
		return true, br
	}
	rawReq.Write(pBytes[:])
	_ = client.SetReadDeadline(time.Time{})

	label := host
	if label == "" {
		label = fallbackLabel
	}
	if d.dialResidentialSOCKS5Candidates(client, br, rawReq.Bytes(), candidates, primaryID, failMode, "app", seriesID, seriesName, host, label, pinfo) {
		return true, br
	}
	// FailMode == fallback_proxy and all residential nodes failed: reconstruct SOCKS5 handshake for in-clash
	var replay bytes.Buffer
	replay.Write([]byte{0x05, 0x01, 0x00})
	replay.Write(rawReq.Bytes())
	return false, io.MultiReader(&replay, br)
}

func (d *Dispatcher) dialResidentialSOCKS5Candidates(
	client net.Conn,
	br *bufio.Reader,
	rawReq []byte,
	candidates []model.ResidentialProxy,
	primaryID, failMode, matchType, seriesID, seriesName, host, targetLabel string,
	pinfo procmap.ProcessInfo,
) bool {
	for _, cand := range candidates {
		upstream, err := net.DialTimeout("tcp4", "127.0.0.1:"+strconv.Itoa(cand.LocalPort), 5*time.Second)
		if err != nil {
			d.MarkProxyUnhealthy(cand.ID, 60*time.Second)
			continue
		}
		replyBytes, ok := forwardSOCKS5AndReadReply(upstream, rawReq)
		if !ok {
			_ = upstream.Close()
			d.MarkProxyUnhealthy(cand.ID, 60*time.Second)
			continue
		}
		d.ClearProxyUnhealthy(cand.ID)
		exitLabel := cand.Name
		if primaryID != "" && cand.ID != primaryID {
			exitLabel = cand.Name + " [备用容灾]"
		}
		d.RecordCustomHit(matchType, seriesID, seriesName, pinfo.ProcessName, pinfo.AppBundlePath, targetLabel, exitLabel, pinfo.PID)
		var upPort uint16
		if la, ok := upstream.LocalAddr().(*net.TCPAddr); ok {
			upPort = uint16(la.Port)
		}
		d.RegisterResidentialPort(upPort, ResidentialPortMeta{
			MatchType:  matchType,
			SeriesID:   seriesID,
			SeriesName: seriesName,
			Host:       host,
			ProxyID:    cand.ID,
			ProxyName:  cand.Name,
			Proc:       pinfo,
		})
		defer func() {
			_ = upstream.Close()
			d.FinishResidentialPort(upPort)
		}()
		if _, err := client.Write(replyBytes); err != nil {
			return true
		}
		pipeBidirectional(client, upstream, br)
		return true
	}

	if failMode == model.SeriesFailModeFallbackProxy {
		return false
	}
	d.RecordCustomHit(matchType, seriesID, seriesName, pinfo.ProcessName, pinfo.AppBundlePath, targetLabel, "防泄漏熔断阻断", pinfo.PID)
	_, _ = client.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	return true
}

func isHTTPConnectPrefix(prefixBytes []byte) bool {
	trimmed := bytes.TrimLeft(prefixBytes, " \t\r\n")
	return len(trimmed) >= 8 && strings.EqualFold(string(trimmed[:8]), "CONNECT ")
}

func (d *Dispatcher) dispatchResidentialHTTPWithFailover(
	client net.Conn,
	br *bufio.Reader,
	prefixBytes []byte,
	candidates []model.ResidentialProxy,
	primaryID, failMode, matchType, seriesID, seriesName, host, targetLabel string,
	pinfo procmap.ProcessInfo,
) bool {
	needVerify := len(candidates) > 1 || failMode == model.SeriesFailModeFallbackProxy
	isConnect := isHTTPConnectPrefix(prefixBytes)

	for _, cand := range candidates {
		upstream, err := net.DialTimeout("tcp4", "127.0.0.1:"+strconv.Itoa(cand.LocalPort), 5*time.Second)
		if err != nil {
			d.MarkProxyUnhealthy(cand.ID, 60*time.Second)
			continue
		}

		// Fast path when only 1 candidate in strict mode and no HTTP prefix was buffered
		if !needVerify || len(prefixBytes) == 0 {
			exitLabel := cand.Name
			if primaryID != "" && cand.ID != primaryID {
				exitLabel = cand.Name + " [备用容灾]"
			}
			d.RecordCustomHit(matchType, seriesID, seriesName, pinfo.ProcessName, pinfo.AppBundlePath, targetLabel, exitLabel, pinfo.PID)
			var upPort uint16
			if la, ok := upstream.LocalAddr().(*net.TCPAddr); ok {
				upPort = uint16(la.Port)
			}
			d.RegisterResidentialPort(upPort, ResidentialPortMeta{
				MatchType:  matchType,
				SeriesID:   seriesID,
				SeriesName: seriesName,
				Host:       host,
				ProxyID:    cand.ID,
				ProxyName:  cand.Name,
				Proc:       pinfo,
			})
			defer func() {
				_ = upstream.Close()
				d.FinishResidentialPort(upPort)
			}()
			var reader io.Reader = br
			if len(prefixBytes) > 0 {
				reader = io.MultiReader(bytes.NewReader(prefixBytes), br)
			}
			pipeBidirectional(client, upstream, reader)
			return true
		}

		// Verified path: send buffered HTTP CONNECT / HTTP request headers and check upstream gateway status
		_ = upstream.SetDeadline(time.Now().Add(8 * time.Second))
		if _, wErr := upstream.Write(prefixBytes); wErr != nil {
			_ = upstream.Close()
			d.MarkProxyUnhealthy(cand.ID, 60*time.Second)
			continue
		}
		upBr := bufio.NewReaderSize(upstream, 8192)
		statusLine, rErr := upBr.ReadBytes('\n')
		_ = upstream.SetDeadline(time.Time{})
		if rErr != nil || len(statusLine) == 0 {
			_ = upstream.Close()
			d.MarkProxyUnhealthy(cand.ID, 60*time.Second)
			continue
		}
		if isConnect {
			fields := strings.Fields(string(statusLine))
			// sing-box mixed inbound returns 502/503/504 when residential SOCKS5/HTTP outbound dial fails
			if len(fields) >= 2 && (fields[1] == "502" || fields[1] == "503" || fields[1] == "504" || fields[1] == "500") {
				_ = upstream.Close()
				d.MarkProxyUnhealthy(cand.ID, 60*time.Second)
				continue
			}
		}

		d.ClearProxyUnhealthy(cand.ID)
		exitLabel := cand.Name
		if primaryID != "" && cand.ID != primaryID {
			exitLabel = cand.Name + " [备用容灾]"
		}
		d.RecordCustomHit(matchType, seriesID, seriesName, pinfo.ProcessName, pinfo.AppBundlePath, targetLabel, exitLabel, pinfo.PID)
		var upPort uint16
		if la, ok := upstream.LocalAddr().(*net.TCPAddr); ok {
			upPort = uint16(la.Port)
		}
		d.RegisterResidentialPort(upPort, ResidentialPortMeta{
			MatchType:  matchType,
			SeriesID:   seriesID,
			SeriesName: seriesName,
			Host:       host,
			ProxyID:    cand.ID,
			ProxyName:  cand.Name,
			Proc:       pinfo,
		})
		defer func() {
			_ = upstream.Close()
			d.FinishResidentialPort(upPort)
		}()
		if _, wErr := client.Write(statusLine); wErr != nil {
			return true
		}
		if buffered := upBr.Buffered(); buffered > 0 {
			peeked, _ := upBr.Peek(buffered)
			if len(peeked) > 0 {
				_, _ = client.Write(peeked)
				_, _ = upBr.Discard(len(peeked))
			}
		}
		pipeBidirectional(client, upstream, br)
		return true
	}

	if failMode == model.SeriesFailModeFallbackProxy {
		return false
	}
	d.RecordCustomHit(matchType, seriesID, seriesName, pinfo.ProcessName, pinfo.AppBundlePath, targetLabel, "防泄漏熔断阻断", pinfo.PID)
	_, _ = io.WriteString(client, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
	return true
}

func peekHTTPProxyHost(br *bufio.Reader) ([]byte, string) {
	var buf bytes.Buffer
	var reqTargetHost, hostHeader string
	lineIdx := 0
	for buf.Len() < 8192 {
		line, err := br.ReadBytes('\n')
		if len(line) > 0 {
			buf.Write(line)
			trimmed := strings.TrimRight(string(line), "\r\n")
			if lineIdx == 0 {
				fields := strings.Fields(trimmed)
				if len(fields) >= 2 {
					if strings.EqualFold(fields[0], "CONNECT") {
						reqTargetHost = stripPortFromHost(fields[1])
					} else if strings.Contains(fields[1], "://") {
						if u, uErr := url.Parse(fields[1]); uErr == nil && u.Hostname() != "" {
							reqTargetHost = strings.ToLower(u.Hostname())
						}
					}
				}
			} else if trimmed == "" {
				break
			} else if len(trimmed) > 5 && strings.EqualFold(trimmed[:5], "host:") {
				hostHeader = stripPortFromHost(strings.TrimSpace(trimmed[5:]))
			}
			lineIdx++
		}
		if err != nil {
			break
		}
	}
	host := reqTargetHost
	if host == "" {
		host = hostHeader
	}
	return buf.Bytes(), host
}

func stripPortFromHost(v string) string {
	v = strings.TrimSpace(v)
	if h, _, err := net.SplitHostPort(v); err == nil {
		v = h
	}
	return strings.ToLower(strings.Trim(v, "[]"))
}

func (d *Dispatcher) registerPassthroughPort(upPort uint16, host string, proc procmap.ProcessInfo) *PassthroughPortMeta {
	if upPort == 0 {
		return nil
	}
	meta := &PassthroughPortMeta{
		Host: host,
		Proc: proc,
	}
	now := time.Now().Unix()
	d.ptMu.Lock()
	if d.ptPortMeta == nil {
		d.ptPortMeta = map[uint16]*PassthroughPortMeta{}
	}
	// Prune stale closed entries older than 6 seconds
	if len(d.ptPortMeta) > 256 {
		for k, v := range d.ptPortMeta {
			if v.ClosedAtUnix > 0 && now-v.ClosedAtUnix > 6 {
				delete(d.ptPortMeta, k)
			}
		}
	}
	d.ptPortMeta[upPort] = meta
	d.ptMu.Unlock()
	return meta
}

func (d *Dispatcher) finishPassthroughPort(upPort uint16, meta *PassthroughPortMeta) {
	if meta == nil {
		return
	}
	d.ptMu.Lock()
	seen := meta.SeenByKernel
	meta.ClosedAtUnix = time.Now().Unix()
	d.ptMu.Unlock()

	if !seen && meta.Host != "" {
		d.mu.RLock()
		fn := d.onShortPassthrough
		d.mu.RUnlock()
		if fn != nil {
			fn(meta.Host, meta.Proc)
		}
	}
}

// ResolvePassthroughPort returns the original client ProcessInfo for a local Dispatcher->sing-box socket port
// and marks it as seen by sing-box so short-lived fallback won't duplicate it.
func (d *Dispatcher) ResolvePassthroughPort(upPort uint16) (procmap.ProcessInfo, bool) {
	if upPort == 0 {
		return procmap.ProcessInfo{}, false
	}
	d.ptMu.Lock()
	defer d.ptMu.Unlock()
	meta, ok := d.ptPortMeta[upPort]
	if !ok || meta == nil {
		return procmap.ProcessInfo{}, false
	}
	meta.SeenByKernel = true
	return meta.Proc, true
}

func (d *Dispatcher) RegisterResidentialPort(upPort uint16, meta ResidentialPortMeta) {
	if upPort == 0 {
		return
	}
	now := time.Now().Unix()
	cp := meta
	d.ptMu.Lock()
	if d.resPortMeta == nil {
		d.resPortMeta = map[uint16]*ResidentialPortMeta{}
	}
	if len(d.resPortMeta) > 256 {
		for k, v := range d.resPortMeta {
			if v.ClosedAtUnix > 0 && now-v.ClosedAtUnix > 12 {
				delete(d.resPortMeta, k)
			}
		}
	}
	d.resPortMeta[upPort] = &cp
	d.ptMu.Unlock()
}

func (d *Dispatcher) FinishResidentialPort(upPort uint16) {
	if upPort == 0 {
		return
	}
	d.ptMu.Lock()
	if meta, ok := d.resPortMeta[upPort]; ok && meta != nil {
		meta.ClosedAtUnix = time.Now().Unix()
	}
	d.ptMu.Unlock()
}

func (d *Dispatcher) ResolveResidentialPort(upPort uint16) (ResidentialPortMeta, bool) {
	if upPort == 0 {
		return ResidentialPortMeta{}, false
	}
	d.ptMu.Lock()
	defer d.ptMu.Unlock()
	meta, ok := d.resPortMeta[upPort]
	if !ok || meta == nil {
		return ResidentialPortMeta{}, false
	}
	return *meta, true
}

func (d *Dispatcher) RecordCustomHit(matchType, seriesID, seriesName, sourceApp, sourceIcon, target, proxyName string, pid int) {
	seq := d.eventSeq.Add(1)
	d.pinnedHits.Add(1)
	d.mu.Lock()
	defer d.mu.Unlock()
	if seriesID != "" {
		d.ruleHits[seriesID]++
	}
	ev := RecentEvent{
		Seq:        seq,
		Category:   "residential",
		Time:       time.Now().Format("15:04:05"),
		MatchType:  matchType,
		SeriesID:   seriesID,
		SeriesName: seriesName,
		SourceApp:  sourceApp,
		SourceIcon: sourceIcon,
		Target:     target,
		ProxyName:  proxyName,
		PID:        pid,
	}
	d.recent = append([]RecentEvent{ev}, d.recent...)
	if len(d.recent) > 120 {
		d.recent = d.recent[:120]
	}
}

// RecordGeneralHit appends a general proxy ("proxy") or direct ("direct") connection into its isolated ring buffer.
func (d *Dispatcher) RecordGeneralHit(category, ruleLabel, sourceApp, sourceIcon, target, exitName string, pid int) {
	seq := d.eventSeq.Add(1)
	if category == "direct" {
		d.directHits.Add(1)
	} else {
		category = "proxy"
		d.proxyHits.Add(1)
	}
	ev := RecentEvent{
		Seq:        seq,
		Category:   category,
		Time:       time.Now().Format("15:04:05"),
		MatchType:  category,
		SeriesName: ruleLabel,
		SourceApp:  sourceApp,
		SourceIcon: sourceIcon,
		Target:     target,
		ProxyName:  exitName,
		PID:        pid,
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if category == "direct" {
		d.directRecent = append([]RecentEvent{ev}, d.directRecent...)
		if len(d.directRecent) > 120 {
			d.directRecent = d.directRecent[:120]
		}
	} else {
		d.proxyRecent = append([]RecentEvent{ev}, d.proxyRecent...)
		if len(d.proxyRecent) > 120 {
			d.proxyRecent = d.proxyRecent[:120]
		}
	}
}

func pipeBidirectional(client, upstream net.Conn, clientReader io.Reader) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(upstream, clientReader)
		if tc, ok := upstream.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(client, upstream)
		if tc, ok := client.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	wg.Wait()
}
