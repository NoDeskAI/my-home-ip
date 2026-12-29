package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"my-home-ip/internal/intercept"
	"my-home-ip/internal/model"
	"my-home-ip/internal/netenv"
	"my-home-ip/internal/procmap"
	"my-home-ip/internal/singbox"
)

const DaemonVersion = "3.0.10"

func defaultPhysNICFallback() string {
	if runtime.GOOS == "windows" {
		return "Ethernet"
	}
	return "en0"
}

type clashQuarantineEntry struct {
	untilUnix      int64
	strikes        int
	lastStrikeUnix int64
}

type Server struct {
	store      *model.Store
	sb         *singbox.Manager
	pf         *intercept.PFManager
	disp       *intercept.Dispatcher
	bridge     *intercept.SNIBridge
	userHome   string
	privileged bool

	mu                  sync.Mutex
	reconcileMu         sync.Mutex
	subRefreshMu        sync.Mutex
	autoTransitMu       sync.Mutex
	autoTransitWakeCh   chan struct{}
	lastAutoTransitUnix atomic.Int64
	autoClashMu         sync.Mutex
	autoClashWakeCh     chan struct{}
	lastAutoClashUnix   atomic.Int64
	clashQuarantineMu   sync.Mutex
	clashQuarantine     map[string]clashQuarantineEntry
	clashWarmBackups    []string
	directDNSWakeCh     chan struct{}
	dohUnreachable      atomic.Bool
	dohNetworkChanged   atomic.Bool
	dohFailStreak       atomic.Int32
	connSampleMu        sync.Mutex
	seenConnIDs         map[string]int64
	lastSampleMs        int64
	monitor             *MonitorTracker
	updater             *Updater
	lastError           string
	lastPhysicalNIC     string
	lastPhysicalIPv4    string
	bootingCh           chan struct{}
	stopCh              chan struct{}
}

func NewServer(store *model.Store, singboxBin, userHome string) *Server {
	priv := netenv.IsPrivileged()
	sb := singbox.NewManagerWithHint(singbox.FindBinary(singboxBin), singboxBin, store.Dir(), priv)
	uid, gid := store.Owner()
	sb.SetOwner(uid, gid)
	disp := intercept.NewDispatcher()
	bridge := intercept.NewSNIBridge(func(seriesID, seriesName, sourceApp, sourceIcon, target, proxyName string) {
		disp.RecordCustomHit("tun", seriesID, seriesName, sourceApp, sourceIcon, target, proxyName, 0)
	})
	bridge.SetDispatcher(disp)
	s := &Server{
		store:       store,
		sb:          sb,
		pf:          intercept.NewPFManager(),
		disp:        disp,
		bridge:      bridge,
		userHome:    userHome,
		privileged:  priv,
		seenConnIDs:       map[string]int64{},
		monitor:           newMonitorTracker(),
		autoTransitWakeCh: make(chan struct{}, 1),
		autoClashWakeCh:   make(chan struct{}, 1),
		clashQuarantine:   map[string]clashQuarantineEntry{},
		directDNSWakeCh:   make(chan struct{}, 1),
		stopCh:            make(chan struct{}),
	}
	s.updater = newUpdater(s)
	disp.SetShortPassthroughHandler(s.handleShortPassthrough)
	disp.SetHealthChangeHandler(s.syncSeriesFailoverState)
	return s
}

func (s *Server) syncSeriesFailoverState() {
	cfg := s.store.Snapshot()
	hasClash := cfg.Clash.Enabled && len(cfg.Clash.Nodes) > 0
	s.sb.SyncSeriesFailovers(cfg.Series, cfg.Proxies, s.disp.UnhealthyProxySet(), hasClash)
}

func (s *Server) Updater() *Updater {
	return s.updater
}

// PrepareAsyncBoot marks the server as performing its initial asynchronous Reconcile so /api/ping
// responds immediately (<1ms) while /api/status waits cleanly until initial kernel startup completes.
func (s *Server) PrepareAsyncBoot() {
	s.mu.Lock()
	if s.bootingCh == nil {
		s.bootingCh = make(chan struct{})
	}
	s.mu.Unlock()
}

func (s *Server) markBootComplete() {
	s.mu.Lock()
	if s.bootingCh != nil {
		close(s.bootingCh)
		s.bootingCh = nil
	}
	s.mu.Unlock()
}

func (s *Server) StartBackgroundWatcher() error {
	err := s.Reconcile()
	s.markBootComplete()
	if err != nil {
		var tunErr *singbox.TUNStartError
		if !errors.As(err, &tunErr) {
			s.setLastError(err.Error())
		}
	}
	go func() {
		ticker := time.NewTicker(1000 * time.Millisecond)
		defer ticker.Stop()
		ticks := 0
		for {
			select {
			case <-s.stopCh:
				return
			case <-ticker.C:
				ticks++
				if ticks%3 == 0 {
					if err := s.Reconcile(); err != nil {
						var tunErr *singbox.TUNStartError
						if !errors.As(err, &tunErr) {
							s.setLastError(err.Error())
						}
					}
				}
				s.sampleMonitorTick()
			}
		}
	}()
	go s.subscriptionAutoRefreshLoop()
	go s.autoTransitRefreshLoop()
	go s.clashAutoRefreshLoop()
	go s.directDNSPatrolLoop()
	go s.updateAutoCheckLoop()
	return nil
}

func (s *Server) wakeDirectDNSLoop() {
	select {
	case s.directDNSWakeCh <- struct{}{}:
	default:
	}
}

func (s *Server) directDNSPatrolLoop() {
	initialProbed := false
	waitDur := 1500 * time.Millisecond

	for {
		timer := time.NewTimer(waitDur)
		select {
		case <-s.stopCh:
			timer.Stop()
			return
		case <-s.directDNSWakeCh:
			timer.Stop()
		case <-timer.C:
		}

		cfg := s.store.Snapshot()
		if model.EffectiveDirectDNSMode(cfg) != model.DirectDNSModeAuto {
			s.dohFailStreak.Store(0)
			waitDur = 60 * time.Second
			continue
		}

		s.mu.Lock()
		physNIC := s.lastPhysicalNIC
		s.mu.Unlock()
		if physNIC == "" {
			env := netenv.Detect(21899, 21999, s.userHome)
			physNIC = env.PhysicalInterface
			if physNIC != "" {
				s.mu.Lock()
				s.lastPhysicalNIC = physNIC
				s.lastPhysicalIPv4 = env.PhysicalIPv4
				s.mu.Unlock()
			}
		}

		ok := netenv.ProbeDirectDoH(context.Background(), physNIC)
		netSwitched := s.dohNetworkChanged.Swap(false)
		firstRun := !initialProbed
		initialProbed = true

		if ok {
			s.dohFailStreak.Store(0)
			if s.dohUnreachable.Swap(false) {
				_ = s.Reconcile()
				netenv.FlushSystemDNSCache()
			}
			waitDur = 60 * time.Second
			continue
		}

		streak := s.dohFailStreak.Add(1)
		// Degrade immediately on initial boot into a Captive Portal/restricted LAN or right after a physical NIC/Wi-Fi switch;
		// during steady-state operation on the same NIC, require 2 consecutive failures (with a fast 4s confirm retry) to avoid WinTun flap.
		if firstRun || netSwitched || streak >= 2 {
			if !s.dohUnreachable.Swap(true) {
				_ = s.Reconcile()
				netenv.FlushSystemDNSCache()
			}
			waitDur = 12 * time.Second
		} else {
			waitDur = 4 * time.Second
		}
	}
}

func (s *Server) wakeAutoTransitLoop() {
	select {
	case s.autoTransitWakeCh <- struct{}{}:
	default:
	}
}

func (s *Server) autoTransitRefreshLoop() {
	initWait := 4 * time.Second
	for _, p := range s.store.Snapshot().Proxies {
		if model.EffectiveTransitMode(p) == model.TransitModeAuto && (p.AutoTransitNodeID == "" || p.LastError != "") {
			initWait = 1200 * time.Millisecond
			break
		}
	}
	select {
	case <-s.stopCh:
		return
	case <-time.After(initWait):
	}
	s.runSilentAutoTransitPatrol()
	s.lastAutoTransitUnix.Store(time.Now().Unix())

	// Poll wall-clock every 15s (plus immediate wake on settings update) so macOS sleep/wake
	// and dynamic interval edits (1..240 min) take effect promptly without restarting the daemon.
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-s.stopCh:
			return
		case <-s.autoTransitWakeCh:
		case <-ticker.C:
		}
		intervalSec := int64(model.EffectiveAutoTransitIntervalMin(s.store.Snapshot())) * 60
		if time.Now().Unix()-s.lastAutoTransitUnix.Load() >= intervalSec {
			s.runSilentAutoTransitPatrol()
			s.lastAutoTransitUnix.Store(time.Now().Unix())
		}
	}
}

func (s *Server) runSilentAutoTransitPatrol() {
	bin := s.sb.BinPath()
	if bin == "" {
		return
	}
	if _, err := os.Stat(bin); err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 22*time.Second)
	defer cancel()
	_, _ = s.optimizeAutoTransitAll(ctx, "", false)
}

func (s *Server) triggerAutoTransitAsync() {
	bin := s.sb.BinPath()
	if bin == "" {
		return
	}
	if _, err := os.Stat(bin); err != nil {
		return
	}
	go func() {
		select {
		case <-s.stopCh:
			return
		default:
		}
		ctx, cancel := context.WithTimeout(context.Background(), 22*time.Second)
		defer cancel()
		_, _ = s.optimizeAutoTransitAll(ctx, "", false)
	}()
}

func (s *Server) optimizeAutoTransitAll(ctx context.Context, targetProxyID string, force bool) ([]map[string]any, error) {
	s.autoTransitMu.Lock()
	defer s.autoTransitMu.Unlock()
	s.lastAutoTransitUnix.Store(time.Now().Unix())

	snap := s.store.Snapshot()
	model.NormalizeClashConfig(&snap.Clash)
	if len(snap.Clash.Nodes) == 0 {
		return nil, errors.New("请先在「常规代理」导入可用订阅节点后再优选家宽前置")
	}
	var targets []model.ResidentialProxy
	for _, p := range snap.Proxies {
		if targetProxyID != "" && p.ID != targetProxyID {
			continue
		}
		if targetProxyID != "" || model.EffectiveTransitMode(p) == model.TransitModeAuto {
			targets = append(targets, p)
		}
	}
	if len(targets) == 0 {
		return nil, nil
	}

	s.mu.Lock()
	physNIC := s.lastPhysicalNIC
	s.mu.Unlock()
	if physNIC == "" {
		env := netenv.Detect(21899, 21999, s.userHome)
		physNIC = env.PhysicalInterface
		if physNIC != "" {
			s.mu.Lock()
			s.lastPhysicalNIC = physNIC
			s.mu.Unlock()
		}
	}
	if physNIC == "" {
		physNIC = defaultPhysNICFallback()
	}

	_, probeBin := singbox.EffectiveAvailableCore(snap, s.sb.HintBinPath(), s.sb.BinPath())
	if probeBin == "" {
		probeBin = s.sb.BinPath()
	}
	if probeBin == "" {
		probeBin = singbox.FindBinary("")
	}

	var results []map[string]any
	var lastErr error
	for _, p := range targets {
		if ctx.Err() != nil {
			return results, ctx.Err()
		}
		probeTarget := p
		if force {
			// Manual re-optimization picks the strictly lowest latency candidate without hysteresis lock
			probeTarget.AutoTransitNodeID = ""
		}
		now := time.Now().Format("15:04:05")
		dec, err := singbox.EvaluateOptimalClashTransit(ctx, probeBin, physNIC, probeTarget, snap.Clash.Nodes)
		if err != nil || !dec.Success {
			if ctx.Err() != nil {
				return results, ctx.Err()
			}
			errMsg := ""
			if err != nil {
				errMsg = err.Error()
				lastErr = err
			} else {
				errMsg = dec.Error
				lastErr = errors.New(dec.Error)
			}
			if errMsg != "" {
				_, _ = s.store.Update(func(c *model.AppConfig) error {
					for i := range c.Proxies {
						if c.Proxies[i].ID == p.ID {
							c.Proxies[i].LastError = errMsg
							c.Proxies[i].LastCheckedAt = now
							break
						}
					}
					return nil
				})
			}
			continue
		}
		s.monitor.ClearProxyRuntimeError(p.ID)
		s.disp.ClearProxyUnhealthy(p.ID)
		switched := p.AutoTransitNodeID != dec.WinnerNode.ID
		updated, uErr := s.store.Update(func(c *model.AppConfig) error {
			for i := range c.Proxies {
				if c.Proxies[i].ID == p.ID {
					c.Proxies[i].AutoTransitNodeID = dec.WinnerNode.ID
					c.Proxies[i].AutoTransitNodeName = dec.WinnerNode.Name
					c.Proxies[i].AutoTransitLatencyMs = dec.WinnerLatency
					c.Proxies[i].AutoTransitCheckedAt = now
					c.Proxies[i].LastLatencyMs = dec.WinnerLatency
					c.Proxies[i].LastCheckedAt = now
					c.Proxies[i].LastError = ""
					if dec.Probe.Success {
						if dec.Probe.ExitIP != "" {
							c.Proxies[i].LastExitIP = dec.Probe.ExitIP
						}
						if dec.Probe.Country != "" {
							c.Proxies[i].LastCountry = dec.Probe.Country
						}
						if dec.Probe.Colo != "" {
							c.Proxies[i].LastColo = dec.Probe.Colo
						}
					}
					break
				}
			}
			return nil
		})
		if uErr == nil {
			s.sb.SyncResidentialTransits(updated.Proxies, updated.Clash.Nodes)
		}
		results = append(results, map[string]any{
			"proxy_id":     p.ID,
			"proxy_name":   p.Name,
			"node_id":      dec.WinnerNode.ID,
			"node_name":    dec.WinnerNode.Name,
			"latency_ms":   dec.WinnerLatency,
			"switched":     switched,
			"tested_count": dec.TestedCount,
		})
	}
	if len(results) == 0 && lastErr != nil {
		return nil, lastErr
	}
	return results, nil
}

const clashAutoPatrolIntervalSec = 180 // 3 minutes wall-clock patrol for Clash automatic node selection

func (s *Server) wakeAutoClashLoop() {
	select {
	case s.autoClashWakeCh <- struct{}{}:
	default:
	}
}

// QuarantineClashNode temporarily isolates a failing Clash node ID and its shared (protocol, server, port) gateway
// with escalating cooldowns (3m -> 10m -> 20m on repeated failures within 15m).
func (s *Server) QuarantineClashNode(nodeID string, nodes []model.ClashNode) {
	if strings.TrimSpace(nodeID) == "" {
		return
	}
	nowUnix := time.Now().Unix()
	keys := []string{nodeID}
	for _, n := range nodes {
		if n.ID == nodeID {
			if ep := model.ClashNodeEndpointKey(n); ep != "" {
				keys = append(keys, ep)
			}
			break
		}
	}

	s.clashQuarantineMu.Lock()
	defer s.clashQuarantineMu.Unlock()
	if s.clashQuarantine == nil {
		s.clashQuarantine = map[string]clashQuarantineEntry{}
	}
	for k, ent := range s.clashQuarantine {
		if ent.untilUnix <= nowUnix && nowUnix-ent.lastStrikeUnix > 900 {
			delete(s.clashQuarantine, k)
		}
	}
	for _, k := range keys {
		prev := s.clashQuarantine[k]
		strikes := 1
		if prev.lastStrikeUnix > 0 && nowUnix-prev.lastStrikeUnix <= 900 {
			strikes = prev.strikes + 1
		}
		durSec := int64(180)
		if strikes == 2 {
			durSec = 600
		} else if strikes >= 3 {
			durSec = 1200
		}
		s.clashQuarantine[k] = clashQuarantineEntry{
			untilUnix:      nowUnix + durSec,
			strikes:        strikes,
			lastStrikeUnix: nowUnix,
		}
	}
}

// ClearClashQuarantine clears all temporary Clash node/gateway cooldown penalties.
func (s *Server) ClearClashQuarantine() {
	s.clashQuarantineMu.Lock()
	s.clashQuarantine = map[string]clashQuarantineEntry{}
	s.clashQuarantineMu.Unlock()
}

// ActiveClashQuarantineMap returns currently quarantined Clash node IDs and "protocol|server|port" keys.
func (s *Server) ActiveClashQuarantineMap(nowUnix int64) map[string]bool {
	s.clashQuarantineMu.Lock()
	defer s.clashQuarantineMu.Unlock()
	var out map[string]bool
	for k, ent := range s.clashQuarantine {
		if ent.untilUnix > nowUnix {
			if out == nil {
				out = map[string]bool{}
			}
			out[k] = true
		}
	}
	return out
}

// ActiveClashQuarantinedNodeCount counts how many nodes in `nodes` are currently isolated due to recent failures.
func (s *Server) ActiveClashQuarantinedNodeCount(nodes []model.ClashNode, nowUnix int64) int {
	if len(nodes) == 0 {
		return 0
	}
	q := s.ActiveClashQuarantineMap(nowUnix)
	if len(q) == 0 {
		return 0
	}
	cnt := 0
	for _, n := range nodes {
		if q[n.ID] || q[model.ClashNodeEndpointKey(n)] {
			cnt++
		}
	}
	return cnt
}

func (s *Server) clashAutoRefreshLoop() {
	initWait := 2500 * time.Millisecond
	snap0 := s.store.Snapshot()
	if snap0.Clash.Enabled && snap0.Clash.Mode != "direct" && model.IsClashAutoSelected(snap0.Clash) && snap0.Clash.AutoNodeID == "" {
		initWait = 1000 * time.Millisecond
	}
	select {
	case <-s.stopCh:
		return
	case <-time.After(initWait):
	}
	s.runSilentAutoClashPatrol()

	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-s.stopCh:
			return
		case <-s.autoClashWakeCh:
		case <-ticker.C:
		}
		snap := s.store.Snapshot()
		if !snap.Clash.Enabled || snap.Clash.Mode == "direct" || !model.IsClashAutoSelected(snap.Clash) || len(snap.Clash.Nodes) == 0 {
			continue
		}
		intervalSec := int64(clashAutoPatrolIntervalSec)
		if userSec := int64(model.EffectiveAutoTransitIntervalMin(snap)) * 60; userSec > 0 && userSec < intervalSec {
			intervalSec = userSec
		}
		if time.Now().Unix()-s.lastAutoClashUnix.Load() >= intervalSec {
			s.runSilentAutoClashPatrol()
		}
	}
}

func (s *Server) runSilentAutoClashPatrol() {
	snap := s.store.Snapshot()
	if !snap.Clash.Enabled || snap.Clash.Mode == "direct" || !model.IsClashAutoSelected(snap.Clash) || len(snap.Clash.Nodes) == 0 || !s.sb.Running() {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	_, _ = s.optimizeAutoClash(ctx, false)
}

func (s *Server) triggerAutoClashAsync(force bool) {
	go func() {
		select {
		case <-s.stopCh:
			return
		default:
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		_, _ = s.optimizeAutoClash(ctx, force)
	}()
}

// switchToWarmClashBackup performs Phase-A (<50ms) instant failover to a pre-verified warm backup node
// on a distinct gateway endpoint while Phase-B full dual-HTTPS probing runs asynchronously in the background.
func (s *Server) switchToWarmClashBackup(failedNodeID string) (model.ClashNode, bool) {
	snap := s.store.Snapshot()
	model.NormalizeClashConfig(&snap.Clash)
	if !snap.Clash.Enabled || !model.IsClashAutoSelected(snap.Clash) || len(snap.Clash.Nodes) == 0 {
		return model.ClashNode{}, false
	}

	nowUnix := time.Now().Unix()
	q := s.ActiveClashQuarantineMap(nowUnix)
	var failedEP string
	nodeByID := make(map[string]model.ClashNode, len(snap.Clash.Nodes))
	for _, n := range snap.Clash.Nodes {
		nodeByID[n.ID] = n
		if n.ID == failedNodeID {
			failedEP = model.ClashNodeEndpointKey(n)
		}
	}

	isEligible := func(n model.ClashNode) bool {
		if n.ID == "" || n.ID == failedNodeID || strings.TrimSpace(n.Server) == "" || n.Port <= 0 || model.IsClashInfoBannerNode(n.Name) {
			return false
		}
		ep := model.ClashNodeEndpointKey(n)
		if failedEP != "" && ep == failedEP {
			return false
		}
		if len(q) > 0 && (q[n.ID] || q[ep]) {
			return false
		}
		return true
	}

	s.clashQuarantineMu.Lock()
	warmIDs := append([]string(nil), s.clashWarmBackups...)
	s.clashQuarantineMu.Unlock()

	var picked *model.ClashNode
	for _, wid := range warmIDs {
		if cand, ok := nodeByID[wid]; ok && isEligible(cand) {
			cp := cand
			picked = &cp
			break
		}
	}
	if picked == nil {
		// Fall back to the lowest-latency previously measured healthy node on a distinct non-quarantined gateway
		for _, n := range snap.Clash.Nodes {
			if !isEligible(n) || n.LatencyMs <= 0 {
				continue
			}
			if picked == nil || n.LatencyMs < picked.LatencyMs {
				cp := n
				picked = &cp
			}
		}
	}
	if picked == nil {
		return model.ClashNode{}, false
	}

	nowStr := time.Now().Format("15:04:05")
	updated, err := s.store.Update(func(c *model.AppConfig) error {
		c.Clash.AutoNodeID = picked.ID
		c.Clash.AutoNodeName = picked.Name
		if picked.LatencyMs > 0 {
			c.Clash.AutoLatencyMs = picked.LatencyMs
		}
		c.Clash.AutoCheckedAt = nowStr
		model.SyncActiveClashProfile(&c.Clash)
		return nil
	})
	if err == nil {
		s.sb.SyncClashSelection(updated.Clash.SelectedNodeID, updated.Clash.AutoNodeID, updated.Clash.Nodes)
		s.sb.CloseClashSelectorConnections(failedNodeID)
		s.disp.ClosePassthroughConnections()
		s.monitor.ClearClashRuntimeError()
		return *picked, true
	}
	return model.ClashNode{}, false
}

// healAutoClashOnFailure executes Two-Phase failover when runtime outbound errors trip on the active auto Clash node:
// Phase A quarantines the broken gateway and immediately switches to a warm backup (<50ms); Phase B runs a full dual-HTTPS probe.
func (s *Server) healAutoClashOnFailure(failedNodeID, _ string) {
	snap := s.store.Snapshot()
	if !snap.Clash.Enabled || snap.Clash.Mode == "direct" || !model.IsClashAutoSelected(snap.Clash) || len(snap.Clash.Nodes) == 0 {
		return
	}
	if failedNodeID == "" {
		failedNodeID = s.sb.ResolveActiveClashNodeID(snap.Clash.Nodes)
	}
	if failedNodeID == "" {
		failedNodeID = snap.Clash.AutoNodeID
	}
	if failedNodeID != "" {
		s.QuarantineClashNode(failedNodeID, snap.Clash.Nodes)
	}
	_, _ = s.switchToWarmClashBackup(failedNodeID)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	_, _ = s.optimizeAutoClash(ctx, false)
}

func (s *Server) optimizeAutoClash(ctx context.Context, force bool) (map[string]any, error) {
	s.autoClashMu.Lock()
	defer s.autoClashMu.Unlock()
	s.lastAutoClashUnix.Store(time.Now().Unix())

	snap := s.store.Snapshot()
	model.NormalizeClashConfig(&snap.Clash)
	if len(snap.Clash.Nodes) == 0 {
		return nil, errors.New("请先在「常规代理」导入可用订阅节点")
	}
	if !s.sb.Running() {
		return nil, errors.New("代理内核尚未运行，请先开启常规代理")
	}

	activeID := s.sb.ResolveActiveClashNodeID(snap.Clash.Nodes)
	if activeID == "" {
		activeID = snap.Clash.AutoNodeID
	}
	incumbentID := activeID
	if force {
		incumbentID = ""
	}

	nowUnix := time.Now().Unix()
	quarantined := s.ActiveClashQuarantineMap(nowUnix)
	dec, err := s.sb.EvaluateOptimalClashNode(ctx, incumbentID, snap.Clash.Nodes, quarantined)
	if err != nil {
		return nil, err
	}
	if !dec.Success {
		return nil, errors.New(dec.Error)
	}

	// If the previously active node actively failed Stage-0 HTTPS probing (e.g. caught by blackhole stall detector),
	// quarantine its gateway so it does not bounce back before stabilizing.
	incumbentFailedProbe := activeID != "" && dec.Latencies[activeID] < 0
	if incumbentFailedProbe {
		s.QuarantineClashNode(activeID, snap.Clash.Nodes)
	}

	backupIDs := make([]string, 0, len(dec.Backups))
	for _, b := range dec.Backups {
		backupIDs = append(backupIDs, b.ID)
	}
	s.clashQuarantineMu.Lock()
	s.clashWarmBackups = backupIDs
	s.clashQuarantineMu.Unlock()

	nowStr := time.Now().Format("15:04:05")
	switched := activeID != dec.WinnerNode.ID
	updated, uErr := s.store.Update(func(c *model.AppConfig) error {
		c.Clash.AutoNodeID = dec.WinnerNode.ID
		c.Clash.AutoNodeName = dec.WinnerNode.Name
		c.Clash.AutoLatencyMs = dec.WinnerLatency
		c.Clash.AutoCheckedAt = nowStr
		for i := range c.Clash.Nodes {
			if lat, ok := dec.Latencies[c.Clash.Nodes[i].ID]; ok && lat != 0 {
				c.Clash.Nodes[i].LatencyMs = lat
				c.Clash.Nodes[i].LastCheckedAt = nowStr
			}
		}
		model.SyncActiveClashProfile(&c.Clash)
		return nil
	})
	if uErr == nil && model.IsClashAutoSelected(updated.Clash) {
		s.sb.SyncClashSelection(updated.Clash.SelectedNodeID, updated.Clash.AutoNodeID, updated.Clash.Nodes)
		if switched {
			s.monitor.ClearClashRuntimeError()
			if incumbentFailedProbe || (activeID != "" && quarantined[activeID]) {
				s.sb.CloseClashSelectorConnections(activeID)
				s.disp.ClosePassthroughConnections()
			}
		}
	}

	return map[string]any{
		"node_id":           dec.WinnerNode.ID,
		"node_name":         dec.WinnerNode.Name,
		"latency_ms":        dec.WinnerLatency,
		"switched":          switched,
		"tested_count":      dec.TestedCount,
		"quarantined_count": s.ActiveClashQuarantinedNodeCount(snap.Clash.Nodes, time.Now().Unix()),
	}, nil
}

const subAutoRefreshIntervalSec = 3 * 3600 // 3 hours wall-clock (handles macOS sleep/wake automatically)

func (s *Server) subscriptionAutoRefreshLoop() {
	// Wait briefly on startup so sing-box / network interfaces settle without slowing boot.
	select {
	case <-s.stopCh:
		return
	case <-time.After(6 * time.Second):
	}
	s.refreshAllSubscriptionsSilent()
	lastUnix := time.Now().Unix()

	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-s.stopCh:
			return
		case <-ticker.C:
			if time.Now().Unix()-lastUnix >= subAutoRefreshIntervalSec {
				s.refreshAllSubscriptionsSilent()
				lastUnix = time.Now().Unix()
			}
		}
	}
}

func (s *Server) refreshAllSubscriptionsSilent() {
	snap := s.store.Snapshot()
	for _, sub := range snap.Clash.Subscriptions {
		if strings.TrimSpace(sub.URL) == "" {
			continue
		}
		select {
		case <-s.stopCh:
			return
		default:
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		_, _, _ = s.refreshSubscriptionByID(ctx, sub.ID)
		cancel()
	}
}

func (s *Server) Shutdown() {
	s.markBootComplete()
	select {
	case <-s.stopCh:
		return
	default:
		close(s.stopCh)
	}
	if s.privileged || runtime.GOOS == "windows" {
		if ok, _ := netenv.IsSystemProxyInRange(21899, 21999); ok {
			_ = netenv.SetMacOSSystemProxy(false, "", 0)
		}
	}
	if s.updater != nil {
		s.updater.CancelGHLogin()
	}
	s.pf.Teardown()
	s.disp.Stop()
	s.bridge.Stop()
	s.sb.Stop()
}

func (s *Server) setLastError(msg string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastError = msg
}

func (s *Server) getLastError() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastError
}

func (s *Server) ensureCleanKernelPorts(cfg model.AppConfig, dispPort, bridgePort int) model.AppConfig {
	if s.sb.Running() || (len(cfg.Proxies) == 0 && len(cfg.Clash.Nodes) == 0) {
		return cfg
	}
	s.sb.EnsureNoOrphans()
	reserved := map[int]bool{
		21899:      true,
		dispPort:   true,
		bridgePort: true,
	}
	changed := false
	newClashPort := cfg.Clash.ListenPort
	if len(cfg.Clash.Nodes) > 0 && newClashPort > 0 {
		picked := singbox.PickFreeLoopbackPort(newClashPort, reserved)
		if picked != newClashPort {
			newClashPort = picked
			changed = true
		}
	} else if newClashPort > 0 {
		reserved[newClashPort] = true
	}

	newProxyPorts := make([]int, len(cfg.Proxies))
	for i, p := range cfg.Proxies {
		picked := singbox.PickFreeLoopbackPort(p.LocalPort, reserved)
		newProxyPorts[i] = picked
		if picked != p.LocalPort {
			changed = true
		}
	}

	if !changed {
		return cfg
	}
	updated, err := s.store.Update(func(c *model.AppConfig) error {
		if newClashPort > 0 {
			c.Clash.ListenPort = newClashPort
		}
		for i := range c.Proxies {
			if i < len(newProxyPorts) && newProxyPorts[i] > 0 {
				c.Proxies[i].LocalPort = newProxyPorts[i]
			}
		}
		return nil
	})
	if err != nil {
		return cfg
	}
	model.NormalizeClashConfig(&updated.Clash)
	return updated
}

func (s *Server) Reconcile() error {
	s.reconcileMu.Lock()
	defer s.reconcileMu.Unlock()

	cfg := s.store.Snapshot()
	model.NormalizeClashConfig(&cfg.Clash)
	bypassEntries := model.EffectiveBypassEntries(cfg)
	bypassDomains, _ := model.SplitBypassDomainsAndCIDRs(bypassEntries)
	clashActive := cfg.Clash.Enabled && len(cfg.Clash.Nodes) > 0
	wantOwnSysProxy := clashActive && cfg.Clash.SetSystemProxy

	if s.disp.Port() != cfg.DispatcherPort && !singbox.IsLoopbackPortFree(cfg.DispatcherPort) {
		pickedDisp := singbox.PickFreeLoopbackPort(cfg.DispatcherPort, map[int]bool{21899: true})
		if pickedDisp != cfg.DispatcherPort && pickedDisp > 0 {
			if updated, uErr := s.store.Update(func(c *model.AppConfig) error {
				c.DispatcherPort = pickedDisp
				return nil
			}); uErr == nil {
				cfg = updated
				model.NormalizeClashConfig(&cfg.Clash)
			}
		}
	}

	if s.privileged || runtime.GOOS == "windows" {
		if wantOwnSysProxy {
			_ = netenv.SetMacOSSystemProxy(
				true,
				"127.0.0.1",
				cfg.DispatcherPort,
				model.ExpandMacOSProxyBypassArgs(bypassEntries)...,
			)
		} else if ok, _ := netenv.IsSystemProxyInRange(21899, 21999); ok {
			_ = netenv.SetMacOSSystemProxy(false, "", 0)
		}
	}

	env := netenv.Detect(21899, 21999, s.userHome)
	if env.PhysicalInterface != "" {
		s.mu.Lock()
		prevNIC := s.lastPhysicalNIC
		prevIP := s.lastPhysicalIPv4
		s.lastPhysicalNIC = env.PhysicalInterface
		s.lastPhysicalIPv4 = env.PhysicalIPv4
		s.mu.Unlock()
		if prevNIC != "" && (prevNIC != env.PhysicalInterface || prevIP != env.PhysicalIPv4) {
			s.dohNetworkChanged.Store(true)
			s.wakeDirectDNSLoop()
			s.lastAutoClashUnix.Store(0)
			s.wakeAutoClashLoop()
		}
	}
	env.DirectDoHUnreachable = s.dohUnreachable.Load()

	if err := s.disp.Start(cfg.DispatcherPort); err != nil {
		return err
	}
	if err := s.bridge.Start(cfg.DispatcherPort + 1); err != nil {
		return err
	}

	// Automatically remap Clash.ListenPort / Proxies[i].LocalPort if an orphaned sing-box or OS service occupies them
	cfg = s.ensureCleanKernelPorts(cfg, s.disp.Port(), s.bridge.Port())

	var effApps []model.AppRule
	var domGroups []model.DomainRuleGroup
	if cfg.Enabled {
		effApps = model.EffectiveAppRules(cfg)
		domGroups = model.EffectiveDomainRules(cfg)
	}

	s.bridge.UpdateRouting(effApps, cfg.Series, cfg.Proxies)
	if clashActive {
		s.bridge.SetClashPort(cfg.Clash.ListenPort)
	} else {
		s.bridge.SetClashPort(0)
	}

	var tunStartErr *singbox.TUNStartError
	if err := s.sb.Apply(cfg, env, s.bridge.Port()); err != nil {
		if errors.As(err, &tunStartErr) {
			if updated, uErr := s.store.Update(func(c *model.AppConfig) error {
				c.TunEnabled = false
				return nil
			}); uErr == nil {
				cfg = updated
			}
		} else {
			if s.updater != nil {
				s.updater.CancelGHLogin()
			}
			s.pf.Teardown()
			return err
		}
	}

	hasActiveRes := cfg.Enabled && model.HasActiveRouting(cfg)
	var wantPF bool
	var upHTTP, upSOCKS int

	if clashActive {
		if wantOwnSysProxy {
			wantPF = false
			upHTTP = cfg.Clash.ListenPort
			upSOCKS = cfg.Clash.ListenPort
		} else if hasActiveRes && (env.SystemProxy.HTTPPort > 0 || env.SystemProxy.SOCKSPort > 0) {
			wantPF = s.privileged
			upHTTP = env.SystemProxy.HTTPPort
			upSOCKS = env.SystemProxy.SOCKSPort
		} else {
			wantPF = false
			upHTTP = cfg.Clash.ListenPort
			upSOCKS = cfg.Clash.ListenPort
		}
	} else {
		wantPF = s.privileged && hasActiveRes && (env.SystemProxy.HTTPPort > 0 || env.SystemProxy.SOCKSPort > 0)
		upHTTP = env.SystemProxy.HTTPPort
		upSOCKS = env.SystemProxy.SOCKSPort
	}

	if err := s.pf.Sync(wantPF, cfg.DispatcherPort, env.SystemProxy.HTTPPort, env.SystemProxy.SOCKSPort); err != nil {
		return err
	}

	s.disp.SetCustomRules(cfg.Clash.CustomRules)
	s.disp.SetCNDomains(model.ToASCIIDomainSlice(model.EffectiveCNDomains(cfg.Clash)))
	s.disp.SetBypassDomains(bypassDomains)
	s.disp.SetBypassApps(cfg.BypassApps)
	s.disp.SetPhysicalInterface(env.PhysicalInterface)
	s.disp.UpdateRouting(effApps, domGroups, cfg.Proxies, upHTTP, upSOCKS, wantPF && s.pf.Active())
	s.sb.SyncSeriesFailovers(cfg.Series, cfg.Proxies, s.disp.UnhealthyProxySet(), clashActive)
	s.setLastError("")
	if tunStartErr != nil {
		return fmt.Errorf("TUN 模式开启失败：%w", tunStartErr)
	}
	return nil
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleUI)
	mux.HandleFunc("/api/ping", s.handlePing)
	mux.HandleFunc("/api/tray-state", s.auth(s.handleTrayState))
	mux.HandleFunc("/api/status", s.auth(s.handleStatus))
	mux.HandleFunc("/api/monitor", s.auth(s.handleMonitor))
	mux.HandleFunc("/api/monitor/connections", s.auth(s.handleMonitorCloseConn))
	mux.HandleFunc("/api/stats/clear", s.auth(s.handleClearStats))
	mux.HandleFunc("/api/toggle", s.auth(s.handleToggle))
	mux.HandleFunc("/api/proxies", s.auth(s.handleProxies))
	mux.HandleFunc("/api/proxies/test", s.auth(s.handleTestProxy))
	mux.HandleFunc("/api/proxies/audit", s.auth(s.handleAuditProxy))
	mux.HandleFunc("/api/proxies/transit", s.auth(s.handleProxiesTransit))
	mux.HandleFunc("/api/proxies/auto-transit", s.auth(s.handleAutoTransit))
	mux.HandleFunc("/api/proxies/optimize-transit", s.auth(s.handleOptimizeTransit))
	mux.HandleFunc("/api/simulate", s.auth(s.handleSimulateRoute))
	mux.HandleFunc("/api/rules", s.auth(s.handleRules))
	mux.HandleFunc("/api/series", s.auth(s.handleSeries))
	mux.HandleFunc("/api/apps", s.auth(s.handleApps))
	mux.HandleFunc("/api/apps/pick", s.auth(s.handlePickApp))
	mux.HandleFunc("/api/appicon", s.authOrQuery(s.handleAppIcon))
	mux.HandleFunc("/api/privilege", s.auth(s.handlePrivilege))
	mux.HandleFunc("/api/clash-carriers", s.auth(s.handleClashCarriers))
	mux.HandleFunc("/api/clean-shell-proxy", s.auth(s.handleCleanShellProxy))
	mux.HandleFunc("/api/clash/toggle", s.auth(s.handleClashToggle))
	mux.HandleFunc("/api/clash/rules", s.auth(s.handleClashRules))
	mux.HandleFunc("/api/clash/subscriptions", s.auth(s.handleClashSubscriptions))
	mux.HandleFunc("/api/clash/subscriptions/refresh", s.auth(s.handleClashSubscriptionRefresh))
	mux.HandleFunc("/api/clash/test", s.auth(s.handleClashTest))
	mux.HandleFunc("/api/clash/optimize", s.auth(s.handleOptimizeClash))
	mux.HandleFunc("/api/settings", s.auth(s.handleSettings))
	mux.HandleFunc("/api/system/cache", s.auth(s.handleSystemCache))
	mux.HandleFunc("/api/system/open-config-dir", s.auth(s.handleOpenConfigDir))
	mux.HandleFunc("/api/update", s.auth(s.handleUpdateStatus))
	mux.HandleFunc("/api/update/check", s.auth(s.handleUpdateCheck))
	mux.HandleFunc("/api/update/apply", s.auth(s.handleUpdateApply))
	mux.HandleFunc("/api/update/gh-login", s.auth(s.handleUpdateGHLogin))
	mux.HandleFunc("/api/update/gh-login/cancel", s.auth(s.handleUpdateGHLoginCancel))
	mux.HandleFunc("/api/daemon/reload", s.auth(s.handleDaemonReload))
	mux.HandleFunc("/api/daemon/shutdown", s.auth(s.handleDaemonShutdown))
	return mux
}

func (s *Server) handleDaemonReload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.privileged && runtime.GOOS != "windows" {
		writeErr(w, http.StatusBadRequest, errors.New("仅特权守护进程模式支持平滑重载"))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	go func() {
		time.Sleep(150 * time.Millisecond)
		s.reloadSelfProcess()
	}()
}

func (s *Server) handleDaemonShutdown(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if r.URL.Query().Get("drop_privilege") == "1" {
		_ = netenv.UnregisterWindowsElevatedDaemonTask()
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	go func() {
		time.Sleep(100 * time.Millisecond)
		s.Shutdown()
		os.Exit(0)
	}()
}

func (s *Server) handleUI(w http.ResponseWriter, r *http.Request) {
	dist := uiDistFS()
	if r.URL.Path == "/" || r.URL.Path == "/index.html" {
		b, err := fs.ReadFile(dist, "index.html")
		if err != nil {
			http.Error(w, "ui not built", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(b)
		return
	}
	cleanPath := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
	if cleanPath == "" || cleanPath == "." {
		http.NotFound(w, r)
		return
	}
	if _, err := fs.Stat(dist, cleanPath); err != nil {
		http.NotFound(w, r)
		return
	}
	http.FileServer(http.FS(dist)).ServeHTTP(w, r)
}

func (s *Server) handlePing(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"platform":   runtime.GOOS,
		"privileged": s.privileged,
		"pid":        os.Getpid(),
		"version":    DaemonVersion,
	})
}

func (s *Server) engineTelemetry(cfg model.AppConfig) (effectiveCore, activeCore, activeVer, tbVer, sbVer string, memBytes int64, memText string, tbAvail, sbAvail bool) {
	hint := s.sb.HintBinPath()
	curBin := s.sb.BinPath()
	tbBin := singbox.FindKernelBinary(model.EngineCoreTrafficBox, hint)
	sbBin := singbox.FindKernelBinary(model.EngineCoreSingBox, hint)
	tbAvail = tbBin != ""
	sbAvail = sbBin != ""
	if tbAvail {
		tbVer = singbox.ProbeKernelBinaryVersion(tbBin)
	}
	if sbAvail {
		sbVer = singbox.ProbeKernelBinaryVersion(sbBin)
	}
	effectiveCore, _ = singbox.EffectiveAvailableCore(cfg, hint, curBin)
	activeCore = effectiveCore
	if s.sb.Running() {
		if rc := s.sb.ActiveCore(); rc != "" {
			activeCore = rc
		}
		activeVer = s.sb.ActiveVersion()
		if activeVer != "" {
			if activeCore == model.EngineCoreTrafficBox {
				tbVer = activeVer
			} else if activeCore == model.EngineCoreSingBox {
				sbVer = activeVer
			}
		}
		memBytes = s.sb.MemoryBytes()
		if memBytes <= 0 && s.monitor != nil {
			memBytes = s.monitor.Snapshot().MemoryBytes
		}
		if memBytes > 0 {
			memText = model.FormatByteSize(memBytes)
		}
	}
	if activeVer == "" {
		if activeCore == model.EngineCoreTrafficBox {
			activeVer = tbVer
		} else {
			activeVer = sbVer
		}
	}
	return
}

func (s *Server) handleTrayState(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	cfg := s.store.Snapshot()
	model.NormalizeClashConfig(&cfg.Clash)
	enabledSeries := 0
	for _, ser := range cfg.Series {
		if ser.Enabled {
			enabledSeries++
		}
	}
	clashActive := cfg.Clash.Enabled && len(cfg.Clash.Nodes) > 0
	tunActive := s.privileged && s.sb.TUNRunning() &&
		((cfg.Enabled && cfg.TunEnabled && hasEnabledRule(cfg)) || (clashActive && cfg.TunEnabled))
	activeNode := s.sb.ResolveActiveClashName(cfg.Clash.Nodes)
	if activeNode == "" && len(cfg.Clash.Nodes) > 0 {
		if cfg.Clash.SelectedNodeID != "" && cfg.Clash.SelectedNodeID != "__auto__" {
			for _, n := range cfg.Clash.Nodes {
				if n.ID == cfg.Clash.SelectedNodeID {
					activeNode = n.Name
					break
				}
			}
		} else if cfg.Clash.AutoNodeName != "" {
			activeNode = cfg.Clash.AutoNodeName
		}
	}
	dispPort := cfg.DispatcherPort
	if dispPort <= 0 {
		dispPort = 21900
	}
	_, activeCore, activeVer, tbVer, sbVer, _, _, tbAvail, sbAvail := s.engineTelemetry(cfg)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                    true,
		"version":               DaemonVersion,
		"privileged":            s.privileged,
		"auto_start":            s.isAutoStartEnabled(),
		"dispatcher_port":       dispPort,
		"engine_core":           activeCore,
		"engine_version":        activeVer,
		"traffic_box_version":   tbVer,
		"sing_box_version":      sbVer,
		"traffic_box_available": tbAvail,
		"sing_box_available":    sbAvail,
		"res_enabled":           cfg.Enabled,
		"enabled_series_count":  enabledSeries,
		"tun_enabled":           cfg.TunEnabled,
		"tun_active":            tunActive,
		"clash_enabled":         cfg.Clash.Enabled,
		"clash_mode":            cfg.Clash.Mode,
		"clash_node_count":      len(cfg.Clash.Nodes),
		"clash_active_node":     activeNode,
		"set_system_proxy":      cfg.Clash.SetSystemProxy,
	})
}

func (s *Server) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin != "" {
			allowed := "http://" + s.store.Snapshot().ListenAddr
			if origin != allowed {
				http.Error(w, "forbidden origin", http.StatusForbidden)
				return
			}
		}
		tok := strings.TrimSpace(r.Header.Get("X-MyHomeIP-Token"))
		if tok == "" || tok != s.store.Token() {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next(w, r)
	}
}

func (s *Server) authOrQuery(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok := strings.TrimSpace(r.Header.Get("X-MyHomeIP-Token"))
		if tok == "" {
			tok = strings.TrimSpace(r.URL.Query().Get("token"))
		}
		if tok == "" || tok != s.store.Token() {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next(w, r)
	}
}

type HealthWarning struct {
	ID      string `json:"id"`
	Level   string `json:"level"`              // "error" | "warning"
	Scope   string `json:"scope"`              // "engine" | "system_proxy" | "residential" | "clash"
	ProxyID string `json:"proxy_id,omitempty"` // target proxy when Scope == "residential"
	Message string `json:"message"`
	Action  string `json:"action,omitempty"` // "authorize" | "enable_sysproxy" | "switch_auto_transit" | "optimize_transit" | "test_proxy" | "open_clash" | "reload"
}

func (s *Server) clearPersistedProxyErrors(proxyIDs []string) {
	if len(proxyIDs) == 0 {
		return
	}
	set := make(map[string]bool, len(proxyIDs))
	for _, id := range proxyIDs {
		set[id] = true
	}
	_, _ = s.store.Update(func(c *model.AppConfig) error {
		for i := range c.Proxies {
			if set[c.Proxies[i].ID] {
				c.Proxies[i].LastError = ""
			}
		}
		return nil
	})
}

func (s *Server) buildHealthWarnings(cfg model.AppConfig, sysManaged, tunActive, singboxRunning bool, lastErr string, resRuntimeErrs map[string]string, clashRuntimeErr string) []HealthWarning {
	warnings := make([]HealthWarning, 0)
	clashActive := cfg.Clash.Enabled && len(cfg.Clash.Nodes) > 0
	hasActiveRes := cfg.Enabled && hasEnabledRule(cfg)

	// 1. Engine unexpectedly stopped while proxy features are switched on
	if (clashActive || hasActiveRes) && !singboxRunning {
		msg := strings.TrimSpace(lastErr)
		if msg == "" {
			msg = "代理内核未运行，当前流量无法转发"
		}
		warnings = append(warnings, HealthWarning{
			ID:      "engine-stopped",
			Level:   "error",
			Scope:   "engine",
			Message: msg,
			Action:  "reload",
		})
		return warnings
	}

	// 2. Neither System Proxy nor TUN nor PF is capturing local traffic while proxy switches are ON
	if (clashActive || hasActiveRes) && !sysManaged && !tunActive && !s.pf.Active() {
		if runtime.GOOS == "darwin" && !s.privileged {
			warnings = append(warnings, HealthWarning{
				ID:      "unprivileged-no-ingress",
				Level:   "warning",
				Scope:   "system_proxy",
				Message: "尚未开启系统授权且系统代理未接管，浏览器与应用流量当前不会经过代理",
				Action:  "authorize",
			})
		} else {
			warnings = append(warnings, HealthWarning{
				ID:      "no-traffic-ingress",
				Level:   "warning",
				Scope:   "system_proxy",
				Message: "系统代理与 TUN 均未接管，本机流量当前未经过 MyHomeIP",
				Action:  "enable_sysproxy",
			})
		}
	}

	// 3. Enabled Residential Series bound to an unreachable / port-blocked residential proxy
	if cfg.Enabled {
		activeProxyIDs := map[string]bool{}
		for _, ser := range cfg.Series {
			if ser.Enabled && ser.ProxyID != "" && (len(ser.Apps) > 0 || len(ser.Domains) > 0) {
				activeProxyIDs[ser.ProxyID] = true
			}
		}
		for _, r := range cfg.Rules {
			if r.Enabled && r.ProxyID != "" {
				activeProxyIDs[r.ProxyID] = true
			}
		}
		for _, p := range cfg.Proxies {
			if !activeProxyIDs[p.ID] {
				continue
			}
			rtReason := strings.TrimSpace(resRuntimeErrs[p.ID])
			persistedErr := strings.TrimSpace(p.LastError)
			reason := rtReason
			if reason == "" {
				reason = persistedErr
			}
			if reason == "" {
				continue
			}
			effMode := model.EffectiveTransitMode(p)
			action := "test_proxy"
			msg := fmt.Sprintf("家宽节点 %s 无法连通（%s）", p.Name, reason)
			if effMode == model.TransitModeClash && len(cfg.Clash.Nodes) > 0 {
				action = "switch_auto_transit"
				msg = fmt.Sprintf("家宽节点 %s 无法连通（%s），当前跟随的常规代理节点可能拦截了 %d 端口", p.Name, reason, p.Port)
			} else if effMode == model.TransitModeAuto && len(cfg.Clash.Nodes) > 0 {
				action = "optimize_transit"
			}
			warnings = append(warnings, HealthWarning{
				ID:      "res-proxy-" + p.ID,
				Level:   "error",
				Scope:   "residential",
				ProxyID: p.ID,
				Message: msg,
				Action:  action,
			})
		}
	}

	// 4. Active General Clash node continuous connection failures
	if clashActive && cfg.Clash.Mode != "direct" && clashRuntimeErr != "" {
		action := "open_clash"
		msg := fmt.Sprintf("常规代理当前节点连续连接失败（%s），建议切换自动优选或其他节点", clashRuntimeErr)
		if model.IsClashAutoSelected(cfg.Clash) {
			action = "optimize_clash"
			msg = fmt.Sprintf("常规代理节点连续连接异常（%s），可点击立即重新优选", clashRuntimeErr)
		} else {
			action = "switch_auto_clash"
		}
		warnings = append(warnings, HealthWarning{
			ID:      "clash-runtime-err",
			Level:   "warning",
			Scope:   "clash",
			Message: msg,
			Action:  action,
		})
	}

	// 5. Explicit TUN startup failure after auto-reverting tun_enabled = false
	if s.privileged && !cfg.TunEnabled {
		if tunWarn := strings.TrimSpace(s.sb.TUNWarning()); tunWarn != "" {
			warnings = append(warnings, HealthWarning{
				ID:      "tun-start-failed",
				Level:   "warning",
				Scope:   "tun",
				Message: tunWarn,
				Action:  "retry_tun",
			})
		}
	}

	return warnings
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	bootCh := s.bootingCh
	s.mu.Unlock()
	if bootCh != nil {
		select {
		case <-bootCh:
		case <-time.After(450 * time.Millisecond):
		case <-s.stopCh:
			return
		case <-r.Context().Done():
			return
		}
	}
	cfg := s.store.Snapshot()
	model.NormalizeClashConfig(&cfg.Clash)
	env := netenv.Detect(21899, 21999, s.userHome)
	if env.PhysicalInterface != "" {
		s.mu.Lock()
		s.lastPhysicalNIC = env.PhysicalInterface
		s.lastPhysicalIPv4 = env.PhysicalIPv4
		s.mu.Unlock()
	}
	env.DirectDoHUnreachable = s.dohUnreachable.Load()
	_, effectiveDirectDNS := singbox.ResolveDirectDNSServer(cfg, env)
	sysManaged, sysPort := netenv.IsSystemProxyInRange(21899, 21999)
	clashActive := cfg.Clash.Enabled && len(cfg.Clash.Nodes) > 0
	tunActive := s.privileged && s.sb.TUNRunning() &&
		((cfg.Enabled && cfg.TunEnabled && hasEnabledRule(cfg)) ||
			(clashActive && cfg.TunEnabled))

	s.sampleSingBoxConnections(false)
	genActiveNode := s.sb.ResolveActiveClashName(cfg.Clash.Nodes)
	if genActiveNode == "" && model.IsClashAutoSelected(cfg.Clash) && cfg.Clash.AutoNodeName != "" {
		genActiveNode = cfg.Clash.AutoNodeName
	}
	clashQuarantinedCount := s.ActiveClashQuarantinedNodeCount(cfg.Clash.Nodes, time.Now().Unix())
	clashUsedBytes := s.sb.ResolveClashTrafficBytes()
	clashUsedText := ""
	if clashUsedBytes > 0 {
		clashUsedText = model.FormatByteSize(clashUsedBytes)
	}
	subRuleCount := countClashSubRules(cfg.Clash.RuleChunks)
	totalRuleCount := len(model.BuildMergedClashRuleItems(cfg.Clash))
	sbRunning := s.sb.Running()
	lastErr := s.getLastError()
	resRuntimeErrs, clashRuntimeErr := s.monitor.ActiveRuntimeErrors(time.Now().Unix())
	effCore, activeCore, activeVer, tbVer, sbVer, memBytes, memText, tbAvail, sbAvail := s.engineTelemetry(cfg)
	scrubbed := scrubConfigPasswords(cfg)
	scrubbed.EngineCore = effCore
	scrubbed.DirectDNSMode = model.EffectiveDirectDNSMode(cfg)
	for i := range scrubbed.Proxies {
		if scrubbed.Proxies[i].LastError == "" {
			if rtErr := resRuntimeErrs[scrubbed.Proxies[i].ID]; rtErr != "" {
				scrubbed.Proxies[i].LastError = rtErr
			}
		}
	}
	healthWarnings := s.buildHealthWarnings(cfg, sysManaged, tunActive, sbRunning, lastErr, resRuntimeErrs, clashRuntimeErr)

	writeJSON(w, http.StatusOK, map[string]any{
		"version":                DaemonVersion,
		"platform":               runtime.GOOS,
		"privileged":             s.privileged,
		"auto_start":             s.isAutoStartEnabled(),
		"singbox_running":        sbRunning,
		"engine_core":            activeCore,
		"engine_version":         activeVer,
		"traffic_box_version":    tbVer,
		"sing_box_version":       sbVer,
		"engine_memory_bytes":    memBytes,
		"engine_memory_text":     memText,
		"traffic_box_available":  tbAvail,
		"sing_box_available":     sbAvail,
		"pf_active":              s.pf.Active(),
		"tun_active":             tunActive,
		"system_proxy_managed":   sysManaged,
		"system_proxy_port":      sysPort,
		"local_clash_available":  s.findLocalClashPath() != "",
		"clash_active_node":       genActiveNode,
		"clash_quarantined_count": clashQuarantinedCount,
		"clash_local_used_bytes":  clashUsedBytes,
		"clash_local_used_text":  clashUsedText,
		"clash_sub_rule_count":   subRuleCount,
		"clash_total_rule_count": totalRuleCount,
		"effective_direct_dns":   effectiveDirectDNS,
		"last_error":             lastErr,
		"health_warnings":        healthWarnings,
		"config":                 scrubbed,
		"environment":            env,
		"stats":                  s.disp.Stats(),
	})
}

func (s *Server) handleClearStats(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	// Mark currently open kernel connections as seen so clearing doesn't re-populate old persistent sockets.
	s.sampleSingBoxConnections(true)
	s.disp.ClearStats()
	s.monitor.Reset()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) sampleSingBoxConnections(markOnly bool) {
	nowMs := time.Now().UnixMilli()
	s.connSampleMu.Lock()
	if !markOnly && nowMs-s.lastSampleMs < 600 {
		s.connSampleMu.Unlock()
		return
	}
	s.lastSampleMs = nowMs
	s.connSampleMu.Unlock()

	conns := s.sb.ActiveConnections()
	if len(conns) == 0 {
		return
	}
	if markOnly {
		nowSec := nowMs / 1000
		s.connSampleMu.Lock()
		if s.seenConnIDs == nil {
			s.seenConnIDs = map[string]int64{}
		}
		for _, c := range conns {
			if c.ID != "" {
				s.seenConnIDs[c.ID] = nowSec
			}
		}
		s.connSampleMu.Unlock()
		return
	}

	cfg := s.store.Snapshot()
	model.NormalizeClashConfig(&cfg.Clash)
	cnDomains := model.EffectiveCNDomains(cfg.Clash)
	env := netenv.Detect(21899, 21999, s.userHome)
	if env.PhysicalInterface != "" {
		s.mu.Lock()
		s.lastPhysicalNIC = env.PhysicalInterface
		s.mu.Unlock()
	}
	physNIC := env.PhysicalInterface
	if physNIC == "" {
		physNIC = defaultPhysNICFallback()
	}
	s.ingestGeneralHistoryFromKernel(conns, cfg, cnDomains, physNIC)
}

func (s *Server) ingestGeneralHistoryFromKernel(conns []singbox.KernelConnection, cfg model.AppConfig, cnDomains []string, physNIC string) {
	if len(conns) == 0 {
		return
	}
	nowSec := time.Now().Unix()
	s.connSampleMu.Lock()
	if s.seenConnIDs == nil {
		s.seenConnIDs = map[string]int64{}
	}
	if len(s.seenConnIDs) > 2000 {
		activeSet := make(map[string]bool, len(conns))
		for _, c := range conns {
			activeSet[c.ID] = true
		}
		for id, ts := range s.seenConnIDs {
			if !activeSet[id] && nowSec-ts > 120 {
				delete(s.seenConnIDs, id)
			}
		}
	}
	var fresh []singbox.KernelConnection
	for _, c := range conns {
		if c.ID == "" {
			continue
		}
		if _, exists := s.seenConnIDs[c.ID]; exists {
			continue
		}
		s.seenConnIDs[c.ID] = nowSec
		fresh = append(fresh, c)
	}
	s.connSampleMu.Unlock()

	if len(fresh) == 0 {
		return
	}

	sort.Slice(fresh, func(i, j int) bool {
		return fresh[i].Start < fresh[j].Start
	})

	nodeNameByTag := make(map[string]string, len(cfg.Clash.Nodes))
	for _, n := range cfg.Clash.Nodes {
		if strings.HasPrefix(n.ID, "cnode-") {
			nodeNameByTag[n.ID] = n.Name
		} else {
			nodeNameByTag["cnode-"+n.ID] = n.Name
		}
	}
	genActiveNode := s.sb.ResolveActiveClashName(cfg.Clash.Nodes)

	for _, c := range fresh {
		if len(c.Chains) == 0 {
			continue
		}
		leaf := c.Chains[0]
		if strings.HasPrefix(leaf, "sni-bridge-") || strings.HasPrefix(leaf, "out-res-") || strings.HasPrefix(leaf, "dns-") {
			continue
		}
		if isKernelResInboundMetaType(c.Metadata.Type) || c.Metadata.DestinationPort == "53" {
			continue
		}

		target := strings.TrimSpace(c.Metadata.Host)
		if target == "" {
			dip := strings.TrimSpace(c.Metadata.DestinationIP)
			if dip == "" || dip == "127.0.0.1" || strings.HasPrefix(dip, "198.51.100.") {
				continue
			}
			if dp := strings.TrimSpace(c.Metadata.DestinationPort); dp != "" && dp != "443" && dp != "80" {
				target = dip + ":" + dp
			} else {
				target = dip
			}
		}

		var srcApp, srcIcon string
		var pid int
		if c.Metadata.SourceIP == "127.0.0.1" || c.Metadata.SourceIP == "127.0.0.2" {
			if sp, err := strconv.Atoi(c.Metadata.SourcePort); err == nil && sp > 0 && sp <= 65535 {
				if pinfo, ok := s.disp.ResolvePassthroughPort(uint16(sp)); ok && pinfo.ProcessName != "" {
					srcApp = pinfo.ProcessName
					srcIcon = pinfo.AppBundlePath
					pid = pinfo.PID
				} else {
					pinfo := procmap.LookupClientProcess(uint16(sp))
					if pinfo.ProcessName != "" && !procmap.IsInternalEngineProcess(pinfo.ProcessName) && !procmap.IsInternalEngineProcess(pinfo.ExecPath) {
						srcApp = pinfo.ProcessName
						srcIcon = pinfo.AppBundlePath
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
			}
		}

		if leaf == "direct-nic" || strings.HasPrefix(leaf, "direct-vpn-") {
			var exitName, ruleLabel string
			if strings.HasPrefix(leaf, "direct-vpn-") {
				iface := strings.TrimPrefix(leaf, "direct-vpn-")
				exitName = "企业 VPN (" + iface + ")"
				ruleLabel = "企业 VPN"
			} else {
				exitName = "直连 (" + physNIC + ")"
				execCandidate := stripKernelProcUser(c.Metadata.ProcessPath)
				if matched, _ := procmap.MatchesBypassApps(procmap.ProcessInfo{
					PID:           pid,
					ProcessName:   srcApp,
					AppBundlePath: srcIcon,
					ExecPath:      execCandidate,
				}, cfg.BypassApps); matched {
					ruleLabel = "强制直连"
				} else {
					ruleLabel = summarizeDirectRule(c.Rule, cfg.Clash.Mode, cnDomains)
				}
			}
			s.disp.RecordGeneralHit("direct", ruleLabel, srcApp, srcIcon, target, exitName, pid)
			continue
		}

		exitName := nodeNameByTag[leaf]
		if exitName == "" {
			exitName = genActiveNode
		}
		if exitName == "" {
			exitName = "常规代理"
		}
		ruleLabel := summarizeProxyRule(c.Chains, c.Rule, cfg.Clash.Mode)
		s.disp.RecordGeneralHit("proxy", ruleLabel, srcApp, srcIcon, target, exitName, pid)
	}
}

func (s *Server) handleShortPassthrough(host string, proc procmap.ProcessInfo) {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "" || h == "localhost" || h == "127.0.0.1" {
		return
	}
	cfg := s.store.Snapshot()
	model.NormalizeClashConfig(&cfg.Clash)
	env := netenv.Detect(21899, 21999, s.userHome)
	if env.PhysicalInterface != "" {
		s.mu.Lock()
		s.lastPhysicalNIC = env.PhysicalInterface
		s.mu.Unlock()
	}
	physNIC := env.PhysicalInterface
	if physNIC == "" {
		physNIC = defaultPhysNICFallback()
	}

	if !cfg.Clash.Enabled || len(cfg.Clash.Nodes) == 0 || cfg.Clash.Mode == "direct" {
		s.disp.RecordGeneralHit("direct", "全局直连", proc.ProcessName, proc.AppBundlePath, h, "直连 ("+physNIC+")", proc.PID)
		return
	}
	if ip := net.ParseIP(h); ip != nil {
		if ip.IsPrivate() || ip.IsLoopback() {
			s.disp.RecordGeneralHit("direct", "局域网直连", proc.ProcessName, proc.AppBundlePath, h, "直连 ("+physNIC+")", proc.PID)
			return
		}
		if cfg.Clash.Mode != "global" && singbox.IsBuiltInCNIPv4(ip) {
			s.disp.RecordGeneralHit("direct", "大陆 IP 直连", proc.ProcessName, proc.AppBundlePath, h, "直连 ("+physNIC+")", proc.PID)
			return
		}
	}
	if cfg.Clash.Mode != "global" {
		if act, isCustom, matched := model.MatchClashHostRule(h, cfg.Clash); matched {
			switch act {
			case "direct":
				lbl := "规则直连"
				if isCustom {
					lbl = "自定义直连"
				}
				s.disp.RecordGeneralHit("direct", lbl, proc.ProcessName, proc.AppBundlePath, h, "直连 ("+physNIC+")", proc.PID)
				return
			case "reject":
				return
			default:
				exit := s.sb.ResolveActiveClashName(cfg.Clash.Nodes)
				if exit == "" {
					exit = "常规代理"
				}
				s.disp.RecordGeneralHit("proxy", "规则分流", proc.ProcessName, proc.AppBundlePath, h, exit, proc.PID)
				return
			}
		}
		if model.MatchCNDomain(h, model.EffectiveCNDomains(cfg.Clash)) {
			s.disp.RecordGeneralHit("direct", "大陆域名直连", proc.ProcessName, proc.AppBundlePath, h, "直连 ("+physNIC+")", proc.PID)
			return
		}
	}
	exit := s.sb.ResolveActiveClashName(cfg.Clash.Nodes)
	if exit == "" {
		exit = "常规代理"
	}
	ruleLabel := "兜底代理"
	if cfg.Clash.Mode == "global" {
		ruleLabel = "全局代理"
	}
	s.disp.RecordGeneralHit("proxy", ruleLabel, proc.ProcessName, proc.AppBundlePath, h, exit, proc.PID)
}

func summarizeDirectRule(ruleStr, clashMode string, cnDomains []string) string {
	if clashMode == "direct" {
		return "全局直连"
	}
	r := strings.ToLower(ruleStr)
	isCNDomainRule := strings.Contains(r, "geosite-cn") ||
		strings.Contains(r, "domain_suffix=[cn ") ||
		strings.Contains(r, "domain_regex=")
	if !isCNDomainRule && len(cnDomains) > 0 {
		first := strings.ToLower(cnDomains[0])
		if strings.Contains(r, "domain_suffix=["+first+" ") || r == "domain_suffix="+first {
			isCNDomainRule = true
		}
	}
	switch {
	case strings.Contains(r, "ip_is_private"):
		return "局域网直连"
	case strings.Contains(r, "process_"):
		return "进程直通"
	case isCNDomainRule:
		return "大陆域名直连"
	case strings.Contains(r, "geoip-cn") || strings.Contains(r, "ip_cidr=[1.0.1.0"):
		return "大陆 IP 直连"
	case strings.Contains(r, "domain") || strings.Contains(r, "ip_cidr") || strings.Contains(r, "port") || strings.Contains(r, "rule_set"):
		return "规则直连"
	default:
		return "默认直连"
	}
}

func summarizeProxyRule(chains []string, ruleStr, clashMode string) string {
	if clashMode == "global" {
		return "全局代理"
	}
	r := strings.ToLower(ruleStr)
	if strings.Contains(r, "domain") || strings.Contains(r, "ip_cidr") || strings.Contains(r, "port") || strings.Contains(r, "process_") || strings.Contains(r, "rule_set") {
		return "规则分流"
	}
	return "兜底代理"
}

func hasEnabledRule(cfg model.AppConfig) bool {
	return model.HasActiveRouting(cfg)
}

func scrubConfigPasswords(cfg model.AppConfig) model.AppConfig {
	for i := range cfg.Proxies {
		model.NormalizeProxyTransit(&cfg.Proxies[i])
		if cfg.Proxies[i].Password != "" {
			cfg.Proxies[i].Password = "••••••••"
		}
	}
	model.NormalizeAppTransit(&cfg)
	cfg.BypassEntries = model.EffectiveBypassEntries(cfg)
	for i := range cfg.Clash.Nodes {
		cfg.Clash.Nodes[i].Outbound = nil
		cfg.Clash.Nodes[i].URI = ""
	}
	for i := range cfg.Clash.Subscriptions {
		cfg.Clash.Subscriptions[i].Nodes = nil
		cfg.Clash.Subscriptions[i].RuleChunks = nil
	}
	cfg.Clash.RuleChunks = nil
	if cfg.Update.GitHubToken != "" {
		cfg.Update.GitHubToken = "••••••••"
	}
	return cfg
}

func (s *Server) handleToggle(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Enabled    *bool `json:"enabled"`
		TunEnabled *bool `json:"tun_enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	_, err := s.store.Update(func(cfg *model.AppConfig) error {
		if req.Enabled != nil {
			cfg.Enabled = *req.Enabled
		}
		if req.TunEnabled != nil {
			cfg.TunEnabled = *req.TunEnabled
		}
		return nil
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	if req.TunEnabled != nil {
		s.sb.ClearTUNWarning()
	}
	if err := s.Reconcile(); err != nil {
		var tunErr *singbox.TUNStartError
		if !errors.As(err, &tunErr) {
			s.setLastError(err.Error())
		}
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	s.disp.ClosePassthroughConnections()
	s.handleStatus(w, r)
}

func (s *Server) handleProxies(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodPost:
		var req struct {
			ID          string `json:"id"`
			Name        string `json:"name"`
			QuickInput  string `json:"quick_input"`
			Protocol    string `json:"protocol"`
			Server      string `json:"server"`
			Port        int    `json:"port"`
			Username    string `json:"username"`
			Password    string `json:"password"`
			TransitMode string `json:"transit_mode"`
			TransitURI  string `json:"transit_uri"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}

		var item model.ResidentialProxy
		if strings.TrimSpace(req.QuickInput) != "" {
			parsed, err := model.ParseQuickProxy(req.QuickInput, req.Protocol)
			if err != nil {
				writeErr(w, http.StatusBadRequest, err)
				return
			}
			item = parsed
		} else if strings.TrimSpace(req.Server) != "" {
			if req.Port <= 0 || req.Port > 65535 {
				writeErr(w, http.StatusBadRequest, errors.New("请填写有效的代理服务器地址与端口"))
				return
			}
			proto := strings.ToLower(strings.TrimSpace(req.Protocol))
			if proto == "" {
				proto = "socks5"
			}
			item = model.ResidentialProxy{
				Protocol: proto,
				Server:   strings.TrimSpace(req.Server),
				Port:     req.Port,
				Username: strings.TrimSpace(req.Username),
				Password: req.Password,
			}
		} else if req.ID != "" {
			// In-place update (e.g. changing transit_mode / transit_uri on an existing card without re-entering credentials)
			snap := s.store.Snapshot()
			found := false
			for _, existing := range snap.Proxies {
				if existing.ID == req.ID {
					item = existing
					found = true
					break
				}
			}
			if !found {
				writeErr(w, http.StatusNotFound, errors.New("未找到要更新的住宅代理"))
				return
			}
		} else {
			writeErr(w, http.StatusBadRequest, errors.New("请填写有效的代理服务器地址与端口"))
			return
		}

		if strings.TrimSpace(req.Name) != "" {
			item.Name = strings.TrimSpace(req.Name)
		} else if item.Name == "" {
			item.Name = fmt.Sprintf("%s:%d", item.Server, item.Port)
		}

		rawMode := strings.ToLower(strings.TrimSpace(req.TransitMode))
		rawURI := strings.TrimSpace(req.TransitURI)
		switch rawMode {
		case model.TransitModeAuto:
			item.TransitMode = model.TransitModeAuto
			item.TransitURI = ""
		case model.TransitModeDirect:
			item.TransitMode = model.TransitModeDirect
			item.TransitURI = ""
		case model.TransitModeClash:
			item.TransitMode = model.TransitModeClash
			item.TransitURI = ""
		case model.TransitModeCustom:
			if rawURI == "" {
				writeErr(w, http.StatusBadRequest, errors.New("请填写或选择自定义前置节点链接，或切换为「跟随常规代理」"))
				return
			}
			if _, err := model.BuildTransitOutbound(rawURI, "check", "en0"); err != nil {
				writeErr(w, http.StatusBadRequest, err)
				return
			}
			item.TransitMode = model.TransitModeCustom
			item.TransitURI = rawURI
		case "":
			if rawURI != "" {
				if _, err := model.BuildTransitOutbound(rawURI, "check", "en0"); err != nil {
					writeErr(w, http.StatusBadRequest, err)
					return
				}
				item.TransitMode = model.TransitModeCustom
				item.TransitURI = rawURI
			} else {
				effMode, effURI := model.EffectiveGlobalTransit(s.store.Snapshot())
				item.TransitMode = effMode
				item.TransitURI = effURI
			}
		default:
			writeErr(w, http.StatusBadRequest, fmt.Errorf("无效的前置模式: %s", req.TransitMode))
			return
		}

		var savedID string
		_, err := s.store.Update(func(cfg *model.AppConfig) error {
			if req.ID != "" {
				for i := range cfg.Proxies {
					if cfg.Proxies[i].ID == req.ID {
						prev := cfg.Proxies[i]
						item.ID = req.ID
						item.LocalPort = prev.LocalPort
						if item.Password == "••••••••" || item.Password == "" {
							item.Password = prev.Password
						}
						if strings.EqualFold(item.Server, prev.Server) && item.Port == prev.Port {
							if item.LastExitIP == "" {
								item.LastExitIP = prev.LastExitIP
								item.LastCountry = prev.LastCountry
								item.LastColo = prev.LastColo
								item.LastLatencyMs = prev.LastLatencyMs
								item.LastCheckedAt = prev.LastCheckedAt
							}
							if item.LastAuditedAt == "" {
								item.LastASN = prev.LastASN
								item.LastISP = prev.LastISP
								item.LastIPType = prev.LastIPType
								item.LastPurityGrade = prev.LastPurityGrade
								item.LastDNSCountry = prev.LastDNSCountry
								item.LastDNSConsistent = prev.LastDNSConsistent
								item.LastPuritySummary = prev.LastPuritySummary
								item.LastAuditedAt = prev.LastAuditedAt
							}
						}
						cfg.Proxies[i] = item
						savedID = item.ID
						return nil
					}
				}
			}
			item.ID = model.NewID("res")
			savedID = item.ID
			cfg.Proxies = append(cfg.Proxies, item)
			return nil
		})
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
		if err := s.Reconcile(); err != nil {
			s.setLastError(err.Error())
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		if item.TransitMode == model.TransitModeAuto {
			s.triggerAutoTransitAsync()
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": savedID})

	case http.MethodDelete:
		id := strings.TrimSpace(r.URL.Query().Get("id"))
		if id == "" {
			writeErr(w, http.StatusBadRequest, errors.New("缺少 id"))
			return
		}
		_, err := s.store.Update(func(cfg *model.AppConfig) error {
			next := cfg.Proxies[:0]
			for _, p := range cfg.Proxies {
				if p.ID != id {
					next = append(next, p)
				}
			}
			cfg.Proxies = next
			nextRules := cfg.Rules[:0]
			for _, rule := range cfg.Rules {
				if rule.ProxyID != id {
					nextRules = append(nextRules, rule)
				}
			}
			cfg.Rules = nextRules
			nextSeries := cfg.Series[:0]
			for _, ser := range cfg.Series {
				if ser.BackupProxyID == id {
					ser.BackupProxyID = ""
				}
				if ser.ProxyID == id {
					if ser.BackupProxyID != "" {
						// Promote healthy backup residential node instead of deleting the user's template
						ser.ProxyID = ser.BackupProxyID
						ser.BackupProxyID = ""
						nextSeries = append(nextSeries, ser)
					}
					continue
				}
				nextSeries = append(nextSeries, ser)
			}
			cfg.Series = nextSeries
			return nil
		})
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
		_ = s.Reconcile()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleTestProxy(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.ID == "" {
		writeErr(w, http.StatusBadRequest, errors.New("缺少代理 ID"))
		return
	}
	if err := s.Reconcile(); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	cfg := s.store.Snapshot()
	var target *model.ResidentialProxy
	for i := range cfg.Proxies {
		if cfg.Proxies[i].ID == req.ID {
			target = &cfg.Proxies[i]
			break
		}
	}
	if target == nil {
		writeErr(w, http.StatusNotFound, errors.New("未找到该住宅代理"))
		return
	}
	effMode := model.EffectiveTransitMode(*target)
	hasTransit := effMode == model.TransitModeCustom || ((effMode == model.TransitModeClash || effMode == model.TransitModeAuto) && len(cfg.Clash.Nodes) > 0)
	res := singbox.ProbeLocalPort(r.Context(), target.LocalPort, hasTransit)
	if res.Success {
		s.monitor.ClearProxyRuntimeError(req.ID)
		s.disp.ClearProxyUnhealthy(req.ID)
	} else {
		s.disp.MarkProxyUnhealthy(req.ID, 60*time.Second)
	}
	now := time.Now().Format("15:04:05")
	_, _ = s.store.Update(func(c *model.AppConfig) error {
		for i := range c.Proxies {
			if c.Proxies[i].ID == req.ID {
				c.Proxies[i].LastCheckedAt = now
				c.Proxies[i].LastLatencyMs = res.LatencyMs
				if res.Success {
					c.Proxies[i].LastExitIP = res.ExitIP
					c.Proxies[i].LastCountry = res.Country
					c.Proxies[i].LastColo = res.Colo
					c.Proxies[i].LastError = ""
				} else {
					errText := strings.TrimSpace(res.Hint)
					if errText == "" {
						errText = res.Error
					}
					c.Proxies[i].LastError = errText
				}
			}
		}
		return nil
	})
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleAuditProxy(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.ID) == "" {
		writeErr(w, http.StatusBadRequest, errors.New("缺少代理 ID"))
		return
	}
	if err := s.Reconcile(); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	cfg := s.store.Snapshot()
	var target *model.ResidentialProxy
	for i := range cfg.Proxies {
		if cfg.Proxies[i].ID == req.ID {
			target = &cfg.Proxies[i]
			break
		}
	}
	if target == nil {
		writeErr(w, http.StatusNotFound, errors.New("未找到该住宅代理"))
		return
	}
	effMode := model.EffectiveTransitMode(*target)
	hasTransit := effMode == model.TransitModeCustom || ((effMode == model.TransitModeClash || effMode == model.TransitModeAuto) && len(cfg.Clash.Nodes) > 0)

	auditRes := singbox.AuditResidentialPurity(r.Context(), target.LocalPort, hasTransit)
	if auditRes.Success {
		s.monitor.ClearProxyRuntimeError(req.ID)
		s.disp.ClearProxyUnhealthy(req.ID)
	} else {
		s.disp.MarkProxyUnhealthy(req.ID, 60*time.Second)
	}
	now := time.Now().Format("15:04:05")
	_, _ = s.store.Update(func(c *model.AppConfig) error {
		for i := range c.Proxies {
			if c.Proxies[i].ID == req.ID {
				c.Proxies[i].LastCheckedAt = now
				c.Proxies[i].LastLatencyMs = auditRes.LatencyMs
				if auditRes.Success {
					c.Proxies[i].LastExitIP = auditRes.ExitIP
					if auditRes.Country != "" {
						c.Proxies[i].LastCountry = auditRes.Country
					}
					if auditRes.Colo != "" {
						c.Proxies[i].LastColo = auditRes.Colo
					}
					c.Proxies[i].LastError = ""
					c.Proxies[i].LastASN = auditRes.ASN
					c.Proxies[i].LastISP = auditRes.ISP
					c.Proxies[i].LastIPType = auditRes.IPType
					c.Proxies[i].LastPurityGrade = auditRes.PurityGrade
					c.Proxies[i].LastDNSCountry = auditRes.DNSCountry
					c.Proxies[i].LastDNSConsistent = auditRes.DNSConsistent
					c.Proxies[i].LastPuritySummary = auditRes.Summary
					c.Proxies[i].LastAuditedAt = now
				} else if auditRes.Error != "" {
					c.Proxies[i].LastError = auditRes.Error
				}
			}
		}
		return nil
	})
	writeJSON(w, http.StatusOK, auditRes)
}

func (s *Server) handleProxiesTransit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		TransitMode string `json:"transit_mode"`
		TransitURI  string `json:"transit_uri"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	rawMode := strings.ToLower(strings.TrimSpace(req.TransitMode))
	rawURI := strings.TrimSpace(req.TransitURI)
	var nextMode, nextURI string
	switch rawMode {
	case model.TransitModeAuto:
		nextMode = model.TransitModeAuto
		nextURI = ""
	case "", model.TransitModeClash:
		nextMode = model.TransitModeClash
		nextURI = ""
	case model.TransitModeDirect:
		nextMode = model.TransitModeDirect
		nextURI = ""
	case model.TransitModeCustom:
		if rawURI == "" {
			writeErr(w, http.StatusBadRequest, errors.New("请填写或选择自定义前置节点链接，或切换为「跟随常规代理」"))
			return
		}
		if _, err := model.BuildTransitOutbound(rawURI, "check", "en0"); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		nextMode = model.TransitModeCustom
		nextURI = rawURI
	default:
		writeErr(w, http.StatusBadRequest, fmt.Errorf("无效的前置模式: %s", req.TransitMode))
		return
	}

	_, err := s.store.Update(func(cfg *model.AppConfig) error {
		cfg.ResidentialTransitMode = nextMode
		cfg.ResidentialTransitURI = nextURI
		for i := range cfg.Proxies {
			cfg.Proxies[i].TransitMode = nextMode
			cfg.Proxies[i].TransitURI = nextURI
		}
		return nil
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	if err := s.Reconcile(); err != nil {
		var tunErr *singbox.TUNStartError
		if !errors.As(err, &tunErr) {
			s.setLastError(err.Error())
		}
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	s.monitor.ClearAllRuntimeErrors()
	s.sb.CloseClashConnections()
	s.disp.ClosePassthroughConnections()
	if nextMode == model.TransitModeAuto {
		s.triggerAutoTransitAsync()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":           true,
		"transit_mode": nextMode,
		"transit_uri":  nextURI,
	})
}

func (s *Server) handleOptimizeTransit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		ID string `json:"id"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	ctx, cancel := context.WithTimeout(r.Context(), 22*time.Second)
	defer cancel()
	results, err := s.optimizeAutoTransitAll(ctx, strings.TrimSpace(req.ID), true)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"results": results,
	})
}

func (s *Server) handleAutoTransit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		ID         string `json:"id"`
		QuickInput string `json:"quick_input"`
		Protocol   string `json:"protocol"`
		Global     bool   `json:"global"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}

	var target model.ResidentialProxy
	if req.ID != "" {
		cfg := s.store.Snapshot()
		found := false
		for _, p := range cfg.Proxies {
			if p.ID == req.ID {
				target = p
				found = true
				break
			}
		}
		if !found {
			writeErr(w, http.StatusNotFound, errors.New("未找到该住宅代理"))
			return
		}
	} else if strings.TrimSpace(req.QuickInput) != "" {
		parsed, err := model.ParseQuickProxy(req.QuickInput, req.Protocol)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		target = parsed
	} else if req.Global {
		cfg := s.store.Snapshot()
		if len(cfg.Proxies) == 0 {
			writeErr(w, http.StatusBadRequest, errors.New("请先添加至少一个家宽节点后再执行自动实测筛选"))
			return
		}
		target = cfg.Proxies[0]
	} else {
		writeErr(w, http.StatusBadRequest, errors.New("请先填写住宅代理信息或指定已有卡片"))
		return
	}

	candidates := s.loadClashCarriers()
	env := netenv.Detect(21899, 21999, s.userHome)
	if env.PhysicalInterface != "" {
		s.mu.Lock()
		s.lastPhysicalNIC = env.PhysicalInterface
		s.mu.Unlock()
	}

	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()

	res, err := singbox.AutoMatchTransit(ctx, s.sb.BinPath(), env.PhysicalInterface, target, candidates)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}

	if req.Global && res.Success {
		now := time.Now().Format("15:04:05")
		_, _ = s.store.Update(func(c *model.AppConfig) error {
			c.ResidentialTransitMode = model.TransitModeCustom
			c.ResidentialTransitURI = res.TransitURI
			for i := range c.Proxies {
				c.Proxies[i].TransitMode = model.TransitModeCustom
				c.Proxies[i].TransitURI = res.TransitURI
				if c.Proxies[i].ID == target.ID {
					c.Proxies[i].LastExitIP = res.Probe.ExitIP
					c.Proxies[i].LastCountry = res.Probe.Country
					c.Proxies[i].LastColo = res.Probe.Colo
					c.Proxies[i].LastLatencyMs = res.Probe.LatencyMs
					c.Proxies[i].LastError = ""
					c.Proxies[i].LastCheckedAt = now
				}
			}
			return nil
		})
		_ = s.Reconcile()
		s.disp.ClosePassthroughConnections()
	} else if req.ID != "" && res.Success {
		now := time.Now().Format("15:04:05")
		_, _ = s.store.Update(func(c *model.AppConfig) error {
			for i := range c.Proxies {
				if c.Proxies[i].ID == req.ID {
					c.Proxies[i].TransitMode = model.TransitModeCustom
					c.Proxies[i].TransitURI = res.TransitURI
					c.Proxies[i].LastExitIP = res.Probe.ExitIP
					c.Proxies[i].LastCountry = res.Probe.Country
					c.Proxies[i].LastColo = res.Probe.Colo
					c.Proxies[i].LastLatencyMs = res.Probe.LatencyMs
					c.Proxies[i].LastError = ""
					c.Proxies[i].LastCheckedAt = now
				}
			}
			return nil
		})
		_ = s.Reconcile()
	}

	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleRules(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodPost:
		var req struct {
			ID      string `json:"id"`
			AppName string `json:"app_name"`
			AppPath string `json:"app_path"`
			ProxyID string `json:"proxy_id"`
			Enabled *bool  `json:"enabled"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		appPath := model.CleanCrossPlatformAppPath(req.AppPath)
		appKey := model.CrossPlatformAppKey(appPath)
		if appPath == "" || appKey == "" || req.ProxyID == "" {
			writeErr(w, http.StatusBadRequest, errors.New("请选择有效的应用路径和目标住宅 IP"))
			return
		}
		appName := strings.TrimSpace(req.AppName)
		if appName == "" {
			appName = model.CrossPlatformAppName(appPath)
		}
		enabled := true
		if req.Enabled != nil {
			enabled = *req.Enabled
		}

		_, err := s.store.Update(func(cfg *model.AppConfig) error {
			for i := range cfg.Rules {
				if cfg.Rules[i].ID == req.ID || model.CrossPlatformAppKey(cfg.Rules[i].AppPath) == appKey {
					cfg.Rules[i].AppName = appName
					cfg.Rules[i].AppPath = appPath
					cfg.Rules[i].ProxyID = req.ProxyID
					cfg.Rules[i].Enabled = enabled
					return nil
				}
			}
			cfg.Rules = append(cfg.Rules, model.AppRule{
				ID:      model.NewID("rule"),
				AppName: appName,
				AppPath: appPath,
				ProxyID: req.ProxyID,
				Enabled: enabled,
			})
			return nil
		})
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
		if err := s.Reconcile(); err != nil {
			s.setLastError(err.Error())
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		s.disp.ClosePassthroughConnections()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})

	case http.MethodDelete:
		id := strings.TrimSpace(r.URL.Query().Get("id"))
		_, err := s.store.Update(func(cfg *model.AppConfig) error {
			next := cfg.Rules[:0]
			for _, rule := range cfg.Rules {
				if rule.ID != id {
					next = append(next, rule)
				}
			}
			cfg.Rules = next
			return nil
		})
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
		_ = s.Reconcile()
		s.disp.ClosePassthroughConnections()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleSeries(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodPost:
		var req struct {
			ID            string            `json:"id"`
			Name          string            `json:"name"`
			ProxyID       string            `json:"proxy_id"`
			BackupProxyID string            `json:"backup_proxy_id"`
			FailMode      string            `json:"fail_mode"`
			Enabled       *bool             `json:"enabled"`
			Apps          []model.SeriesApp `json:"apps"`
			Domains       []string          `json:"domains"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		name := strings.TrimSpace(req.Name)
		if name == "" || strings.TrimSpace(req.ProxyID) == "" {
			writeErr(w, http.StatusBadRequest, errors.New("请填写模板名称并选择目标住宅 IP"))
			return
		}
		seenApps := map[string]bool{}
		apps := make([]model.SeriesApp, 0, len(req.Apps))
		for _, a := range req.Apps {
			clean := model.CleanCrossPlatformAppPath(a.AppPath)
			key := model.CrossPlatformAppKey(clean)
			if clean == "" || key == "" || seenApps[key] {
				continue
			}
			seenApps[key] = true
			appName := strings.TrimSpace(a.AppName)
			if appName == "" {
				appName = model.CrossPlatformAppName(clean)
			}
			apps = append(apps, model.SeriesApp{AppName: appName, AppPath: clean})
		}
		domains := model.NormalizeDomainList(req.Domains)
		if len(apps) == 0 && len(domains) == 0 {
			writeErr(w, http.StatusBadRequest, errors.New("一个模板至少需要包含 1 个应用或 1 条有效域名规则"))
			return
		}
		enabled := true
		if req.Enabled != nil {
			enabled = *req.Enabled
		}
		backupProxyID := strings.TrimSpace(req.BackupProxyID)
		if backupProxyID == strings.TrimSpace(req.ProxyID) {
			backupProxyID = ""
		}
		failMode := model.EffectiveSeriesFailMode(req.FailMode)

		var savedID string
		var validationErr error
		_, err := s.store.Update(func(cfg *model.AppConfig) error {
			existingIdx := -1
			if req.ID != "" {
				for i := range cfg.Series {
					if cfg.Series[i].ID == req.ID {
						existingIdx = i
						break
					}
				}
			}
			candID := ""
			if existingIdx >= 0 {
				candID = req.ID
			}
			candidate := model.Series{
				ID:            candID,
				Name:          name,
				ProxyID:       req.ProxyID,
				BackupProxyID: backupProxyID,
				FailMode:      failMode,
				Enabled:       enabled,
				Apps:          apps,
				Domains:       domains,
			}
			isSimpleDisable := existingIdx >= 0 && cfg.Series[existingIdx].Enabled && !enabled &&
				model.CanonicalSeriesIdentityName(cfg.Series[existingIdx].Name) == model.CanonicalSeriesIdentityName(name)
			if !isSimpleDisable {
				if verr := model.ValidateSeriesConflict(cfg.Series, candidate); verr != nil {
					validationErr = verr
					return verr
				}
			}
			if existingIdx >= 0 {
				cfg.Series[existingIdx].Name = name
				cfg.Series[existingIdx].ProxyID = req.ProxyID
				cfg.Series[existingIdx].BackupProxyID = backupProxyID
				cfg.Series[existingIdx].FailMode = failMode
				cfg.Series[existingIdx].Enabled = enabled
				cfg.Series[existingIdx].Apps = apps
				cfg.Series[existingIdx].Domains = domains
				savedID = req.ID
				return nil
			}
			savedID = model.NewID("ser")
			candidate.ID = savedID
			cfg.Series = append(cfg.Series, candidate)
			return nil
		})
		if validationErr != nil {
			writeErr(w, http.StatusBadRequest, validationErr)
			return
		}
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
		if err := s.Reconcile(); err != nil {
			s.setLastError(err.Error())
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		s.sb.CloseClashConnections()
		s.disp.ClosePassthroughConnections()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": savedID})

	case http.MethodDelete:
		id := strings.TrimSpace(r.URL.Query().Get("id"))
		if id == "" {
			writeErr(w, http.StatusBadRequest, errors.New("缺少模板 id"))
			return
		}
		_, err := s.store.Update(func(cfg *model.AppConfig) error {
			next := cfg.Series[:0]
			for _, ser := range cfg.Series {
				if ser.ID != id {
					next = append(next, ser)
				}
			}
			cfg.Series = next
			return nil
		})
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
		_ = s.Reconcile()
		s.disp.ClosePassthroughConnections()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

type InstalledApp struct {
	Name string `json:"name"`
	Path string `json:"path"`
}

func (s *Server) handleApps(w http.ResponseWriter, _ *http.Request) {
	rawApps := netenv.ListInstalledApps(s.userHome)
	seen := make(map[string]bool, len(rawApps)+16)
	apps := make([]InstalledApp, 0, len(rawApps)+8)
	for _, item := range rawApps {
		key := strings.ToLower(strings.TrimSpace(item.Path))
		if key == "" || seen[key] {
			continue
		}
		seen[key] = true
		apps = append(apps, InstalledApp{
			Name: item.Name,
			Path: item.Path,
		})
	}
	if s.monitor != nil {
		for _, obs := range s.monitor.ObservedApps() {
			key := strings.ToLower(strings.TrimSpace(obs.Path))
			if key == "" || seen[key] {
				continue
			}
			seen[key] = true
			apps = append(apps, InstalledApp{
				Name: obs.Name,
				Path: obs.Path,
			})
		}
	}
	sort.Slice(apps, func(i, j int) bool {
		return strings.ToLower(apps[i].Name) < strings.ToLower(apps[j].Name)
	})
	writeJSON(w, http.StatusOK, map[string]any{"apps": apps})
}

func (s *Server) findLocalClashPath() string {
	var candidates []string
	if runtime.GOOS == "windows" {
		if appData := os.Getenv("APPDATA"); appData != "" {
			candidates = append(candidates,
				filepath.Join(appData, "io.github.clash-verge-rev.clash-verge-rev", "clash-verge.yaml"),
				filepath.Join(appData, "io.github.clash-verge-rev.clash-verge-rev", "profiles.yaml"),
			)
		}
	}
	if s.userHome != "" {
		if runtime.GOOS == "windows" {
			candidates = append(candidates,
				filepath.Join(s.userHome, "AppData", "Roaming", "io.github.clash-verge-rev.clash-verge-rev", "clash-verge.yaml"),
				filepath.Join(s.userHome, ".config", "mihomo", "config.yaml"),
				filepath.Join(s.userHome, ".config", "clash", "config.yaml"),
			)
		} else {
			candidates = append(candidates,
				filepath.Join(s.userHome, "Library/Application Support/io.github.clash-verge-rev.clash-verge-rev/clash-verge.yaml"),
				filepath.Join(s.userHome, ".config/mihomo/config.yaml"),
				filepath.Join(s.userHome, ".config/clash/config.yaml"),
			)
		}
	}
	for _, p := range candidates {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
	}
	return ""
}

func (s *Server) loadClashCarriers() []singbox.TransitCandidate {
	var out []singbox.TransitCandidate
	seenURI := map[string]bool{}

	// 1. Built-in MyHomeIP Clash subscription nodes first
	cfg := s.store.Snapshot()
	var builtIn []singbox.TransitCandidate
	for _, n := range cfg.Clash.Nodes {
		if n.URI == "" || isInfoPlaceholderNode(n.Name) {
			continue
		}
		if ob, err := model.BuildTransitOutbound(n.URI, "chk", ""); err != nil || ob == nil {
			continue
		}
		seenURI[n.URI] = true
		builtIn = append(builtIn, singbox.TransitCandidate{
			Name:   n.Name,
			URI:    n.URI,
			Direct: isDirectOverseasCarrier(n.Name, n.Server),
		})
	}
	sort.SliceStable(builtIn, func(i, j int) bool {
		if builtIn[i].Direct != builtIn[j].Direct {
			return builtIn[i].Direct
		}
		return false
	})
	out = append(out, builtIn...)

	// 2. Fallback to external local Clash Verge YAML if present
	if p := s.findLocalClashPath(); p != "" {
		if b, err := os.ReadFile(p); err == nil {
			for _, c := range ExtractCarriersFromClashYAML(string(b)) {
				if !seenURI[c.URI] {
					seenURI[c.URI] = true
					out = append(out, c)
				}
			}
		}
	}
	return out
}

func (s *Server) handleClashToggle(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Enabled        *bool   `json:"enabled"`
		Mode           *string `json:"mode"`
		ActiveSubID    *string `json:"active_sub_id"`
		SelectedNodeID *string `json:"selected_node_id"`
		SetSystemProxy *bool   `json:"set_system_proxy"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	updated, err := s.store.Update(func(cfg *model.AppConfig) error {
		if req.ActiveSubID != nil {
			targetSubID := strings.TrimSpace(*req.ActiveSubID)
			if !model.ActivateClashSubscription(&cfg.Clash, targetSubID) {
				return errors.New("未找到指定的订阅配置")
			}
		}
		if req.Enabled != nil {
			cfg.Clash.Enabled = *req.Enabled
		}
		if req.Mode != nil {
			m := strings.ToLower(strings.TrimSpace(*req.Mode))
			if m != "rule" && m != "global" && m != "direct" {
				return errors.New("模式必须为 rule / global / direct")
			}
			cfg.Clash.Mode = m
		}
		if req.SelectedNodeID != nil {
			cfg.Clash.SelectedNodeID = strings.TrimSpace(*req.SelectedNodeID)
			model.SyncActiveClashProfile(&cfg.Clash)
		}
		if req.SetSystemProxy != nil {
			cfg.Clash.SetSystemProxy = *req.SetSystemProxy
		}
		return nil
	})
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if err := s.Reconcile(); err != nil {
		var tunErr *singbox.TUNStartError
		if !errors.As(err, &tunErr) {
			s.setLastError(err.Error())
		}
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if req.ActiveSubID != nil || req.SelectedNodeID != nil || req.Mode != nil || req.Enabled != nil {
		s.monitor.ClearAllRuntimeErrors()
		if req.SelectedNodeID != nil && req.ActiveSubID == nil && req.Mode == nil && req.Enabled == nil {
			s.sb.CloseClashSelectorConnections("")
		} else {
			s.sb.CloseClashConnections()
		}
		s.disp.ClosePassthroughConnections()
	}
	if req.ActiveSubID != nil {
		s.ClearClashQuarantine()
		s.triggerAutoTransitAsync()
		if updated.Clash.Enabled && updated.Clash.Mode != "direct" && model.IsClashAutoSelected(updated.Clash) {
			s.triggerAutoClashAsync(false)
		}
	} else if (req.SelectedNodeID != nil || req.Enabled != nil || req.Mode != nil) &&
		updated.Clash.Enabled && updated.Clash.Mode != "direct" && model.IsClashAutoSelected(updated.Clash) {
		if req.SelectedNodeID != nil || updated.Clash.AutoNodeID == "" {
			s.triggerAutoClashAsync(false)
		}
	}
	// If unprivileged, also try applying system proxy on explicit user toggle.
	if !s.privileged {
		clashActive := updated.Clash.Enabled && len(updated.Clash.Nodes) > 0
		if clashActive && updated.Clash.SetSystemProxy {
			_ = netenv.SetMacOSSystemProxy(true, "127.0.0.1", updated.DispatcherPort)
		} else if ok, _ := netenv.IsSystemProxyInRange(21899, 21999); ok {
			_ = netenv.SetMacOSSystemProxy(false, "", 0)
		}
	}
	s.handleStatus(w, r)
}

func countClashSubRules(chunks []model.ClashRuleChunk) int {
	n := 0
	for _, ch := range chunks {
		n += len(ch.Domain) + len(ch.Suffix) + len(ch.Keyword) + len(ch.IPCIDR)
	}
	return n
}

func (s *Server) handleClashRules(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		cfg := s.store.Snapshot()
		model.NormalizeClashConfig(&cfg.Clash)
		items := model.BuildMergedClashRuleItems(cfg.Clash)
		subCount := countClashSubRules(cfg.Clash.RuleChunks)
		cnDomains := model.EffectiveCNDomains(cfg.Clash)
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":                    true,
			"custom_rules":          cfg.Clash.CustomRules,
			"cn_domains":            cnDomains,
			"cn_domains_customized": cfg.Clash.CNDomainsCustomized,
			"rules":                 items,
			"sub_rule_count":        subCount,
			"total_count":           len(items),
		})

	case http.MethodPost:
		var req struct {
			ID              string   `json:"id"`
			Type            string   `json:"type"`
			Value           string   `json:"value"`
			Action          string   `json:"action"`
			Position        string   `json:"position"`
			Note            *string  `json:"note"`
			Enabled         *bool    `json:"enabled"`
			BatchText       *string  `json:"batch_text"`
			OrderedIDs      []string `json:"ordered_ids"`
			CNDomainsText   *string  `json:"cn_domains_text"`
			ResetCNDomains  bool     `json:"reset_cn_domains"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}

		// Mode 0: Update or reset bottom-fallback CN domain list
		if req.ResetCNDomains || req.CNDomainsText != nil {
			updated, err := s.store.Update(func(cfg *model.AppConfig) error {
				if req.ResetCNDomains {
					cfg.Clash.CNDomainsCustomized = false
					cfg.Clash.CNDomains = nil
				} else if req.CNDomainsText != nil {
					cfg.Clash.CNDomainsCustomized = true
					cfg.Clash.CNDomains = model.NormalizeCNDomainText(*req.CNDomainsText)
				}
				model.NormalizeClashConfig(&cfg.Clash)
				return nil
			})
			if err != nil {
				writeErr(w, http.StatusInternalServerError, err)
				return
			}
			if err := s.Reconcile(); err != nil {
				s.setLastError(err.Error())
				writeErr(w, http.StatusBadRequest, err)
				return
			}
			s.monitor.ClearAllRuntimeErrors()
			s.sb.CloseClashConnections()
			s.disp.ClosePassthroughConnections()
			items := model.BuildMergedClashRuleItems(updated.Clash)
			cnDomains := model.EffectiveCNDomains(updated.Clash)
			writeJSON(w, http.StatusOK, map[string]any{
				"ok":                    true,
				"cn_domains":            cnDomains,
				"cn_domains_customized": updated.Clash.CNDomainsCustomized,
				"rules":                 items,
				"total_count":           len(items),
			})
			return
		}

		// Mode 1: Batch text editor sync
		if req.BatchText != nil {
			parsed, err := model.ParseClashCustomRulesText(*req.BatchText, "direct")
			if err != nil {
				writeErr(w, http.StatusBadRequest, err)
				return
			}
			updated, err := s.store.Update(func(cfg *model.AppConfig) error {
				cfg.Clash.CustomRules = parsed
				model.NormalizeClashConfig(&cfg.Clash)
				return nil
			})
			if err != nil {
				writeErr(w, http.StatusInternalServerError, err)
				return
			}
			if err := s.Reconcile(); err != nil {
				s.setLastError(err.Error())
				writeErr(w, http.StatusBadRequest, err)
				return
			}
			s.monitor.ClearAllRuntimeErrors()
			s.sb.CloseClashConnections()
			s.disp.ClosePassthroughConnections()
			writeJSON(w, http.StatusOK, map[string]any{
				"ok":           true,
				"custom_rules": updated.Clash.CustomRules,
			})
			return
		}

		// Mode 2: Reorder custom rules
		if len(req.OrderedIDs) > 0 {
			updated, err := s.store.Update(func(cfg *model.AppConfig) error {
				model.NormalizeClashConfig(&cfg.Clash)
				byID := make(map[string]model.ClashCustomRule, len(cfg.Clash.CustomRules))
				for _, cr := range cfg.Clash.CustomRules {
					byID[cr.ID] = cr
				}
				seen := make(map[string]bool, len(cfg.Clash.CustomRules))
				next := make([]model.ClashCustomRule, 0, len(cfg.Clash.CustomRules))
				for _, id := range req.OrderedIDs {
					if cr, ok := byID[id]; ok && !seen[id] {
						seen[id] = true
						next = append(next, cr)
					}
				}
				for _, cr := range cfg.Clash.CustomRules {
					if !seen[cr.ID] {
						next = append(next, cr)
					}
				}
				cfg.Clash.CustomRules = next
				return nil
			})
			if err != nil {
				writeErr(w, http.StatusInternalServerError, err)
				return
			}
			if err := s.Reconcile(); err != nil {
				s.setLastError(err.Error())
				writeErr(w, http.StatusBadRequest, err)
				return
			}
			s.monitor.ClearAllRuntimeErrors()
			s.sb.CloseClashConnections()
			s.disp.ClosePassthroughConnections()
			writeJSON(w, http.StatusOK, map[string]any{
				"ok":           true,
				"custom_rules": updated.Clash.CustomRules,
			})
			return
		}

		// Mode 3: Single rule toggle / update / create
		var saved model.ClashCustomRule
		updated, err := s.store.Update(func(cfg *model.AppConfig) error {
			model.NormalizeClashConfig(&cfg.Clash)
			if strings.TrimSpace(req.ID) != "" {
				idx := -1
				for i := range cfg.Clash.CustomRules {
					if cfg.Clash.CustomRules[i].ID == req.ID {
						idx = i
						break
					}
				}
				if idx < 0 {
					return errors.New("未找到该自定义规则")
				}
				cur := cfg.Clash.CustomRules[idx]
				nextType := cur.Type
				if strings.TrimSpace(req.Type) != "" {
					nextType = req.Type
				}
				nextVal := cur.Value
				if strings.TrimSpace(req.Value) != "" {
					nextVal = req.Value
				}
				nextAct := cur.Action
				if strings.TrimSpace(req.Action) != "" {
					nextAct = req.Action
				}
				nextPos := model.NormalizeClashRulePosition(cur.Position)
				if strings.TrimSpace(req.Position) != "" {
					nextPos = model.NormalizeClashRulePosition(req.Position)
				}
				nextNote := cur.Note
				if req.Note != nil {
					nextNote = strings.TrimSpace(*req.Note)
				}
				norm, err := model.NormalizeClashCustomRule(nextType, nextVal, nextAct, nextNote)
				if err != nil {
					return err
				}
				norm.ID = cur.ID
				norm.Position = nextPos
				norm.Enabled = cur.Enabled
				if req.Enabled != nil {
					norm.Enabled = *req.Enabled
				}
				cfg.Clash.CustomRules[idx] = norm
				saved = norm
				return nil
			}

			noteStr := ""
			if req.Note != nil {
				noteStr = *req.Note
			}
			norm, err := model.NormalizeClashCustomRule(req.Type, req.Value, req.Action, noteStr)
			if err != nil {
				return err
			}
			norm.Position = model.NormalizeClashRulePosition(req.Position)
			if req.Enabled != nil {
				norm.Enabled = *req.Enabled
			}

			// Deduplicate same (Type, Value): place at end when append, or at start when prepend
			next := make([]model.ClashCustomRule, 0, len(cfg.Clash.CustomRules)+1)
			for _, existing := range cfg.Clash.CustomRules {
				if existing.Type == norm.Type && strings.EqualFold(existing.Value, norm.Value) {
					norm.ID = existing.ID
					if norm.Note == "" {
						norm.Note = existing.Note
					}
					continue
				}
				next = append(next, existing)
			}
			if norm.Position == "append" {
				cfg.Clash.CustomRules = append(next, norm)
			} else {
				cfg.Clash.CustomRules = append([]model.ClashCustomRule{norm}, next...)
			}
			saved = norm
			return nil
		})
		if err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		if err := s.Reconcile(); err != nil {
			s.setLastError(err.Error())
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		s.sb.CloseClashConnections()
		s.disp.ClosePassthroughConnections()
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":           true,
			"rule":         saved,
			"custom_rules": updated.Clash.CustomRules,
		})

	case http.MethodDelete:
		id := strings.TrimSpace(r.URL.Query().Get("id"))
		if id == "" {
			writeErr(w, http.StatusBadRequest, errors.New("缺少规则 id"))
			return
		}
		updated, err := s.store.Update(func(cfg *model.AppConfig) error {
			if id == "__all__" {
				cfg.Clash.CustomRules = []model.ClashCustomRule{}
				return nil
			}
			next := cfg.Clash.CustomRules[:0]
			for _, cr := range cfg.Clash.CustomRules {
				if cr.ID != id {
					next = append(next, cr)
				}
			}
			cfg.Clash.CustomRules = next
			return nil
		})
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
		_ = s.Reconcile()
		s.sb.CloseClashConnections()
		s.disp.ClosePassthroughConnections()
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":           true,
			"custom_rules": updated.Clash.CustomRules,
		})

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleClashSubscriptions(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodPost:
		var req struct {
			Name        string `json:"name"`
			URL         string `json:"url"`
			Content     string `json:"content"`
			ImportLocal bool   `json:"import_local"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}

		subID := model.NewID("csub")
		subName := strings.TrimSpace(req.Name)
		subURL := strings.TrimSpace(req.URL)
		rawBody := strings.TrimSpace(req.Content)
		var upBytes, downBytes, totalBytes int64
		var remText, expText string

		if req.ImportLocal {
			p := s.findLocalClashPath()
			if p == "" {
				writeErr(w, http.StatusNotFound, errors.New("未在本机找到 Clash / Mihomo 配置文件"))
				return
			}
			b, err := os.ReadFile(p)
			if err != nil {
				writeErr(w, http.StatusBadRequest, err)
				return
			}
			rawBody = string(b)
			subURL = "local://clash"
			if subName == "" {
				subName = "本机 Clash 导入"
			}
		} else if subURL != "" && rawBody == "" {
			// If user pasted raw node URI (vmess://, vless://, hy2://, trojan://, ss://) into the URL field, parse directly!
			lower := strings.ToLower(subURL)
			if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
				fetchedBody, hdrName, hdrUserInfo, err := s.fetchSubscriptionURL(r.Context(), subURL)
				if err != nil {
					writeErr(w, http.StatusBadRequest, err)
					return
				}
				rawBody = fetchedBody
				if hdrUserInfo != "" {
					upBytes, downBytes, totalBytes, remText, expText = model.ParseSubscriptionUserinfo(hdrUserInfo)
				}
				if subName == "" {
					subName = hdrName
				}
				if subName == "" {
					if u, uErr := url.Parse(subURL); uErr == nil && u.Hostname() != "" {
						subName = u.Hostname()
					}
				}
			} else {
				rawBody = subURL
				subURL = ""
			}
		}

		if subName == "" {
			subName = "我的订阅"
		}
		nodes, ruleChunks, bannerRem, bannerExp, err := model.ParseClashSubscriptionFull(rawBody, subID)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		if remText == "" {
			remText = bannerRem
		}
		if expText == "" {
			expText = bannerExp
		}

		sub := model.ClashSubscription{
			ID:             subID,
			Name:           subName,
			URL:            subURL,
			UpdatedAt:      time.Now().Format("01-02 15:04"),
			UploadBytes:    upBytes,
			DownloadBytes:  downBytes,
			TotalBytes:     totalBytes,
			RemainingText:  remText,
			ExpireText:     expText,
			NodeCount:      len(nodes),
			SelectedNodeID: model.ClashAutoNodeID,
			Nodes:          nodes,
			RuleChunks:     ruleChunks,
		}

		_, err = s.store.Update(func(cfg *model.AppConfig) error {
			model.SyncActiveClashProfile(&cfg.Clash)
			cfg.Clash.Subscriptions = append(cfg.Clash.Subscriptions, sub)
			model.ActivateClashSubscription(&cfg.Clash, sub.ID)
			// Auto-enable Clash proxy only if this is the user's first imported subscription
			if len(cfg.Clash.Subscriptions) == 1 && !cfg.Clash.Enabled {
				cfg.Clash.Enabled = true
			}
			return nil
		})
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
		if err := s.Reconcile(); err != nil {
			s.setLastError(err.Error())
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		s.ClearClashQuarantine()
		s.sb.CloseClashConnections()
		s.disp.ClosePassthroughConnections()
		s.triggerAutoTransitAsync()
		s.triggerAutoClashAsync(false)

		respSub := sub
		respSub.Nodes = nil
		respSub.RuleChunks = nil
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":           true,
			"subscription": respSub,
			"added_count":  len(nodes),
		})

	case http.MethodDelete:
		id := strings.TrimSpace(r.URL.Query().Get("id"))
		if id == "" {
			writeErr(w, http.StatusBadRequest, errors.New("缺少订阅 id"))
			return
		}
		wasActive := false
		_, err := s.store.Update(func(cfg *model.AppConfig) error {
			model.SyncActiveClashProfile(&cfg.Clash)
			wasActive = cfg.Clash.ActiveSubID == id
			nextSubs := make([]model.ClashSubscription, 0, len(cfg.Clash.Subscriptions))
			for _, sub := range cfg.Clash.Subscriptions {
				if sub.ID != id {
					nextSubs = append(nextSubs, sub)
				}
			}
			cfg.Clash.Subscriptions = nextSubs

			if len(cfg.Clash.Subscriptions) == 0 {
				cfg.Clash.ActiveSubID = ""
				cfg.Clash.Nodes = []model.ClashNode{}
				cfg.Clash.RuleChunks = nil
				cfg.Clash.SelectedNodeID = model.ClashAutoNodeID
				cfg.Clash.Enabled = false
			} else if wasActive {
				model.ActivateClashSubscription(&cfg.Clash, cfg.Clash.Subscriptions[0].ID)
			}
			return nil
		})
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
		_ = s.Reconcile()
		if wasActive {
			s.ClearClashQuarantine()
			s.monitor.ClearAllRuntimeErrors()
			s.sb.CloseClashConnections()
			s.disp.ClosePassthroughConnections()
			s.triggerAutoTransitAsync()
			s.triggerAutoClashAsync(false)
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleClashSubscriptionRefresh(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.ID) == "" {
		writeErr(w, http.StatusBadRequest, errors.New("缺少订阅 ID"))
		return
	}
	count, statusCode, err := s.refreshSubscriptionByID(r.Context(), strings.TrimSpace(req.ID))
	if err != nil {
		writeErr(w, statusCode, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "node_count": count})
}

func (s *Server) refreshSubscriptionByID(ctx context.Context, subID string) (int, int, error) {
	s.subRefreshMu.Lock()
	defer s.subRefreshMu.Unlock()

	snap := s.store.Snapshot()
	var target *model.ClashSubscription
	for i := range snap.Clash.Subscriptions {
		if snap.Clash.Subscriptions[i].ID == subID {
			target = &snap.Clash.Subscriptions[i]
			break
		}
	}
	if target == nil {
		return 0, http.StatusNotFound, errors.New("未找到该订阅")
	}
	if target.URL == "" {
		return 0, http.StatusBadRequest, errors.New("手动导入的订阅没有更新链接")
	}

	var rawBody string
	var upBytes, downBytes, totalBytes int64
	var remText, expText string

	if target.URL == "local://clash" {
		p := s.findLocalClashPath()
		if p == "" {
			return 0, http.StatusNotFound, errors.New("未在本机找到 Clash 配置文件")
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return 0, http.StatusBadRequest, err
		}
		rawBody = string(b)
	} else {
		fetchedBody, _, hdrUserInfo, err := s.fetchSubscriptionURL(ctx, target.URL)
		if err != nil {
			return 0, http.StatusBadRequest, err
		}
		rawBody = fetchedBody
		if hdrUserInfo != "" {
			upBytes, downBytes, totalBytes, remText, expText = model.ParseSubscriptionUserinfo(hdrUserInfo)
		}
	}

	newNodes, newRuleChunks, bannerRem, bannerExp, err := model.ParseClashSubscriptionFull(rawBody, target.ID)
	if err != nil {
		return 0, http.StatusBadRequest, err
	}
	if remText == "" {
		remText = bannerRem
	}
	if expText == "" {
		expText = bannerExp
	}

	isActiveRefresh := false
	_, err = s.store.Update(func(cfg *model.AppConfig) error {
		model.SyncActiveClashProfile(&cfg.Clash)
		subIdx := -1
		for i := range cfg.Clash.Subscriptions {
			if cfg.Clash.Subscriptions[i].ID == target.ID {
				subIdx = i
				break
			}
		}
		if subIdx < 0 {
			return errors.New("未找到该订阅")
		}
		subEntry := &cfg.Clash.Subscriptions[subIdx]
		isActiveRefresh = cfg.Clash.ActiveSubID == target.ID

		prevSelID := subEntry.SelectedNodeID
		if isActiveRefresh && cfg.Clash.SelectedNodeID != "" {
			prevSelID = cfg.Clash.SelectedNodeID
		}
		var prevSelectedName string
		oldByKey := make(map[string][]model.ClashNode)
		for _, n := range subEntry.Nodes {
			if n.ID == prevSelID {
				prevSelectedName = n.Name
			}
			k := fmt.Sprintf("%s|%s|%s|%d", n.Name, n.Protocol, n.Server, n.Port)
			oldByKey[k] = append(oldByKey[k], n)
		}

		// Preserve stable node IDs and measured latencies so silent quota refreshes never restart sing-box.
		for i := range newNodes {
			k := fmt.Sprintf("%s|%s|%s|%d", newNodes[i].Name, newNodes[i].Protocol, newNodes[i].Server, newNodes[i].Port)
			if list := oldByKey[k]; len(list) > 0 {
				prev := list[0]
				oldByKey[k] = list[1:]
				newNodes[i].ID = prev.ID
				newNodes[i].LatencyMs = prev.LatencyMs
				newNodes[i].LastCheckedAt = prev.LastCheckedAt
			}
		}

		nextSelID := prevSelID
		if prevSelectedName != "" {
			nextSelID = model.ClashAutoNodeID
			for _, nn := range newNodes {
				if nn.Name == prevSelectedName {
					nextSelID = nn.ID
					break
				}
			}
		}

		subEntry.Nodes = newNodes
		subEntry.NodeCount = len(newNodes)
		subEntry.SelectedNodeID = nextSelID
		subEntry.UpdatedAt = time.Now().Format("01-02 15:04")
		if len(newRuleChunks) > 0 {
			subEntry.RuleChunks = newRuleChunks
		}
		if totalBytes > 0 {
			subEntry.UploadBytes = upBytes
			subEntry.DownloadBytes = downBytes
			subEntry.TotalBytes = totalBytes
		}
		if remText != "" {
			subEntry.RemainingText = remText
		}
		if expText != "" {
			subEntry.ExpireText = expText
		}

		if isActiveRefresh {
			cfg.Clash.Nodes = append([]model.ClashNode(nil), newNodes...)
			if len(newRuleChunks) > 0 {
				cfg.Clash.RuleChunks = newRuleChunks
			}
			cfg.Clash.SelectedNodeID = nextSelID
		}
		return nil
	})
	if err != nil {
		return 0, http.StatusInternalServerError, err
	}
	if isActiveRefresh {
		if err := s.Reconcile(); err != nil {
			s.setLastError(err.Error())
			return 0, http.StatusBadRequest, err
		}
		s.triggerAutoClashAsync(false)
	}
	return len(newNodes), http.StatusOK, nil
}

func (s *Server) handleClashTest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		NodeID string `json:"node_id"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)

	cfg := s.store.Snapshot()
	var targets []model.ClashNode
	for _, n := range cfg.Clash.Nodes {
		if req.NodeID == "" || n.ID == req.NodeID {
			targets = append(targets, n)
		}
	}
	if len(targets) == 0 {
		writeErr(w, http.StatusBadRequest, errors.New("没有可测速的节点"))
		return
	}

	// Clear target node latencies immediately so /api/status reflects blank state right away,
	// then write each node's latency into memory as soon as its individual probe finishes.
	targetSet := make(map[string]bool, len(targets))
	for _, t := range targets {
		targetSet[t.ID] = true
	}
	s.store.UpdateMemory(func(c *model.AppConfig) {
		for i := range c.Clash.Nodes {
			if targetSet[c.Clash.Nodes[i].ID] {
				c.Clash.Nodes[i].LatencyMs = 0
				c.Clash.Nodes[i].LastCheckedAt = ""
			}
		}
	})

	onResult := func(nodeID string, lat int64) {
		ts := time.Now().Format("15:04:05")
		s.store.UpdateMemory(func(c *model.AppConfig) {
			for i := range c.Clash.Nodes {
				if c.Clash.Nodes[i].ID == nodeID {
					c.Clash.Nodes[i].LatencyMs = lat
					c.Clash.Nodes[i].LastCheckedAt = ts
					break
				}
			}
		})
	}

	env := netenv.Detect(21899, 21999, s.userHome)
	if env.PhysicalInterface != "" {
		s.mu.Lock()
		s.lastPhysicalNIC = env.PhysicalInterface
		s.mu.Unlock()
	}
	ctx, cancel := context.WithTimeout(r.Context(), 28*time.Second)
	defer cancel()

	latencies, usedAPI := s.sb.TestClashNodesViaAPIStream(ctx, targets, onResult)
	if !usedAPI {
		var err error
		latencies, err = singbox.TestClashNodesStream(ctx, s.sb.BinPath(), env.PhysicalInterface, targets, onResult)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
	}

	if req.NodeID == "" {
		s.ClearClashQuarantine()
	}
	now := time.Now().Format("15:04:05")
	_, _ = s.store.Update(func(c *model.AppConfig) error {
		for i := range c.Clash.Nodes {
			if lat, ok := latencies[c.Clash.Nodes[i].ID]; ok {
				c.Clash.Nodes[i].LatencyMs = lat
				c.Clash.Nodes[i].LastCheckedAt = now
			}
		}
		model.SyncActiveClashProfile(&c.Clash)
		return nil
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "latencies": latencies})
}

func (s *Server) handleOptimizeClash(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	snap := s.store.Snapshot()
	if !model.IsClashAutoSelected(snap.Clash) {
		if _, err := s.store.Update(func(c *model.AppConfig) error {
			c.Clash.SelectedNodeID = model.ClashAutoNodeID
			model.SyncActiveClashProfile(&c.Clash)
			return nil
		}); err == nil {
			_ = s.Reconcile()
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 22*time.Second)
	defer cancel()
	res, err := s.optimizeAutoClash(ctx, true)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"result": res,
	})
}

func (s *Server) fetchSubscriptionURL(ctx context.Context, rawURL string) (body, hdrName, userinfo string, err error) {
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return "", "", "", errors.New("订阅链接必须是 http:// 或 https://")
	}

	doFetch := func(proxyFunc func(*http.Request) (*url.URL, error)) (string, string, string, error) {
		tr := &http.Transport{
			Proxy:               proxyFunc,
			TLSHandshakeTimeout: 8 * time.Second,
		}
		defer tr.CloseIdleConnections()
		client := &http.Client{Transport: tr, Timeout: 15 * time.Second}
		req, rErr := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
		if rErr != nil {
			return "", "", "", rErr
		}
		req.Header.Set("User-Agent", "clash-verge/v2.0.4 mihomo/1.18.0")
		resp, dErr := client.Do(req)
		if dErr != nil {
			return "", "", "", dErr
		}
		defer resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return "", "", "", fmt.Errorf("订阅服务器返回 HTTP %d", resp.StatusCode)
		}
		b, readErr := io.ReadAll(io.LimitReader(resp.Body, 8*1024*1024))
		if readErr != nil {
			return "", "", "", readErr
		}
		cdName := parseContentDispositionFilename(resp.Header.Get("Content-Disposition"))
		return string(b), cdName, resp.Header.Get("Subscription-Userinfo"), nil
	}

	// Try direct connection first (standard residential/airport CDN); if blocked/unreachable, retry via local Clash port
	// or physical NIC bound socket (bypassing any wedged WinTun virtual routes).
	body, hdrName, userinfo, err = doFetch(nil)
	if err != nil {
		cfg := s.store.Snapshot()
		if cfg.Clash.Enabled && len(cfg.Clash.Nodes) > 0 && cfg.Clash.ListenPort > 0 && s.sb.Running() {
			if pURL, pErr := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", cfg.Clash.ListenPort)); pErr == nil {
				if b2, h2, u2, e2 := doFetch(http.ProxyURL(pURL)); e2 == nil {
					return b2, h2, u2, nil
				}
			}
		}
		env := netenv.Detect(21899, 21999, s.userHome)
		if env.PhysicalInterface != "" {
			s.mu.Lock()
			s.lastPhysicalNIC = env.PhysicalInterface
			s.mu.Unlock()
			physDialer := netenv.NewPhysicalInterfaceDialer(env.PhysicalInterface, 6*time.Second, env.PhysicalDNS)
			physTr := &http.Transport{
				Proxy:                 nil,
				DialContext:           physDialer.DialContext,
				TLSHandshakeTimeout:   8 * time.Second,
				ResponseHeaderTimeout: 8 * time.Second,
			}
			client := &http.Client{Transport: physTr, Timeout: 15 * time.Second}
			if req, rErr := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil); rErr == nil {
				req.Header.Set("User-Agent", "clash-verge/v2.0.4 mihomo/1.18.0")
				if resp, dErr := client.Do(req); dErr == nil {
					b2, readErr := io.ReadAll(io.LimitReader(resp.Body, 8*1024*1024))
					cdName := parseContentDispositionFilename(resp.Header.Get("Content-Disposition"))
					uInfo := resp.Header.Get("Subscription-Userinfo")
					_ = resp.Body.Close()
					physTr.CloseIdleConnections()
					if readErr == nil && resp.StatusCode >= 200 && resp.StatusCode < 300 {
						return string(b2), cdName, uInfo, nil
					}
				} else {
					physTr.CloseIdleConnections()
				}
			}
		}
		if fbPort, _ := env.ClashFallbackPort(); fbPort > 0 {
			if pURL, pErr := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", fbPort)); pErr == nil {
				if b2, h2, u2, e2 := doFetch(http.ProxyURL(pURL)); e2 == nil {
					return b2, h2, u2, nil
				}
			}
		}
		return "", "", "", fmt.Errorf("拉取订阅失败: %w", err)
	}
	return body, hdrName, userinfo, nil
}

func parseContentDispositionFilename(cd string) string {
	if cd == "" {
		return ""
	}
	for _, part := range strings.Split(cd, ";") {
		part = strings.TrimSpace(part)
		if strings.HasPrefix(strings.ToLower(part), "filename*=") {
			v := part[len("filename*="):]
			if idx := strings.Index(v, "''"); idx >= 0 {
				v = v[idx+2:]
			}
			v = strings.Trim(v, `"' `)
			if dec, err := url.QueryUnescape(v); err == nil && dec != "" {
				return strings.TrimSuffix(dec, filepath.Ext(dec))
			}
		}
		if strings.HasPrefix(strings.ToLower(part), "filename=") {
			v := strings.Trim(part[len("filename="):], `"' `)
			if v != "" {
				return strings.TrimSuffix(v, filepath.Ext(v))
			}
		}
	}
	return ""
}

func (s *Server) handleClashCarriers(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"carriers": s.loadClashCarriers()})
}

func isDirectOverseasCarrier(name, server string) bool {
	ln := strings.ToLower(name)
	ls := strings.ToLower(server)
	for _, kw := range []string{"bgp", "中转"} {
		if strings.Contains(ln, kw) {
			return false
		}
	}
	for _, kw := range []string{"relay", "transit", "mirror."} {
		if strings.Contains(ls, kw) {
			return false
		}
	}
	return true
}

func isInfoPlaceholderNode(name string) bool {
	for _, kw := range []string{"剩余流量", "距离下次", "套餐到期", "到期时间", "官网", "网址", "群组"} {
		if strings.Contains(name, kw) {
			return true
		}
	}
	return false
}

// ExtractCarriersFromClashYAML extracts standalone encrypted proxy URIs (VLESS Reality/TLS/WS/gRPC, Hysteria2, TUIC, AnyTLS, Trojan, Shadowsocks)
// from Clash YAML (both multi-line and inline flow-map syntax) and ranks direct overseas nodes ahead of port-restricted BGP/CDN relay nodes.
func ExtractCarriersFromClashYAML(yamlText string) []singbox.TransitCandidate {
	nodes, _, _, err := model.ParseClashSubscriptionContent(yamlText, "carrier")
	if err != nil || len(nodes) == 0 {
		return nil
	}
	out := make([]singbox.TransitCandidate, 0, len(nodes))
	for _, n := range nodes {
		if strings.TrimSpace(n.URI) == "" || isInfoPlaceholderNode(n.Name) {
			continue
		}
		out = append(out, singbox.TransitCandidate{
			Name:   n.Name,
			URI:    n.URI,
			Direct: isDirectOverseasCarrier(n.Name, n.Server),
		})
	}

	// Rank direct overseas nodes ahead of domestic BGP / CDN relay nodes that commonly block non-standard ports.
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Direct != out[j].Direct {
			return out[i].Direct
		}
		return false
	})
	return out
}

func (s *Server) handleCleanShellProxy(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.userHome == "" {
		writeErr(w, http.StatusBadRequest, errors.New("未知用户主目录"))
		return
	}
	re := regexp.MustCompile(`(?ms)^# (?:Use the dedicated residential proxy|Load the current MyHomeIP binding).*?^fi\n?`)
	changedAny := false
	var backups []string
	for _, name := range []string{".zshenv", ".zshrc", ".zlogin", ".zprofile"} {
		rcPath := filepath.Join(s.userHome, name)
		b, err := os.ReadFile(rcPath)
		if err != nil {
			continue
		}
		orig := string(b)
		if !re.MatchString(orig) {
			continue
		}
		bak := rcPath + ".bak-myhomeip-" + time.Now().Format("20060102150405")
		if err := os.WriteFile(bak, b, 0o600); err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
		cleaned := re.ReplaceAllString(orig, "")
		if err := os.WriteFile(rcPath, []byte(cleaned), 0o644); err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
		changedAny = true
		backups = append(backups, bak)
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "changed": changedAny, "backups": backups})
}

func (s *Server) handleSettings(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		cfg := s.store.Snapshot()
		model.NormalizeAppTransit(&cfg)
		effCore, _, _, tbVer, sbVer, _, _, tbAvail, sbAvail := s.engineTelemetry(cfg)
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":                        true,
			"auto_start":                s.isAutoStartEnabled(),
			"engine_core":               effCore,
			"traffic_box_version":       tbVer,
			"sing_box_version":          sbVer,
			"traffic_box_available":     tbAvail,
			"sing_box_available":        sbAvail,
			"bypass_entries":            model.EffectiveBypassEntries(cfg),
			"bypass_customized":         cfg.BypassCustomized,
			"default_bypass_entries":    model.DefaultBypassEntries,
			"bypass_apps":               model.NormalizeBypassApps(cfg.BypassApps),
			"set_system_proxy":          cfg.Clash.SetSystemProxy,
			"direct_dns_mode":           model.EffectiveDirectDNSMode(cfg),
			"residential_transit_mode":  cfg.ResidentialTransitMode,
			"residential_transit_uri":   cfg.ResidentialTransitURI,
			"auto_transit_interval_min": cfg.AutoTransitIntervalMin,
		})

	case http.MethodPost:
		var req struct {
			AutoStart              *bool              `json:"auto_start"`
			BypassEntries          *[]string          `json:"bypass_entries"`
			BypassText             *string            `json:"bypass_text"`
			AddBypass              *string            `json:"add_bypass"`
			RemoveBypass           *string            `json:"remove_bypass"`
			ResetBypass            bool               `json:"reset_bypass"`
			BypassApps             *[]model.SeriesApp `json:"bypass_apps"`
			AddBypassApp           *model.SeriesApp   `json:"add_bypass_app"`
			RemoveBypassApp        *string            `json:"remove_bypass_app"`
			SetSystemProxy         *bool              `json:"set_system_proxy"`
			EngineCore             *string            `json:"engine_core"`
			DirectDNSMode          *string            `json:"direct_dns_mode"`
			ResidentialTransitMode *string            `json:"residential_transit_mode"`
			ResidentialTransitURI  *string            `json:"residential_transit_uri"`
			AutoTransitIntervalMin *int               `json:"auto_transit_interval_min"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		if req.AutoStart != nil {
			if err := s.setAutoStartEnabled(*req.AutoStart); err != nil {
				writeErr(w, http.StatusInternalServerError, err)
				return
			}
		}

		var updatedCfg model.AppConfig
		_, err := s.store.Update(func(cfg *model.AppConfig) error {
			if req.AutoStart != nil {
				cfg.AutoStart = *req.AutoStart
			}
			if req.ResetBypass {
				cfg.BypassEntries = nil
				cfg.BypassCustomized = false
			} else if req.BypassEntries != nil {
				cfg.BypassEntries = model.ParseBypassEntries(*req.BypassEntries)
				cfg.BypassCustomized = true
			} else if req.BypassText != nil {
				cfg.BypassEntries = model.ParseBypassEntries([]string{*req.BypassText})
				cfg.BypassCustomized = true
			} else if req.AddBypass != nil {
				cur := model.EffectiveBypassEntries(*cfg)
				added := model.ParseBypassEntries([]string{*req.AddBypass})
				if len(added) == 0 {
					return errors.New("请输入有效的域名、IP 或 CIDR 网段")
				}
				cfg.BypassEntries = model.ParseBypassEntries(append(cur, added...))
				cfg.BypassCustomized = true
			} else if req.RemoveBypass != nil {
				target := strings.ToLower(strings.TrimSpace(*req.RemoveBypass))
				targetASCII := model.DomainToASCII(target)
				cur := model.EffectiveBypassEntries(*cfg)
				next := make([]string, 0, len(cur))
				for _, item := range cur {
					if strings.EqualFold(item, target) {
						continue
					}
					if targetASCII != "" && model.DomainToASCII(item) == targetASCII {
						continue
					}
					next = append(next, item)
				}
				cfg.BypassEntries = next
				cfg.BypassCustomized = true
			}

			if req.BypassApps != nil {
				cfg.BypassApps = model.NormalizeBypassApps(*req.BypassApps)
			} else if req.AddBypassApp != nil {
				norm, ok := model.NormalizeBypassAppEntry(*req.AddBypassApp)
				if !ok {
					return errors.New("请输入有效的应用路径或进程名称（如 game.exe、curl）")
				}
				cfg.BypassApps = model.NormalizeBypassApps(append(append([]model.SeriesApp(nil), cfg.BypassApps...), norm))
			} else if req.RemoveBypassApp != nil {
				targetKey := model.BypassAppKey(*req.RemoveBypassApp)
				cur := model.NormalizeBypassApps(cfg.BypassApps)
				next := make([]model.SeriesApp, 0, len(cur))
				for _, item := range cur {
					if targetKey != "" && model.BypassAppKey(item.AppPath) == targetKey {
						continue
					}
					if strings.EqualFold(strings.TrimSpace(item.AppPath), strings.TrimSpace(*req.RemoveBypassApp)) {
						continue
					}
					next = append(next, item)
				}
				cfg.BypassApps = next
			}

			if req.SetSystemProxy != nil {
				cfg.Clash.SetSystemProxy = *req.SetSystemProxy
			}

			if req.EngineCore != nil {
				normCore, ok := model.ParseEngineCore(*req.EngineCore)
				if !ok {
					return fmt.Errorf("无效的代理内核: %s", *req.EngineCore)
				}
				hint := s.sb.HintBinPath()
				tbAvail := singbox.FindKernelBinary(model.EngineCoreTrafficBox, hint) != ""
				sbAvail := singbox.FindKernelBinary(model.EngineCoreSingBox, hint) != ""
				if (tbAvail || sbAvail) && singbox.FindKernelBinary(normCore, hint) == "" {
					return fmt.Errorf("本机未找到 %s 内核可执行文件", normCore)
				}
				cfg.EngineCore = normCore
			}

			if req.DirectDNSMode != nil {
				normDNSMode, ok := model.ParseDirectDNSMode(*req.DirectDNSMode)
				if !ok {
					return fmt.Errorf("无效的直连 DNS 模式: %s", *req.DirectDNSMode)
				}
				cfg.DirectDNSMode = normDNSMode
			}

			if req.ResidentialTransitMode != nil || req.ResidentialTransitURI != nil {
				mode := cfg.ResidentialTransitMode
				if req.ResidentialTransitMode != nil {
					mode = strings.ToLower(strings.TrimSpace(*req.ResidentialTransitMode))
				}
				uri := cfg.ResidentialTransitURI
				if req.ResidentialTransitURI != nil {
					uri = strings.TrimSpace(*req.ResidentialTransitURI)
				}
				switch mode {
				case model.TransitModeAuto:
					cfg.ResidentialTransitMode = model.TransitModeAuto
					cfg.ResidentialTransitURI = ""
				case model.TransitModeDirect:
					cfg.ResidentialTransitMode = model.TransitModeDirect
					cfg.ResidentialTransitURI = ""
				case model.TransitModeCustom:
					if uri == "" {
						return errors.New("自定义前置模式需要填写有效的节点 URI（vless:// / hy2:// / trojan:// / ss://）")
					}
					if _, tErr := model.BuildTransitOutbound(uri, "transit-validate", "en0"); tErr != nil {
						return fmt.Errorf("前置节点 URI 格式无效: %w", tErr)
					}
					cfg.ResidentialTransitMode = model.TransitModeCustom
					cfg.ResidentialTransitURI = uri
				default:
					cfg.ResidentialTransitMode = model.TransitModeClash
					cfg.ResidentialTransitURI = ""
				}
				for i := range cfg.Proxies {
					cfg.Proxies[i].TransitMode = cfg.ResidentialTransitMode
					cfg.Proxies[i].TransitURI = cfg.ResidentialTransitURI
					cfg.Proxies[i].LastError = ""
				}
			}

			if req.AutoTransitIntervalMin != nil {
				v := *req.AutoTransitIntervalMin
				if v < model.MinAutoTransitIntervalMin || v > model.MaxAutoTransitIntervalMin {
					return fmt.Errorf("智能优选巡检间隔需在 %d ~ %d 分钟之间", model.MinAutoTransitIntervalMin, model.MaxAutoTransitIntervalMin)
				}
				cfg.AutoTransitIntervalMin = v
			}

			updatedCfg = *cfg
			return nil
		})
		if err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		needReconcile := req.ResetBypass || req.BypassEntries != nil || req.BypassText != nil ||
			req.AddBypass != nil || req.RemoveBypass != nil ||
			req.BypassApps != nil || req.AddBypassApp != nil || req.RemoveBypassApp != nil ||
			req.SetSystemProxy != nil || req.EngineCore != nil || req.DirectDNSMode != nil ||
			req.ResidentialTransitMode != nil || req.ResidentialTransitURI != nil
		if req.EngineCore != nil {
			s.sb.PreemptForCoreSwitch(updatedCfg.EngineCore)
		}
		if needReconcile {
			if err := s.Reconcile(); err != nil {
				var tunErr *singbox.TUNStartError
				if req.EngineCore != nil && errors.As(err, &tunErr) {
					// Keep the newly selected kernel active in non-TUN fallback mode while TUNWarning explains the fallback.
				} else {
					if !errors.As(err, &tunErr) {
						s.setLastError(err.Error())
					}
					writeErr(w, http.StatusBadRequest, err)
					return
				}
			}
			s.monitor.ClearAllRuntimeErrors()
			s.sb.CloseClashConnections()
			s.disp.ClosePassthroughConnections()
		}
		if req.DirectDNSMode != nil {
			netenv.FlushSystemDNSCache()
			if model.EffectiveDirectDNSMode(updatedCfg) == model.DirectDNSModeAuto {
				s.dohNetworkChanged.Store(true)
				s.wakeDirectDNSLoop()
			}
		}
		if req.AutoTransitIntervalMin != nil {
			s.wakeAutoTransitLoop()
		}
		if req.ResidentialTransitMode != nil && updatedCfg.ResidentialTransitMode == model.TransitModeAuto {
			s.triggerAutoTransitAsync()
		}
		model.NormalizeAppTransit(&updatedCfg)
		effCore, _, _, tbVer, sbVer, _, _, tbAvail, sbAvail := s.engineTelemetry(updatedCfg)
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":                        true,
			"auto_start":                s.isAutoStartEnabled(),
			"engine_core":               effCore,
			"traffic_box_version":       tbVer,
			"sing_box_version":          sbVer,
			"traffic_box_available":     tbAvail,
			"sing_box_available":        sbAvail,
			"bypass_entries":            model.EffectiveBypassEntries(updatedCfg),
			"bypass_customized":         updatedCfg.BypassCustomized,
			"bypass_apps":               model.NormalizeBypassApps(updatedCfg.BypassApps),
			"set_system_proxy":          updatedCfg.Clash.SetSystemProxy,
			"direct_dns_mode":           model.EffectiveDirectDNSMode(updatedCfg),
			"residential_transit_mode":  updatedCfg.ResidentialTransitMode,
			"residential_transit_uri":   updatedCfg.ResidentialTransitURI,
			"auto_transit_interval_min": updatedCfg.AutoTransitIntervalMin,
		})

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, err error) {
	writeJSON(w, code, map[string]any{"ok": false, "error": err.Error()})
}

func dirFilesSize(root string) int64 {
	st, err := os.Stat(root)
	if err != nil {
		return 0
	}
	if !st.IsDir() {
		return st.Size()
	}
	var total int64
	_ = filepath.WalkDir(root, func(_ string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil || d.IsDir() {
			return nil
		}
		if info, iErr := d.Info(); iErr == nil {
			total += info.Size()
		}
		return nil
	})
	return total
}

func removeUnlockedFilesInDir(root string) int64 {
	st, err := os.Stat(root)
	if err != nil || !st.IsDir() {
		return 0
	}
	var freed int64
	var subdirs []string
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if d.IsDir() {
			if p != root {
				subdirs = append(subdirs, p)
			}
			return nil
		}
		var sz int64
		if info, iErr := d.Info(); iErr == nil {
			sz = info.Size()
		}
		if os.Remove(p) == nil {
			freed += sz
		}
		return nil
	})
	for i := len(subdirs) - 1; i >= 0; i-- {
		_ = os.Remove(subdirs[i])
	}
	return freed
}

func truncateFileBytes(p string) int64 {
	st, err := os.Stat(p)
	if err != nil || st.IsDir() || st.Size() <= 0 {
		return 0
	}
	sz := st.Size()
	if os.Truncate(p, 0) == nil {
		return sz
	}
	return 0
}

func (s *Server) staleTempMatches() []string {
	tmpRoot := os.TempDir()
	entries, err := os.ReadDir(tmpRoot)
	if err != nil {
		return nil
	}
	prefixes := []string{
		"myhomeip-autoupdate-",
		"myhomeip-autotest-",
		"myhomeip-clashtest-",
		"myhomeip-opttransit-",
	}
	var out []string
	for _, e := range entries {
		name := e.Name()
		for _, pref := range prefixes {
			if strings.HasPrefix(name, pref) {
				out = append(out, filepath.Join(tmpRoot, name))
				break
			}
		}
	}
	return out
}

func (s *Server) measureSystemCacheBytes() int64 {
	var total int64
	cfgDir := s.store.Dir()
	total += dirFilesSize(filepath.Join(cfgDir, "sing-box.log"))
	total += dirFilesSize(filepath.Join(cfgDir, "cache.db"))
	for _, m := range s.staleTempMatches() {
		total += dirFilesSize(m)
	}
	pDirs, pLogs := s.platformCacheDirs()
	for _, d := range pDirs {
		total += dirFilesSize(d)
	}
	for _, lp := range pLogs {
		total += dirFilesSize(lp)
	}
	return total
}

func (s *Server) clearSystemCaches() (freed int64, remaining int64) {
	cfgDir := s.store.Dir()
	freed += truncateFileBytes(filepath.Join(cfgDir, "sing-box.log"))
	if st, err := os.Stat(filepath.Join(cfgDir, "cache.db")); err == nil && !st.IsDir() {
		if os.Remove(filepath.Join(cfgDir, "cache.db")) == nil {
			freed += st.Size()
		}
	}
	for _, m := range s.staleTempMatches() {
		sz := dirFilesSize(m)
		if os.RemoveAll(m) == nil {
			freed += sz
		}
	}
	freed += s.clearPlatformCaches()
	if s.updater != nil {
		s.updater.InvalidateGHCache()
	}
	return freed, s.measureSystemCacheBytes()
}

func (s *Server) handleSystemCache(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		b := s.measureSystemCacheBytes()
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":          true,
			"config_dir":  s.store.Dir(),
			"cache_bytes": b,
			"cache_text":  model.FormatByteSize(b),
		})
	case http.MethodPost:
		freed, rem := s.clearSystemCaches()
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":          true,
			"config_dir":  s.store.Dir(),
			"freed_bytes": freed,
			"freed_text":  model.FormatByteSize(freed),
			"cache_bytes": rem,
			"cache_text":  model.FormatByteSize(rem),
		})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleOpenConfigDir(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	dir := s.store.Dir()
	_ = os.MkdirAll(dir, 0o700)
	opened, _ := s.openConfigDirectoryNative(dir)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"opened":     opened,
		"config_dir": dir,
	})
}
