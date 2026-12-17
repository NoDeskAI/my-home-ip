package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"my-home-ip/internal/model"
	"my-home-ip/internal/netenv"
	"my-home-ip/internal/procmap"
	"my-home-ip/internal/singbox"
)

// RouteSimulateResponse describes the exact end-to-end routing, DNS, transit, and exit decision for a test query.
type RouteSimulateResponse struct {
	OK           bool     `json:"ok"`
	TargetInput  string   `json:"target_input"`
	ParsedHost   string   `json:"parsed_host"`
	ParsedPort   int      `json:"parsed_port"`
	AppLabel     string   `json:"app_label"`
	Category     string   `json:"category"` // "direct", "residential", "proxy", "reject", "vpn"
	MatchedStage string   `json:"matched_stage"`
	MatchedRule  string   `json:"matched_rule"`
	DNSPath      string   `json:"dns_path"`
	TransitHop   string   `json:"transit_hop,omitempty"`
	ExitHop      string   `json:"exit_hop"`
	FailPolicy   string   `json:"fail_policy,omitempty"`
	ResolvedIPs  []string `json:"resolved_ips,omitempty"`
	Chain        []string `json:"chain"`
}

func parseSimulateTarget(raw string) (host string, port int, err error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", 0, errors.New("请输入要测试分流走向的域名、URL 或 IP 地址")
	}
	port = 443
	if strings.Contains(s, "://") {
		u, uErr := url.Parse(s)
		if uErr != nil || u.Hostname() == "" {
			return "", 0, errors.New("URL 格式无效，请输入有效的域名、URL 或 IP")
		}
		host = strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
		if p, pErr := strconv.Atoi(u.Port()); pErr == nil && p > 0 && p <= 65535 {
			port = p
		} else if strings.EqualFold(u.Scheme, "http") {
			port = 80
		}
		return host, port, nil
	}
	if idx := strings.IndexAny(s, "/?#"); idx >= 0 {
		s = s[:idx]
	}
	if h, pStr, sErr := net.SplitHostPort(s); sErr == nil {
		if p, pErr := strconv.Atoi(pStr); pErr == nil && p > 0 && p <= 65535 {
			port = p
		}
		host = strings.ToLower(strings.TrimSuffix(strings.Trim(h, "[]"), "."))
		if host == "" {
			return "", 0, errors.New("目标主机不能为空")
		}
		return host, port, nil
	}
	host = strings.ToLower(strings.TrimSuffix(strings.Trim(s, "[]"), "."))
	if host == "" {
		return "", 0, errors.New("目标主机不能为空")
	}
	return host, port, nil
}

func describeDirectDNS(cfg model.AppConfig, physNIC string) string {
	switch model.EffectiveDirectDNSMode(cfg) {
	case model.DirectDNSModeDoH:
		return fmt.Sprintf("加密 DoH 直连 (https://223.5.5.5/dns-query, %s)", physNIC)
	case model.DirectDNSModeSystem:
		return fmt.Sprintf("物理网卡系统 DNS (%s)", physNIC)
	default:
		return fmt.Sprintf("智能直连 DNS (加密 DoH 223.5.5.5 优先, %s)", physNIC)
	}
}

func describeResidentialTransitHop(p model.ResidentialProxy, cfg model.AppConfig, activeClashName, physNIC string) string {
	switch model.EffectiveTransitMode(p) {
	case model.TransitModeDirect:
		return fmt.Sprintf("物理网卡直连 (%s)", physNIC)
	case model.TransitModeCustom:
		if u, err := url.Parse(strings.TrimSpace(p.TransitURI)); err == nil && u.Host != "" {
			return fmt.Sprintf("独立前置节点 (%s://%s)", strings.ToLower(u.Scheme), u.Host)
		}
		return "独立前置节点"
	case model.TransitModeAuto:
		if p.AutoTransitNodeName != "" {
			if p.AutoTransitLatencyMs > 0 {
				return fmt.Sprintf("智能优选前置: %s (双跳 %dms)", p.AutoTransitNodeName, p.AutoTransitLatencyMs)
			}
			return "智能优选前置: " + p.AutoTransitNodeName
		}
		if len(cfg.Clash.Nodes) > 0 && activeClashName != "" {
			return "智能优选前置: " + activeClashName
		}
		return fmt.Sprintf("智能优选前置 (未导入订阅, 回退 %s)", physNIC)
	default:
		if len(cfg.Clash.Nodes) > 0 && activeClashName != "" {
			return "跟随常规代理: " + activeClashName
		}
		return fmt.Sprintf("无可用订阅前置 (回退 %s)", physNIC)
	}
}

func (s *Server) handleSimulateRoute(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Target  string `json:"target"`
		AppPath string `json:"app_path"`
		App     string `json:"app"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if strings.TrimSpace(req.AppPath) == "" && strings.TrimSpace(req.App) != "" {
		req.AppPath = req.App
	}
	host, port, err := parseSimulateTarget(req.Target)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}

	cfg := s.store.Snapshot()
	model.NormalizeClashConfig(&cfg.Clash)
	env := netenv.Detect(21899, 21999, s.userHome)
	physNIC := env.PhysicalInterface
	if physNIC == "" {
		physNIC = defaultPhysNICFallback()
	}

	rawApp := strings.TrimSpace(req.AppPath)
	appLabel := "任意客户端 / 浏览器"
	var pinfo procmap.ProcessInfo
	if rawApp != "" {
		if model.IsBareProcessName(rawApp) {
			appLabel = rawApp
			pinfo = procmap.ProcessInfo{ProcessName: rawApp, ExecPath: rawApp}
		} else {
			cleanApp := model.CleanCrossPlatformAppPath(rawApp)
			dispName := model.CrossPlatformAppName(cleanApp)
			if dispName == "" {
				dispName = procmap.BaseName(cleanApp)
			}
			if dispName != "" {
				appLabel = dispName
			} else {
				appLabel = cleanApp
			}
			pinfo = procmap.ProcessInfo{
				ProcessName:   dispName,
				AppBundlePath: cleanApp,
				ExecPath:      cleanApp,
			}
		}
	}

	directDNS := describeDirectDNS(cfg, physNIC)
	directExit := fmt.Sprintf("物理网卡直连 (%s)", physNIC)
	activeClashName := s.sb.ResolveActiveClashName(cfg.Clash.Nodes)
	if activeClashName == "" && len(cfg.Clash.Nodes) > 0 {
		if cfg.Clash.SelectedNodeID != "" && cfg.Clash.SelectedNodeID != "__auto__" {
			for _, n := range cfg.Clash.Nodes {
				if n.ID == cfg.Clash.SelectedNodeID {
					activeClashName = n.Name
					break
				}
			}
		} else if cfg.Clash.AutoNodeName != "" {
			activeClashName = cfg.Clash.AutoNodeName
		}
		if activeClashName == "" {
			activeClashName = cfg.Clash.Nodes[0].Name
		}
	}
	clashExitLabel := "常规代理节点"
	if activeClashName != "" {
		clashExitLabel = "常规代理: " + activeClashName
	}

	targetIP := net.ParseIP(host)
	bypassEntries := model.EffectiveBypassEntries(cfg)
	bypassDomains, bypassCIDRs := model.SplitBypassDomainsAndCIDRs(bypassEntries)

	buildChain := func(hops ...string) []string {
		out := make([]string, 0, len(hops))
		for _, h := range hops {
			if strings.TrimSpace(h) != "" {
				out = append(out, h)
			}
		}
		return out
	}

	// --- Priority 0a: Corporate VPN Split-DNS & Routes ---
	for _, vt := range env.VPNTunnels {
		if vt.Interface == "" {
			continue
		}
		vpnExit := "企业 VPN 隧道 (" + vt.Interface + ")"
		if targetIP == nil && len(vt.DNSDomains) > 0 && model.MatchDomainSuffixList(host, vt.DNSDomains) {
			vpnDNS := directDNS
			if len(vt.DNSServers) > 0 {
				vpnDNS = fmt.Sprintf("VPN 内网 DNS (%s 经 %s)", vt.DNSServers[0], vt.Interface)
			}
			writeJSON(w, http.StatusOK, RouteSimulateResponse{
				OK:           true,
				TargetInput:  req.Target,
				ParsedHost:   host,
				ParsedPort:   port,
				AppLabel:     appLabel,
				Category:     "vpn",
				MatchedStage: "企业 VPN 内网保护 (Priority 0)",
				MatchedRule:  "VPN Split-DNS 域名匹配",
				DNSPath:      vpnDNS,
				ExitHop:      vpnExit,
				Chain:        buildChain(appLabel, vpnDNS, vpnExit, fmt.Sprintf("%s:%d", host, port)),
			})
			return
		}
		if targetIP != nil {
			for _, cidr := range vt.Routes {
				if _, ipNet, cErr := net.ParseCIDR(cidr); cErr == nil && ipNet.Contains(targetIP) {
					writeJSON(w, http.StatusOK, RouteSimulateResponse{
						OK:           true,
						TargetInput:  req.Target,
						ParsedHost:   host,
						ParsedPort:   port,
						AppLabel:     appLabel,
						Category:     "vpn",
						MatchedStage: "企业 VPN 内网保护 (Priority 0)",
						MatchedRule:  "VPN 路由网段 " + cidr,
						DNSPath:      "无需 DNS 解析 (IP 直访)",
						ExitHop:      vpnExit,
						Chain:        buildChain(appLabel, vpnExit, fmt.Sprintf("%s:%d", host, port)),
					})
					return
				}
			}
		}
	}

	// --- Priority 0b: Forced-Direct Apps & Processes (cfg.BypassApps) ---
	if rawApp != "" {
		if matched, entry := procmap.MatchesBypassApps(pinfo, cfg.BypassApps); matched {
			dnsInfo := directDNS
			if targetIP != nil {
				dnsInfo = "无需 DNS 解析 (IP 直访)"
			}
			writeJSON(w, http.StatusOK, RouteSimulateResponse{
				OK:           true,
				TargetInput:  req.Target,
				ParsedHost:   host,
				ParsedPort:   port,
				AppLabel:     appLabel,
				Category:     "direct",
				MatchedStage: "强制直连应用与进程 (Priority 0)",
				MatchedRule:  fmt.Sprintf("强制直连项: %s (%s)", entry.AppName, entry.AppPath),
				DNSPath:      dnsInfo,
				ExitHop:      directExit,
				Chain:        buildChain(appLabel, "跳过 TUN 与全部代理", directExit, fmt.Sprintf("%s:%d", host, port)),
			})
			return
		}
	}

	// --- Priority 0c: Loopback / Private LAN / Explicit Bypass Pool ---
	if host == "localhost" || (targetIP != nil && (targetIP.IsLoopback() || targetIP.IsPrivate() || targetIP.IsLinkLocalUnicast())) {
		writeJSON(w, http.StatusOK, RouteSimulateResponse{
			OK:           true,
			TargetInput:  req.Target,
			ParsedHost:   host,
			ParsedPort:   port,
			AppLabel:     appLabel,
			Category:     "direct",
			MatchedStage: "本机与局域网直通 (Priority 0)",
			MatchedRule:  "ip_is_private / localhost",
			DNSPath:      "本地解析 / IP 直访",
			ExitHop:      directExit,
			Chain:        buildChain(appLabel, directExit, fmt.Sprintf("%s:%d", host, port)),
		})
		return
	}
	if targetIP == nil && model.MatchDomainSuffixList(host, bypassDomains) {
		writeJSON(w, http.StatusOK, RouteSimulateResponse{
			OK:           true,
			TargetInput:  req.Target,
			ParsedHost:   host,
			ParsedPort:   port,
			AppLabel:     appLabel,
			Category:     "direct",
			MatchedStage: "过滤与不代理池 (Priority 0)",
			MatchedRule:  "不代理池域名匹配",
			DNSPath:      directDNS,
			ExitHop:      directExit,
			Chain:        buildChain(appLabel, directDNS, directExit, fmt.Sprintf("%s:%d", host, port)),
		})
		return
	}
	if targetIP != nil {
		for _, cidr := range bypassCIDRs {
			if _, ipNet, cErr := net.ParseCIDR(cidr); cErr == nil && ipNet.Contains(targetIP) {
				writeJSON(w, http.StatusOK, RouteSimulateResponse{
					OK:           true,
					TargetInput:  req.Target,
					ParsedHost:   host,
					ParsedPort:   port,
					AppLabel:     appLabel,
					Category:     "direct",
					MatchedStage: "过滤与不代理池 (Priority 0)",
					MatchedRule:  "不代理池网段 " + cidr,
					DNSPath:      "无需 DNS 解析 (IP 直访)",
					ExitHop:      directExit,
					Chain:        buildChain(appLabel, directExit, fmt.Sprintf("%s:%d", host, port)),
				})
				return
			}
		}
	}

	proxyByID := make(map[string]model.ResidentialProxy, len(cfg.Proxies))
	for _, p := range cfg.Proxies {
		proxyByID[p.ID] = p
	}

	buildResidentialDecision := func(stage, ruleDesc, primaryID, backupID, failMode string) RouteSimulateResponse {
		effFail := model.EffectiveSeriesFailMode(failMode)
		candidates := s.disp.ResolveResidentialCandidates(proxyByID, primaryID, backupID)
		policyText := "严格防泄漏熔断 (不可达时阻断，绝不泄漏真实 IP)"
		if backupP, okB := proxyByID[backupID]; okB && backupID != primaryID {
			if effFail == model.SeriesFailModeFallbackProxy {
				policyText = fmt.Sprintf("主备自动切换 (备用: %s)，均故障时回退常规代理", backupP.Name)
			} else {
				policyText = fmt.Sprintf("主备自动切换 (备用: %s) + 防泄漏熔断", backupP.Name)
			}
		} else if effFail == model.SeriesFailModeFallbackProxy {
			policyText = "节点故障时允许回退常规代理"
		}

		if len(candidates) == 0 {
			if effFail == model.SeriesFailModeFallbackProxy && cfg.Clash.Enabled && len(cfg.Clash.Nodes) > 0 {
				return RouteSimulateResponse{
					OK:           true,
					TargetInput:  req.Target,
					ParsedHost:   host,
					ParsedPort:   port,
					AppLabel:     appLabel,
					Category:     "proxy",
					MatchedStage: stage,
					MatchedRule:  ruleDesc + " (家宽节点未就绪，已按策略回退常规代理)",
					DNSPath:      "代理远端 DNS (1.1.1.1)",
					ExitHop:      clashExitLabel,
					FailPolicy:   policyText,
					Chain:        buildChain(appLabel, clashExitLabel, fmt.Sprintf("%s:%d", host, port)),
				}
			}
			return RouteSimulateResponse{
				OK:           true,
				TargetInput:  req.Target,
				ParsedHost:   host,
				ParsedPort:   port,
				AppLabel:     appLabel,
				Category:     "reject",
				MatchedStage: stage,
				MatchedRule:  ruleDesc,
				DNSPath:      "已阻断 (REFUSED)",
				ExitHop:      "防泄漏熔断阻断 (家宽出口不可用)",
				FailPolicy:   policyText,
				Chain:        buildChain(appLabel, "防泄漏熔断阻断"),
			}
		}

		chosen := candidates[0]
		exitDesc := "家宽出口: " + chosen.Name
		if chosen.LastExitIP != "" {
			if chosen.LastCountry != "" {
				exitDesc = fmt.Sprintf("家宽出口: %s (%s %s)", chosen.Name, chosen.LastCountry, chosen.LastExitIP)
			} else {
				exitDesc = fmt.Sprintf("家宽出口: %s (%s)", chosen.Name, chosen.LastExitIP)
			}
		}
		if primaryID != "" && chosen.ID != primaryID {
			exitDesc += " [备用容灾生效中]"
		}
		transitHop := describeResidentialTransitHop(chosen, cfg, activeClashName, physNIC)
		dnsHop := fmt.Sprintf("家宽远端 DNS (1.1.1.1 经 %s)", chosen.Name)
		if targetIP != nil {
			dnsHop = "无需 DNS 解析 (IP 直访)"
		}
		return RouteSimulateResponse{
			OK:           true,
			TargetInput:  req.Target,
			ParsedHost:   host,
			ParsedPort:   port,
			AppLabel:     appLabel,
			Category:     "residential",
			MatchedStage: stage,
			MatchedRule:  ruleDesc,
			DNSPath:      dnsHop,
			TransitHop:   transitHop,
			ExitHop:      exitDesc,
			FailPolicy:   policyText,
			Chain:        buildChain(appLabel, transitHop, exitDesc, fmt.Sprintf("%s:%d", host, port)),
		}
	}

	// --- Priority 1: Residential Templates (when master residential switch cfg.Enabled is ON) ---
	if cfg.Enabled {
		effApps := model.EffectiveAppRules(cfg)
		domGroups := model.EffectiveDomainRules(cfg)
		cnDomains := model.EffectiveCNDomains(cfg.Clash)

		// Priority 1a: Pinned App in an enabled Residential Template
		if rawApp != "" {
			for _, r := range effApps {
				if matched, _ := procmap.MatchesBypassApps(pinfo, []model.SeriesApp{{AppName: r.AppName, AppPath: r.AppPath}}); matched {
					// Check safe CN domain protection for pinned apps (e.g. Antigravity calling npmmirror.com)
					if targetIP == nil {
						claimedBySeries := false
						if mDom, _ := model.MatchDomain(host, domGroups); mDom {
							claimedBySeries = true
						}
						if !claimedBySeries && (model.MatchCustomDirectHost(host, cfg.Clash.CustomRules) || model.MatchCNDomain(host, cnDomains)) {
							writeJSON(w, http.StatusOK, RouteSimulateResponse{
								OK:           true,
								TargetInput:  req.Target,
								ParsedHost:   host,
								ParsedPort:   port,
								AppLabel:     appLabel,
								Category:     "direct",
								MatchedStage: "家宽关联应用大陆域名直连保护 (Priority 1a)",
								MatchedRule:  fmt.Sprintf("模板「%s」关联应用访问大陆/直连域名豁免", r.AppName),
								DNSPath:      directDNS,
								ExitHop:      directExit,
								Chain:        buildChain(appLabel, directDNS, directExit, fmt.Sprintf("%s:%d", host, port)),
							})
							return
						}
					}
					writeJSON(w, http.StatusOK, buildResidentialDecision(
						"家宽模板应用锁定 (Priority 1a)",
						fmt.Sprintf("模板「%s」关联应用 (%s)", r.AppName, r.AppPath),
						r.ProxyID, r.BackupProxyID, r.FailMode,
					))
					return
				}
			}
		}

		// Priority 1b: Domain Rule in an enabled Residential Template
		if targetIP == nil {
			if matched, grp := model.MatchDomain(host, domGroups); matched {
				writeJSON(w, http.StatusOK, buildResidentialDecision(
					"家宽模板域名分流 (Priority 1b)",
					fmt.Sprintf("模板「%s」域名集合匹配", grp.SeriesName),
					grp.ProxyID, grp.BackupProxyID, grp.FailMode,
				))
				return
			}
		}
	}

	// --- Priority 2: General Clash Proxy ---
	clashActive := cfg.Clash.Enabled && len(cfg.Clash.Nodes) > 0
	if !clashActive {
		dnsInfo := directDNS
		if targetIP != nil {
			dnsInfo = "无需 DNS 解析 (IP 直访)"
		}
		writeJSON(w, http.StatusOK, RouteSimulateResponse{
			OK:           true,
			TargetInput:  req.Target,
			ParsedHost:   host,
			ParsedPort:   port,
			AppLabel:     appLabel,
			Category:     "direct",
			MatchedStage: "常规代理未开启",
			MatchedRule:  "默认物理网卡直出",
			DNSPath:      dnsInfo,
			ExitHop:      directExit,
			Chain:        buildChain(appLabel, directExit, fmt.Sprintf("%s:%d", host, port)),
		})
		return
	}

	switch cfg.Clash.Mode {
	case "direct":
		dnsInfo := directDNS
		if targetIP != nil {
			dnsInfo = "无需 DNS 解析 (IP 直访)"
		}
		writeJSON(w, http.StatusOK, RouteSimulateResponse{
			OK:           true,
			TargetInput:  req.Target,
			ParsedHost:   host,
			ParsedPort:   port,
			AppLabel:     appLabel,
			Category:     "direct",
			MatchedStage: "常规代理 (直连模式)",
			MatchedRule:  "全局直连模式",
			DNSPath:      dnsInfo,
			ExitHop:      directExit,
			Chain:        buildChain(appLabel, directExit, fmt.Sprintf("%s:%d", host, port)),
		})
		return

	case "global":
		dnsInfo := "代理远端 DNS (1.1.1.1)"
		if targetIP != nil {
			dnsInfo = "无需 DNS 解析 (IP 直访)"
		}
		writeJSON(w, http.StatusOK, RouteSimulateResponse{
			OK:           true,
			TargetInput:  req.Target,
			ParsedHost:   host,
			ParsedPort:   port,
			AppLabel:     appLabel,
			Category:     "proxy",
			MatchedStage: "常规代理 (全局模式)",
			MatchedRule:  "GLOBAL -> PROXY",
			DNSPath:      dnsInfo,
			ExitHop:      clashExitLabel,
			Chain:        buildChain(appLabel, dnsInfo, clashExitLabel, fmt.Sprintf("%s:%d", host, port)),
		})
		return
	}

	// Clash "rule" mode cascade: Prepend Custom -> Subscription Chunks -> Append Custom -> CN Domains / Geosite-CN -> Geosite-NonCN -> Resolve + GeoIP-CN -> MATCH
	respondClashAction := func(stage, ruleText, action string, resolvedIPs []string) {
		switch action {
		case "direct":
			dnsInfo := directDNS
			if targetIP != nil {
				dnsInfo = "无需 DNS 解析 (IP 直访)"
			}
			writeJSON(w, http.StatusOK, RouteSimulateResponse{
				OK:           true,
				TargetInput:  req.Target,
				ParsedHost:   host,
				ParsedPort:   port,
				AppLabel:     appLabel,
				Category:     "direct",
				MatchedStage: stage,
				MatchedRule:  ruleText + " -> DIRECT",
				DNSPath:      dnsInfo,
				ExitHop:      directExit,
				ResolvedIPs:  resolvedIPs,
				Chain:        buildChain(appLabel, dnsInfo, directExit, fmt.Sprintf("%s:%d", host, port)),
			})
		case "reject":
			writeJSON(w, http.StatusOK, RouteSimulateResponse{
				OK:           true,
				TargetInput:  req.Target,
				ParsedHost:   host,
				ParsedPort:   port,
				AppLabel:     appLabel,
				Category:     "reject",
				MatchedStage: stage,
				MatchedRule:  ruleText + " -> REJECT",
				DNSPath:      "已拦截",
				ExitHop:      "规则拦截 (REJECT)",
				ResolvedIPs:  resolvedIPs,
				Chain:        buildChain(appLabel, "规则拦截 (REJECT)"),
			})
		default:
			dnsInfo := "代理远端 DNS (1.1.1.1)"
			if len(resolvedIPs) > 0 {
				dnsInfo = fmt.Sprintf("%s (解析 IP 非大陆，转交代理)", directDNS)
			} else if targetIP != nil {
				dnsInfo = "无需 DNS 解析 (IP 直访)"
			}
			writeJSON(w, http.StatusOK, RouteSimulateResponse{
				OK:           true,
				TargetInput:  req.Target,
				ParsedHost:   host,
				ParsedPort:   port,
				AppLabel:     appLabel,
				Category:     "proxy",
				MatchedStage: stage,
				MatchedRule:  ruleText + " -> PROXY",
				DNSPath:      dnsInfo,
				ExitHop:      clashExitLabel,
				ResolvedIPs:  resolvedIPs,
				Chain:        buildChain(appLabel, dnsInfo, clashExitLabel, fmt.Sprintf("%s:%d", host, port)),
			})
		}
	}

	evalCustomList := func(wantAppend bool) (ruleDesc, action string, ok bool) {
		hCanon := model.CanonicalHostFast(host)
		for _, cr := range cfg.Clash.CustomRules {
			if !cr.Enabled {
				continue
			}
			isAppend := model.NormalizeClashRulePosition(cr.Position) == "append"
			if isAppend != wantAppend {
				continue
			}
			switch cr.Type {
			case "DOMAIN":
				if targetIP == nil && hCanon == model.CanonicalHostFast(cr.Value) {
					return fmt.Sprintf("DOMAIN,%s", cr.Value), cr.Action, true
				}
			case "DOMAIN-SUFFIX":
				rv := model.CanonicalHostFast(cr.Value)
				if targetIP == nil && (hCanon == rv || strings.HasSuffix(hCanon, "."+rv)) {
					return fmt.Sprintf("DOMAIN-SUFFIX,%s", cr.Value), cr.Action, true
				}
			case "DOMAIN-KEYWORD":
				if targetIP == nil {
					for _, kw := range model.ExpandKeywordForWire(cr.Value) {
						if strings.Contains(hCanon, kw) || strings.Contains(host, kw) {
							return fmt.Sprintf("DOMAIN-KEYWORD,%s", cr.Value), cr.Action, true
						}
					}
				}
			case "IP-CIDR":
				if targetIP != nil {
					if _, ipNet, cErr := net.ParseCIDR(strings.TrimSpace(cr.Value)); cErr == nil && ipNet.Contains(targetIP) {
						return fmt.Sprintf("IP-CIDR,%s", cr.Value), cr.Action, true
					}
				}
			case "DST-PORT":
				if matchPortSpec(port, cr.Value) {
					return fmt.Sprintf("DST-PORT,%s", cr.Value), cr.Action, true
				}
			case "PROCESS-NAME":
				if rawApp != "" {
					if mProc, _ := procmap.MatchesBypassApps(pinfo, []model.SeriesApp{{AppName: cr.Value, AppPath: cr.Value}}); mProc {
						return fmt.Sprintf("PROCESS-NAME,%s", cr.Value), cr.Action, true
					}
				}
			}
		}
		return "", "", false
	}

	// 2a. Prepend Custom Rules
	if rDesc, act, ok := evalCustomList(false); ok {
		respondClashAction("自定义前置规则 (Priority 2a)", rDesc, act, nil)
		return
	}

	// 2b. Subscription RuleChunks
	hCanon := model.CanonicalHostFast(host)
	for _, ch := range cfg.Clash.RuleChunks {
		if targetIP == nil {
			for _, d := range ch.Domain {
				if hCanon == model.CanonicalHostFast(d) {
					respondClashAction("订阅分流规则 (Priority 2b)", "DOMAIN,"+d, ch.Action, nil)
					return
				}
			}
			for _, sfx := range ch.Suffix {
				asfx := model.CanonicalHostFast(sfx)
				if hCanon == asfx || strings.HasSuffix(hCanon, "."+asfx) {
					respondClashAction("订阅分流规则 (Priority 2b)", "DOMAIN-SUFFIX,"+sfx, ch.Action, nil)
					return
				}
			}
			for _, kw := range ch.Keyword {
				for _, wkw := range model.ExpandKeywordForWire(kw) {
					if wkw != "" && (strings.Contains(hCanon, wkw) || strings.Contains(host, wkw)) {
						respondClashAction("订阅分流规则 (Priority 2b)", "DOMAIN-KEYWORD,"+kw, ch.Action, nil)
						return
					}
				}
			}
		}
		if targetIP != nil {
			for _, cidr := range ch.IPCIDR {
				if _, ipNet, cErr := net.ParseCIDR(cidr); cErr == nil && ipNet.Contains(targetIP) {
					respondClashAction("订阅分流规则 (Priority 2b)", "IP-CIDR,"+cidr, ch.Action, nil)
					return
				}
			}
		}
	}

	// 2c. Append Custom Rules
	if rDesc, act, ok := evalCustomList(true); ok {
		respondClashAction("自定义后置规则 (Priority 2c)", rDesc, act, nil)
		return
	}

	// 2d. Mainland China Domains + Chinese IDN + Embedded Geosite-CN / Geosite-NonCN
	if targetIP == nil {
		cnList := model.EffectiveCNDomains(cfg.Clash)
		if model.MatchCNDomain(host, cnList) {
			respondClashAction("大陆域名直连库 (Priority 2d)", "CN-DOMAIN-SUFFIX", "direct", nil)
			return
		}
		if rx, err := regexp.Compile(model.ChineseHanziPunycodeRegex); err == nil && rx.MatchString(hCanon) {
			respondClashAction("中文汉字域名直连 (Priority 2d)", "CHINESE-IDN", "direct", nil)
			return
		}
		if !cfg.Clash.CNDomainsCustomized {
			if ok, detail := singbox.MatchEmbeddedGeosite(s.sb.BinPath(), "geosite-cn", host); ok {
				respondClashAction("内置大陆站点库 geosite-cn (Priority 2d)", detail, "direct", nil)
				return
			}
		}
		if ok, detail := singbox.MatchEmbeddedGeosite(s.sb.BinPath(), "geosite-noncn", host); ok {
			respondClashAction("内置海外站点库 geosite-noncn (Priority 2d)", detail, "proxy", nil)
			return
		}
	}

	// 2e. Direct IP or Unlisted Domain -> Domestic DNS Resolve + Complete GEOIP-CN Table
	if targetIP != nil {
		if singbox.IsBuiltInCNIPv4(targetIP) {
			respondClashAction("大陆 IP 归属库 geoip-cn (Priority 2e)", "GEOIP,CN ("+targetIP.String()+")", "direct", []string{targetIP.String()})
			return
		}
		respondClashAction("未命中直连规则 -> 兜底代理 (Priority 2f)", "MATCH", "proxy", []string{targetIP.String()})
		return
	}

	var resolvedV4 []string
	var anyCNIP bool
	rCtx, cancel := context.WithTimeout(r.Context(), 1800*time.Millisecond)
	addrs, lErr := net.DefaultResolver.LookupIPAddr(rCtx, host)
	cancel()
	if lErr == nil {
		seenIP := map[string]bool{}
		for _, a := range addrs {
			if v4 := a.IP.To4(); v4 != nil {
				// Ignore local TUN Fake-IP synthetic range 198.18.0.0/15 if OS resolver happens to point at TUN
				if v4[0] == 198 && (v4[1] == 18 || v4[1] == 19) {
					continue
				}
				sIP := v4.String()
				if !seenIP[sIP] {
					seenIP[sIP] = true
					resolvedV4 = append(resolvedV4, sIP)
				}
				if singbox.IsBuiltInCNIPv4(v4) {
					anyCNIP = true
				}
			}
		}
	}
	// If OS resolver returned Fake-IP (198.18.0.0/15) because TUN is active, query 223.5.5.5 directly over UDP/TCP!
	if len(resolvedV4) == 0 {
		dCtx, dCancel := context.WithTimeout(r.Context(), 1800*time.Millisecond)
		directResolver := &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
				d := net.Dialer{Timeout: 1500 * time.Millisecond}
				return d.DialContext(ctx, "udp4", "223.5.5.5:53")
			},
		}
		dAddrs, dErr := directResolver.LookupIPAddr(dCtx, host)
		dCancel()
		if dErr == nil {
			seenIP := map[string]bool{}
			for _, a := range dAddrs {
				if v4 := a.IP.To4(); v4 != nil {
					if v4[0] == 198 && (v4[1] == 18 || v4[1] == 19) {
						continue
					}
					sIP := v4.String()
					if !seenIP[sIP] {
						seenIP[sIP] = true
						resolvedV4 = append(resolvedV4, sIP)
					}
					if singbox.IsBuiltInCNIPv4(v4) {
						anyCNIP = true
					}
				}
			}
		}
	}

	if anyCNIP {
		respondClashAction("国内 DNS 解析命中大陆 IP 库 geoip-cn (Priority 2e)", "GEOIP,CN ("+resolvedV4[0]+")", "direct", resolvedV4)
		return
	}
	respondClashAction("未命中直连规则 -> 兜底代理 (Priority 2f)", "MATCH", "proxy", resolvedV4)
}

func matchPortSpec(port int, spec string) bool {
	s := strings.TrimSpace(spec)
	if idx := strings.IndexAny(s, "-:"); idx > 0 {
		lo, err1 := strconv.Atoi(strings.TrimSpace(s[:idx]))
		hi, err2 := strconv.Atoi(strings.TrimSpace(s[idx+1:]))
		if err1 == nil && err2 == nil {
			return port >= lo && port <= hi
		}
	}
	p, err := strconv.Atoi(s)
	return err == nil && p == port
}
