package model

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
)

const (
	TransitModeAuto   = "auto"   // Smart periodic 2-hop optimizer: picks lowest-latency Clash node to each residential proxy
	TransitModeClash  = "clash"  // Default: dynamically follow current Clash ("常规代理") active node
	TransitModeDirect = "direct" // Dial residential proxy directly via physical NIC without transit
	TransitModeCustom = "custom" // Pin a standalone encrypted transit URI (hy2://, vless://, trojan://, ss://)

	DefaultAutoTransitIntervalMin = 10
	MinAutoTransitIntervalMin     = 1
	MaxAutoTransitIntervalMin     = 240

	DirectDNSModeAuto   = "auto"   // Default: encrypted DoH (223.5.5.5:443) with automatic fallback to physical NIC DHCP/system DNS
	DirectDNSModeDoH    = "doh"    // Force encrypted DoH (https://223.5.5.5/dns-query)
	DirectDNSModeSystem = "system" // Force physical NIC DHCP/system DNS (udp://<nic_dns>:53, fallback 223.5.5.5:53)

	SeriesFailModeStrict        = "strict"         // Default: block traffic if primary & backup residential nodes both fail (never leak IP)
	SeriesFailModeFallbackProxy = "fallback_proxy" // Optional: fall back to general Clash proxy if primary & backup residential nodes both fail

	EngineCoreTrafficBox = "traffic-box" // Default in v3.0+: pure-Rust zero-GC proxy & TUN kernel
	EngineCoreSingBox    = "sing-box"    // Compatible SagerNet/sing-box kernel
)

// EffectiveSeriesFailMode returns the normalized failure policy for a residential template ("strict" by default).
func EffectiveSeriesFailMode(raw string) string {
	if strings.EqualFold(strings.TrimSpace(raw), SeriesFailModeFallbackProxy) {
		return SeriesFailModeFallbackProxy
	}
	return SeriesFailModeStrict
}

// ResidentialProxy represents a user-configured residential proxy endpoint.
type ResidentialProxy struct {
	ID                   string `json:"id"`
	Name                 string `json:"name"`
	Protocol             string `json:"protocol"` // "socks5", "http", "https"
	Server               string `json:"server"`
	Port                 int    `json:"port"`
	Username             string `json:"username"`
	Password             string `json:"password"`
	TransitMode          string `json:"transit_mode,omitempty"` // "auto", "clash" (default), "direct", "custom"
	TransitURI           string `json:"transit_uri,omitempty"`  // Used when TransitMode == "custom"
	AutoTransitNodeID    string `json:"auto_transit_node_id,omitempty"`
	AutoTransitNodeName  string `json:"auto_transit_node_name,omitempty"`
	AutoTransitLatencyMs int64  `json:"auto_transit_latency_ms,omitempty"`
	AutoTransitCheckedAt string `json:"auto_transit_checked_at,omitempty"`
	LocalPort            int    `json:"local_port"` // Dedicated local mixed port (21911+)
	LastExitIP           string `json:"last_exit_ip,omitempty"`
	LastCountry          string `json:"last_country,omitempty"`
	LastColo             string `json:"last_colo,omitempty"`
	LastLatencyMs        int64  `json:"last_latency_ms,omitempty"`
	LastError            string `json:"last_error,omitempty"`
	LastCheckedAt        string `json:"last_checked_at,omitempty"`
	LastASN              string `json:"last_asn,omitempty"`
	LastISP              string `json:"last_isp,omitempty"`
	LastIPType           string `json:"last_ip_type,omitempty"`      // "isp", "cellular", "business", "hosting", "unknown"
	LastPurityGrade      string `json:"last_purity_grade,omitempty"` // "clean", "normal", "risk"
	LastDNSCountry       string `json:"last_dns_country,omitempty"`
	LastDNSConsistent    *bool  `json:"last_dns_consistent,omitempty"`
	LastPuritySummary    string `json:"last_purity_summary,omitempty"`
	LastAuditedAt        string `json:"last_audited_at,omitempty"`
}

// EffectiveTransitMode resolves the active transit mode for a residential proxy.
func EffectiveTransitMode(p ResidentialProxy) string {
	switch strings.ToLower(strings.TrimSpace(p.TransitMode)) {
	case TransitModeAuto:
		return TransitModeAuto
	case TransitModeDirect:
		return TransitModeDirect
	case TransitModeCustom:
		if strings.TrimSpace(p.TransitURI) != "" {
			return TransitModeCustom
		}
		return TransitModeClash
	case TransitModeClash:
		return TransitModeClash
	default:
		if strings.TrimSpace(p.TransitURI) != "" {
			return TransitModeCustom
		}
		return TransitModeClash
	}
}

// NormalizeProxyTransit normalizes TransitMode and clears stale TransitURI when not in custom mode.
func NormalizeProxyTransit(p *ResidentialProxy) {
	if p == nil {
		return
	}
	mode := EffectiveTransitMode(*p)
	p.TransitMode = mode
	if mode != TransitModeCustom {
		p.TransitURI = ""
	} else {
		p.TransitURI = strings.TrimSpace(p.TransitURI)
	}
}

// AppRule pins a macOS .app bundle (and all helper/child executables inside it) to a ResidentialProxy.
type AppRule struct {
	ID            string `json:"id"`
	AppName       string `json:"app_name"`
	AppPath       string `json:"app_path"` // e.g. "/Applications/Antigravity.app"
	ProxyID       string `json:"proxy_id"`
	BackupProxyID string `json:"backup_proxy_id,omitempty"`
	FailMode      string `json:"fail_mode,omitempty"`
	Enabled       bool   `json:"enabled"`
}

// SeriesApp represents an application bundled inside a Series.
type SeriesApp struct {
	AppName string `json:"app_name"`
	AppPath string `json:"app_path"`
}

// Series groups a set of domain rules and/or applications onto a primary (and optional backup) ResidentialProxy.
type Series struct {
	ID            string      `json:"id"`
	Name          string      `json:"name"`
	ProxyID       string      `json:"proxy_id"`
	BackupProxyID string      `json:"backup_proxy_id,omitempty"`
	FailMode      string      `json:"fail_mode,omitempty"` // "strict" (default) or "fallback_proxy"
	Enabled       bool        `json:"enabled"`
	Apps          []SeriesApp `json:"apps"`
	Domains       []string    `json:"domains"`
}

// DomainRuleGroup is the compiled domain matcher for an enabled Series.
type DomainRuleGroup struct {
	SeriesID      string
	SeriesName    string
	ProxyID       string
	BackupProxyID string
	FailMode      string
	Full          []string
	Suffix        []string
	Keyword       []string
}

const DefaultUpdateRepo = "NoDeskAI/my-home-ip"

// DefaultBypassEntries holds the built-in non-proxied / system-proxy-bypass entries
// (loopback, LAN/CGNAT CIDRs, and mDNS).
var DefaultBypassEntries = []string{
	"127.0.0.1",
	"localhost",
	"*.local",
	"10.0.0.0/8",
	"172.16.0.0/12",
	"192.168.0.0/16",
	"100.64.0.0/10",
}

// UpdateConfig stores optional update repository settings on disk (0600).
type UpdateConfig struct {
	Repo        string `json:"repo,omitempty"`
	GitHubToken string `json:"github_token,omitempty"`
}

// AppConfig is the persisted state on disk.
type AppConfig struct {
	Enabled                bool               `json:"enabled"`
	AutoStart              bool               `json:"auto_start,omitempty"`
	TunEnabled             bool               `json:"tun_enabled"`
	ListenAddr             string             `json:"listen_addr"`
	DispatcherPort         int                `json:"dispatcher_port"`
	NextLocalPort          int                `json:"next_local_port"`
	EngineCore             string             `json:"engine_core,omitempty"`
	DirectDNSMode          string             `json:"direct_dns_mode,omitempty"`
	ResidentialTransitMode string             `json:"residential_transit_mode,omitempty"`
	ResidentialTransitURI  string             `json:"residential_transit_uri,omitempty"`
	AutoTransitIntervalMin int                `json:"auto_transit_interval_min,omitempty"`
	BypassEntries          []string           `json:"bypass_entries,omitempty"`
	BypassCustomized       bool               `json:"bypass_customized,omitempty"`
	BypassApps             []SeriesApp        `json:"bypass_apps,omitempty"`
	Proxies                []ResidentialProxy `json:"proxies"`
	Rules                  []AppRule          `json:"rules"`
	Series                 []Series           `json:"series"`
	Clash                  ClashConfig        `json:"clash"`
	Update                 UpdateConfig       `json:"update,omitempty"`
}

// EffectiveEngineCore returns the normalized proxy kernel selection ("traffic-box" by default, or "sing-box").
func EffectiveEngineCore(cfg AppConfig) string {
	switch strings.ToLower(strings.TrimSpace(cfg.EngineCore)) {
	case EngineCoreSingBox:
		return EngineCoreSingBox
	case EngineCoreTrafficBox:
		return EngineCoreTrafficBox
	default:
		return EngineCoreTrafficBox
	}
}

// ParseEngineCore validates a user-supplied engine_core setting ("traffic-box" or "sing-box").
func ParseEngineCore(raw string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", EngineCoreTrafficBox:
		return EngineCoreTrafficBox, true
	case EngineCoreSingBox:
		return EngineCoreSingBox, true
	default:
		return "", false
	}
}

// EffectiveDirectDNSMode returns the normalized direct DNS mode ("auto", "doh", or "system").
func EffectiveDirectDNSMode(cfg AppConfig) string {
	switch strings.ToLower(strings.TrimSpace(cfg.DirectDNSMode)) {
	case DirectDNSModeDoH:
		return DirectDNSModeDoH
	case DirectDNSModeSystem:
		return DirectDNSModeSystem
	default:
		return DirectDNSModeAuto
	}
}

// ParseDirectDNSMode validates a user-supplied direct_dns_mode value.
func ParseDirectDNSMode(raw string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", DirectDNSModeAuto:
		return DirectDNSModeAuto, true
	case DirectDNSModeDoH:
		return DirectDNSModeDoH, true
	case DirectDNSModeSystem:
		return DirectDNSModeSystem, true
	default:
		return "", false
	}
}

// EffectiveBypassEntries returns the active non-proxied bypass entries.
func EffectiveBypassEntries(cfg AppConfig) []string {
	if cfg.BypassCustomized {
		if cfg.BypassEntries == nil {
			return []string{}
		}
		return ParseBypassEntries(cfg.BypassEntries)
	}
	return append([]string(nil), DefaultBypassEntries...)
}

// ParseBypassEntries normalizes user-supplied bypass domains (including IDN / Chinese domains), IPs, and CIDRs.
func ParseBypassEntries(raw []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(raw))
	for _, chunk := range raw {
		for _, line := range strings.FieldsFunc(chunk, func(r rune) bool {
			return r == '\n' || r == '\r' || r == ',' || r == ';' || r == '，' || r == '；' || r == ' ' || r == '\t'
		}) {
			tok := strings.TrimSpace(line)
			if tok == "" || strings.HasPrefix(tok, "#") || strings.HasPrefix(tok, "//") {
				continue
			}
			lower := strings.ToLower(tok)
			if lower == "localhost" || lower == "*.local" || lower == "local" {
				if lower == "local" {
					lower = "*.local"
				}
				if !seen[lower] {
					seen[lower] = true
					out = append(out, lower)
				}
				continue
			}
			if _, ipnet, err := net.ParseCIDR(lower); err == nil && ipnet != nil {
				norm := ipnet.String()
				if !seen[norm] {
					seen[norm] = true
					out = append(out, norm)
				}
				continue
			}
			if ip := net.ParseIP(lower); ip != nil {
				norm := ip.String()
				if !seen[norm] {
					seen[norm] = true
					out = append(out, norm)
				}
				continue
			}
			disp, ascii, ok := NormalizeIDNDomain(tok, false)
			if !ok {
				continue
			}
			if !seen[ascii] {
				seen[ascii] = true
				out = append(out, disp)
			}
		}
	}
	return out
}

// ExpandMacOSProxyBypassArgs expands normalized bypass entries into macOS System Proxy ExceptionsList tokens.
// For IDN / Chinese domains, both Unicode and RFC 3492 Punycode forms are emitted so CFNetwork, WebKit, Chromium, and CLI tools all bypass cleanly.
func ExpandMacOSProxyBypassArgs(entries []string) []string {
	if len(entries) == 0 {
		return []string{"127.0.0.1", "localhost"}
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(entries)*2)
	add := func(v string) {
		if v != "" && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	for _, e := range entries {
		if e == "localhost" || e == "*.local" {
			add(e)
			continue
		}
		if _, _, err := net.ParseCIDR(e); err == nil {
			add(e)
			continue
		}
		if net.ParseIP(e) != nil {
			add(e)
			continue
		}
		clean := strings.TrimPrefix(e, "*.")
		add(clean)
		add("*." + clean)
		if ascii := DomainToASCII(clean); ascii != "" && ascii != clean {
			add(ascii)
			add("*." + ascii)
		}
	}
	return out
}

// SplitBypassDomainsAndCIDRs extracts wire-level ASCII Punycode domain suffixes and IP/CIDR rules for sing-box & Dispatcher.
func SplitBypassDomainsAndCIDRs(entries []string) (domainSuffixes []string, cidrs []string) {
	seenDom := map[string]bool{}
	seenCIDR := map[string]bool{}
	builtinPrivate := map[string]bool{
		"127.0.0.1":      true,
		"127.0.0.0/8":    true,
		"10.0.0.0/8":     true,
		"172.16.0.0/12":  true,
		"192.168.0.0/16": true,
		"100.64.0.0/10":  true,
	}
	for _, e := range entries {
		if e == "" || builtinPrivate[e] {
			continue
		}
		if e == "localhost" {
			if !seenDom["localhost"] {
				seenDom["localhost"] = true
				domainSuffixes = append(domainSuffixes, "localhost")
			}
			continue
		}
		if e == "*.local" || e == "local" {
			if !seenDom["local"] {
				seenDom["local"] = true
				domainSuffixes = append(domainSuffixes, "local")
			}
			continue
		}
		if _, ipnet, err := net.ParseCIDR(e); err == nil && ipnet != nil {
			c := ipnet.String()
			if !builtinPrivate[c] && !seenCIDR[c] {
				seenCIDR[c] = true
				cidrs = append(cidrs, c)
			}
			continue
		}
		if ip := net.ParseIP(e); ip != nil {
			if ip.IsLoopback() || ip.IsPrivate() {
				continue
			}
			bits := "/32"
			if ip.To4() == nil {
				bits = "/128"
			}
			c := ip.String() + bits
			if !seenCIDR[c] {
				seenCIDR[c] = true
				cidrs = append(cidrs, c)
			}
			continue
		}
		rawDom := strings.TrimPrefix(strings.ToLower(e), "*.")
		dom := DomainToASCII(rawDom)
		if dom == "" {
			dom = rawDom
		}
		if dom != "" && !seenDom[dom] {
			seenDom[dom] = true
			domainSuffixes = append(domainSuffixes, dom)
		}
	}
	return domainSuffixes, cidrs
}

// EffectiveGlobalTransit returns the normalized global residential transit mode and URI.
func EffectiveGlobalTransit(cfg AppConfig) (string, string) {
	rawMode := strings.ToLower(strings.TrimSpace(cfg.ResidentialTransitMode))
	rawURI := strings.TrimSpace(cfg.ResidentialTransitURI)
	if rawMode == "" && rawURI == "" && len(cfg.Proxies) > 0 {
		m := EffectiveTransitMode(cfg.Proxies[0])
		if m == TransitModeCustom {
			return TransitModeCustom, strings.TrimSpace(cfg.Proxies[0].TransitURI)
		}
		return m, ""
	}
	switch rawMode {
	case TransitModeAuto:
		return TransitModeAuto, ""
	case TransitModeDirect:
		return TransitModeDirect, ""
	case TransitModeCustom:
		if rawURI != "" {
			return TransitModeCustom, rawURI
		}
		return TransitModeClash, ""
	default:
		if rawMode == "" && rawURI != "" {
			return TransitModeCustom, rawURI
		}
		return TransitModeClash, ""
	}
}

// EffectiveAutoTransitIntervalMin returns the normalized auto-transit patrol interval in minutes (default 10, clamped to 1..240).
func EffectiveAutoTransitIntervalMin(cfg AppConfig) int {
	v := cfg.AutoTransitIntervalMin
	if v <= 0 {
		return DefaultAutoTransitIntervalMin
	}
	if v < MinAutoTransitIntervalMin {
		return MinAutoTransitIntervalMin
	}
	if v > MaxAutoTransitIntervalMin {
		return MaxAutoTransitIntervalMin
	}
	return v
}

// NormalizeUpdateConfig normalizes persisted update settings for the public NoDeskAI repository,
// automatically clearing any non-NoDeskAI repository override or legacy token on startup.
func NormalizeUpdateConfig(u *UpdateConfig) {
	if u == nil {
		return
	}
	repo := strings.TrimSpace(u.Repo)
	if repo != "" && !strings.HasPrefix(strings.ToLower(repo), "nodeskai/") {
		repo = ""
	}
	u.Repo = repo
	u.GitHubToken = ""
}

// NormalizeAppTransit ensures global residential transit fields are normalized.
func NormalizeAppTransit(cfg *AppConfig) {
	if cfg == nil {
		return
	}
	m, u := EffectiveGlobalTransit(*cfg)
	cfg.ResidentialTransitMode = m
	cfg.ResidentialTransitURI = u
	cfg.AutoTransitIntervalMin = EffectiveAutoTransitIntervalMin(*cfg)
}

type Store struct {
	mu        sync.RWMutex
	dir       string
	cfgPath   string
	tokenPath string
	token     string
	ownerUID  int
	ownerGID  int
	cfg       AppConfig
}

func NewStore(dir string) (*Store, error) {
	return NewStoreWithOwner(dir, -1, -1)
}

func NewStoreWithOwner(dir string, ownerUID, ownerGID int) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	s := &Store{
		dir:       dir,
		cfgPath:   filepath.Join(dir, "config.json"),
		tokenPath: filepath.Join(dir, "api.token"),
		ownerUID:  ownerUID,
		ownerGID:  ownerGID,
	}
	s.fixOwner(dir)
	if err := s.initToken(); err != nil {
		return nil, err
	}
	if err := s.load(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) Dir() string        { return s.dir }
func (s *Store) Token() string      { return s.token }
func (s *Store) Owner() (int, int)  { return s.ownerUID, s.ownerGID }

func (s *Store) fixOwner(path string) {
	if os.Geteuid() == 0 && s.ownerUID > 0 {
		gid := s.ownerGID
		if gid < 0 {
			gid = 20 // staff on macOS
		}
		_ = os.Chown(path, s.ownerUID, gid)
	}
}

func (s *Store) initToken() error {
	if b, err := os.ReadFile(s.tokenPath); err == nil {
		tok := strings.TrimSpace(string(b))
		if len(tok) >= 32 {
			s.token = tok
			s.fixOwner(s.tokenPath)
			return nil
		}
	}
	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		return err
	}
	s.token = hex.EncodeToString(buf)
	if err := os.WriteFile(s.tokenPath, []byte(s.token+"\n"), 0o600); err != nil {
		return err
	}
	s.fixOwner(s.tokenPath)
	return nil
}

func DefaultConfig() AppConfig {
	return AppConfig{
		Enabled:                true,
		TunEnabled:             true,
		ListenAddr:             "127.0.0.1:21899",
		DispatcherPort:         21900,
		NextLocalPort:          21911,
		ResidentialTransitMode: TransitModeClash,
		AutoTransitIntervalMin: DefaultAutoTransitIntervalMin,
		Proxies:                []ResidentialProxy{},
		Rules:                  []AppRule{},
		Series:                 []Series{},
		Clash:                  DefaultClashConfig(),
	}
}

func (s *Store) load() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	b, err := os.ReadFile(s.cfgPath)
	if errors.Is(err, os.ErrNotExist) {
		s.cfg = DefaultConfig()
		return s.saveLocked()
	}
	if err != nil {
		return err
	}
	var cfg AppConfig
	if err := json.Unmarshal(b, &cfg); err != nil {
		return err
	}
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = "127.0.0.1:21899"
	}
	if cfg.DispatcherPort == 0 {
		cfg.DispatcherPort = 21900
	}
	if cfg.NextLocalPort < 21911 {
		cfg.NextLocalPort = 21911
	}
	NormalizeClashConfig(&cfg.Clash)
	used := map[int]bool{
		cfg.DispatcherPort:       true,
		cfg.DispatcherPort + 1:   true,
		cfg.Clash.ListenPort:     true,
		cfg.Clash.ListenPort + 1: true,
		21899:                    true,
	}
	for i := range cfg.Proxies {
		NormalizeProxyTransit(&cfg.Proxies[i])
		if cfg.Proxies[i].LocalPort < 21911 || used[cfg.Proxies[i].LocalPort] {
			for used[cfg.NextLocalPort] {
				cfg.NextLocalPort++
			}
			cfg.Proxies[i].LocalPort = cfg.NextLocalPort
			cfg.NextLocalPort++
		}
		used[cfg.Proxies[i].LocalPort] = true
	}
	if cfg.Proxies == nil {
		cfg.Proxies = []ResidentialProxy{}
	}
	NormalizeAppTransit(&cfg)
	if cfg.Rules == nil {
		cfg.Rules = []AppRule{}
	}
	if cfg.Series == nil {
		cfg.Series = []Series{}
	}
	MigrateLegacyRulesIntoSeries(&cfg)
	DeduplicateRedundantSeries(&cfg)
	cfg.BypassApps = NormalizeBypassApps(cfg.BypassApps)
	NormalizeUpdateConfig(&cfg.Update)
	s.cfg = cfg
	return s.saveLocked()
}

// isWindowsStylePath reports whether p looks like a Windows filesystem path or .exe target.
func isWindowsStylePath(p string) bool {
	return strings.Contains(p, `\`) || (len(p) >= 2 && p[1] == ':') || strings.HasSuffix(strings.ToLower(p), ".exe")
}

// CleanCrossPlatformAppPath normalizes an application path while preserving Windows drive/backslash paths even on Unix hosts.
func CleanCrossPlatformAppPath(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "." {
		return ""
	}
	if isWindowsStylePath(trimmed) {
		norm := strings.ReplaceAll(trimmed, "/", `\`)
		norm = strings.TrimRight(norm, `\`)
		if len(norm) == 2 && norm[1] == ':' {
			return ""
		}
		return norm
	}
	clean := path.Clean(trimmed)
	if clean == "" || clean == "." {
		return ""
	}
	return clean
}

// CrossPlatformAppKey returns a deduplication key for an application path (case-insensitive for Windows paths).
func CrossPlatformAppKey(raw string) string {
	clean := CleanCrossPlatformAppPath(raw)
	if clean == "" {
		return ""
	}
	if isWindowsStylePath(clean) {
		return strings.ToLower(clean)
	}
	return clean
}

// CrossPlatformAppName extracts a clean display name from either a macOS .app path or a Windows .exe path.
func CrossPlatformAppName(raw string) string {
	clean := CleanCrossPlatformAppPath(raw)
	if clean == "" {
		return ""
	}
	base := clean
	idxSlash := strings.LastIndexByte(clean, '/')
	idxBack := strings.LastIndexByte(clean, '\\')
	idx := idxSlash
	if idxBack > idx {
		idx = idxBack
	}
	if idx >= 0 {
		base = clean[idx+1:]
	}
	lower := strings.ToLower(base)
	if strings.HasSuffix(lower, ".app") || strings.HasSuffix(lower, ".exe") {
		return base[:len(base)-4]
	}
	return strings.TrimSuffix(base, filepath.Ext(base))
}

// IsBareProcessName reports whether raw specifies a bare process/executable name (e.g. "game.exe", "curl")
// rather than a filesystem path containing directory separators or a Windows drive colon.
func IsBareProcessName(raw string) bool {
	s := strings.Trim(strings.TrimSpace(raw), `"'`)
	if s == "" || s == "." || s == ".." {
		return false
	}
	return !strings.ContainsAny(s, `/\:`)
}

// NormalizeBypassAppEntry normalizes a forced-direct app/process entry (supporting macOS .app bundles,
// Windows .exe / install directories, Unix executables/directories, and bare process names).
func NormalizeBypassAppEntry(raw SeriesApp) (SeriesApp, bool) {
	rawPath := strings.Trim(strings.TrimSpace(raw.AppPath), `"'`)
	rawName := strings.Trim(strings.TrimSpace(raw.AppName), `"'`)
	if rawPath == "" || rawPath == "." || rawPath == ".." || rawPath == "/" || rawPath == `\` {
		return SeriesApp{}, false
	}

	if IsBareProcessName(rawPath) {
		proc := rawPath
		lowerProc := strings.ToLower(proc)
		if strings.HasSuffix(lowerProc, ".app") && len(proc) > 4 {
			proc = proc[:len(proc)-4]
			lowerProc = strings.ToLower(proc)
		}
		if proc == "" {
			return SeriesApp{}, false
		}
		name := rawName
		if name == "" {
			if strings.HasSuffix(lowerProc, ".exe") && len(proc) > 4 {
				name = proc[:len(proc)-4]
			} else {
				name = proc
			}
		}
		return SeriesApp{AppName: name, AppPath: proc}, true
	}

	clean := CleanCrossPlatformAppPath(rawPath)
	if clean == "" || clean == "/" || clean == `\` {
		return SeriesApp{}, false
	}
	// If a macOS inner bundle binary path was passed (e.g. from Connection Monitor process_path
	// "/Applications/Foo.app/Contents/MacOS/Foo Helper"), normalize to the outer .app bundle so all helpers bypass together.
	if !isWindowsStylePath(clean) {
		if idx := strings.Index(strings.ToLower(clean), ".app/"); idx >= 0 {
			clean = clean[:idx+4]
		}
	}
	name := rawName
	if name == "" {
		name = CrossPlatformAppName(clean)
	}
	if name == "" {
		name = clean
	}
	return SeriesApp{AppName: name, AppPath: clean}, true
}

// BypassAppKey returns a stable case-normalized deduplication key for a forced-direct app/process entry.
func BypassAppKey(appPath string) string {
	trimmed := strings.Trim(strings.TrimSpace(appPath), `"'`)
	if trimmed == "" {
		return ""
	}
	if IsBareProcessName(trimmed) {
		stem := strings.ToLower(trimmed)
		stem = strings.TrimSuffix(stem, ".app")
		stem = strings.TrimSuffix(stem, ".exe")
		if stem == "" {
			return ""
		}
		return "proc:" + stem
	}
	clean := CleanCrossPlatformAppPath(trimmed)
	if clean == "" {
		return ""
	}
	if !isWindowsStylePath(clean) {
		if idx := strings.Index(strings.ToLower(clean), ".app/"); idx >= 0 {
			clean = clean[:idx+4]
		}
		return "path:" + strings.ToLower(clean)
	}
	return "path:" + strings.ToLower(clean)
}

// NormalizeBypassApps normalizes and deduplicates a slice of forced-direct apps/processes while preserving order.
func NormalizeBypassApps(apps []SeriesApp) []SeriesApp {
	if len(apps) == 0 {
		return []SeriesApp{}
	}
	seen := make(map[string]bool, len(apps))
	out := make([]SeriesApp, 0, len(apps))
	for _, item := range apps {
		norm, ok := NormalizeBypassAppEntry(item)
		if !ok {
			continue
		}
		key := BypassAppKey(norm.AppPath)
		if key == "" || seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, norm)
	}
	return out
}

// MigrateLegacyRulesIntoSeries merges any standalone AppRule entries into Series and clears Rules
// so every rule lives uniformly inside Series without duplicate entries.
func MigrateLegacyRulesIntoSeries(cfg *AppConfig) bool {
	if len(cfg.Rules) == 0 {
		return false
	}
	existingPaths := map[string]bool{}
	for _, s := range cfg.Series {
		for _, a := range s.Apps {
			if key := CrossPlatformAppKey(a.AppPath); key != "" {
				existingPaths[key] = true
			}
		}
	}
	for _, r := range cfg.Rules {
		clean := CleanCrossPlatformAppPath(r.AppPath)
		key := CrossPlatformAppKey(clean)
		if clean == "" || key == "" || existingPaths[key] {
			continue
		}
		existingPaths[key] = true
		name := strings.TrimSpace(r.AppName)
		if name == "" {
			name = CrossPlatformAppName(clean)
		}
		cfg.Series = append(cfg.Series, Series{
			ID:      NewID("ser"),
			Name:    name,
			ProxyID: r.ProxyID,
			Enabled: r.Enabled,
			Apps:    []SeriesApp{{AppName: name, AppPath: clean}},
			Domains: []string{},
		})
	}
	cfg.Rules = []AppRule{}
	return true
}

// CanonicalSeriesIdentityName normalizes a template name for identity comparison,
// collapsing whitespace, lowercasing, and unifying legacy "系列" / "模板" suffixes.
func CanonicalSeriesIdentityName(raw string) string {
	collapsed := strings.ToLower(strings.Join(strings.Fields(strings.TrimSpace(raw)), " "))
	if collapsed == "" {
		return ""
	}
	base := collapsed
	for _, suffix := range []string{" 系列", " 模板", "系列", "模板"} {
		if strings.HasSuffix(base, suffix) {
			trimmed := strings.TrimSpace(strings.TrimSuffix(base, suffix))
			if trimmed != "" {
				base = trimmed
				break
			}
		}
	}
	return base
}

func compileSeriesDomainGroup(seriesID, seriesName string, normDomains []string) DomainRuleGroup {
	grp := DomainRuleGroup{
		SeriesID:   seriesID,
		SeriesName: seriesName,
	}
	for _, norm := range normDomains {
		switch {
		case norm == "":
			continue
		case strings.HasPrefix(norm, "full:"):
			body := strings.TrimPrefix(norm, "full:")
			if ascii := DomainToASCII(body); ascii != "" {
				grp.Full = append(grp.Full, ascii)
			} else {
				grp.Full = append(grp.Full, body)
			}
		case strings.HasPrefix(norm, "keyword:"):
			kw := strings.TrimPrefix(norm, "keyword:")
			grp.Keyword = append(grp.Keyword, ExpandKeywordForWire(kw)...)
		default:
			if ascii := DomainToASCII(norm); ascii != "" {
				grp.Suffix = append(grp.Suffix, ascii)
			} else {
				grp.Suffix = append(grp.Suffix, norm)
			}
		}
	}
	return grp
}

func isDomainRuleCoveredByGroup(normRule string, grp DomainRuleGroup) bool {
	if normRule == "" {
		return true
	}
	switch {
	case strings.HasPrefix(normRule, "keyword:"):
		kw := strings.TrimPrefix(normRule, "keyword:")
		expanded := ExpandKeywordForWire(kw)
		if len(expanded) == 0 {
			return false
		}
		kwSet := make(map[string]bool, len(grp.Keyword))
		for _, existing := range grp.Keyword {
			kwSet[existing] = true
		}
		for _, item := range expanded {
			if !kwSet[item] {
				return false
			}
		}
		return true
	case strings.HasPrefix(normRule, "full:"):
		host := strings.TrimPrefix(normRule, "full:")
		matched, _ := MatchDomain(host, []DomainRuleGroup{grp})
		return matched
	default:
		s := normRule
		if ascii := DomainToASCII(s); ascii != "" {
			s = ascii
		}
		s = CanonicalHostFast(strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), ".")))
		for _, d := range grp.Suffix {
			if s == d || strings.HasSuffix(s, "."+d) {
				return true
			}
		}
		for _, kw := range grp.Keyword {
			if strings.Contains(s, kw) {
				return true
			}
		}
		return false
	}
}

// ValidateSeriesConflict checks whether candidate conflicts with any existing residential template
// by canonical template name, exclusive pinned application binding, or redundant/shadowed domain set.
func ValidateSeriesConflict(seriesList []Series, candidate Series) error {
	candCanon := CanonicalSeriesIdentityName(candidate.Name)
	candDomains := NormalizeDomainList(candidate.Domains)

	candIdx := len(seriesList)
	if candidate.ID != "" {
		for i, s := range seriesList {
			if s.ID == candidate.ID {
				candIdx = i
				break
			}
		}
	}

	for i, other := range seriesList {
		if candidate.ID != "" && other.ID == candidate.ID {
			continue
		}
		if candCanon != "" && CanonicalSeriesIdentityName(other.Name) == candCanon {
			return fmt.Errorf("已存在同名或同系模板「%s」，请直接编辑原模板", other.Name)
		}

		if len(candidate.Apps) > 0 && len(other.Apps) > 0 {
			otherApps := make(map[string]bool, len(other.Apps))
			for _, oa := range other.Apps {
				if key := CrossPlatformAppKey(oa.AppPath); key != "" {
					otherApps[key] = true
				}
			}
			for _, ca := range candidate.Apps {
				key := CrossPlatformAppKey(ca.AppPath)
				if key != "" && otherApps[key] {
					label := strings.TrimSpace(ca.AppName)
					if label == "" {
						label = CrossPlatformAppName(ca.AppPath)
					}
					return fmt.Errorf("应用「%s」已关联在模板「%s」中，请勿重复绑定", label, other.Name)
				}
			}
		}

		if len(candDomains) > 0 {
			otherDomains := NormalizeDomainList(other.Domains)
			if len(otherDomains) == 0 {
				continue
			}
			otherSet := make(map[string]bool, len(otherDomains))
			for _, d := range otherDomains {
				otherSet[d] = true
			}
			allExactIncluded := true
			for _, d := range candDomains {
				if !otherSet[d] {
					allExactIncluded = false
					break
				}
			}
			if allExactIncluded {
				return fmt.Errorf("当前域名集合已全部包含在模板「%s」中，请直接编辑原模板", other.Name)
			}

			if i < candIdx && other.Enabled && candidate.Enabled {
				otherGrp := compileSeriesDomainGroup(other.ID, other.Name, otherDomains)
				allShadowed := true
				for _, d := range candDomains {
					if !isDomainRuleCoveredByGroup(d, otherGrp) {
						allShadowed = false
						break
					}
				}
				if allShadowed {
					return fmt.Errorf("当前域名集合已被前序模板「%s」完全覆盖，请直接编辑原模板或调整域名", other.Name)
				}
			}
		}
	}
	return nil
}

// DeduplicateRedundantSeries merges accidental clone templates that share the same canonical name,
// primary/backup residential node, and failure policy while preserving the earliest template ID.
func DeduplicateRedundantSeries(cfg *AppConfig) bool {
	if len(cfg.Series) <= 1 {
		return false
	}
	normBackup := func(s Series) string {
		b := strings.TrimSpace(s.BackupProxyID)
		if b == strings.TrimSpace(s.ProxyID) {
			return ""
		}
		return b
	}

	kept := make([]Series, 0, len(cfg.Series))
	changed := false
	for _, s := range cfg.Series {
		canon := CanonicalSeriesIdentityName(s.Name)
		pID := strings.TrimSpace(s.ProxyID)
		bID := normBackup(s)
		fMode := EffectiveSeriesFailMode(s.FailMode)

		merged := false
		if canon != "" {
			for idx := range kept {
				k := &kept[idx]
				if CanonicalSeriesIdentityName(k.Name) == canon &&
					strings.TrimSpace(k.ProxyID) == pID &&
					normBackup(*k) == bID &&
					EffectiveSeriesFailMode(k.FailMode) == fMode {
					seenApps := make(map[string]bool, len(k.Apps)+len(s.Apps))
					for _, a := range k.Apps {
						if key := CrossPlatformAppKey(a.AppPath); key != "" {
							seenApps[key] = true
						}
					}
					for _, a := range s.Apps {
						clean := CleanCrossPlatformAppPath(a.AppPath)
						key := CrossPlatformAppKey(clean)
						if clean == "" || key == "" || seenApps[key] {
							continue
						}
						seenApps[key] = true
						appName := strings.TrimSpace(a.AppName)
						if appName == "" {
							appName = CrossPlatformAppName(clean)
						}
						k.Apps = append(k.Apps, SeriesApp{AppName: appName, AppPath: clean})
					}
					k.Domains = NormalizeDomainList(append(append([]string{}, k.Domains...), s.Domains...))
					if s.Enabled {
						k.Enabled = true
					}
					merged = true
					changed = true
					break
				}
			}
		}
		if !merged {
			kept = append(kept, s)
		}
	}
	if changed {
		cfg.Series = kept
	}
	return changed
}

func (s *Store) saveLocked() error {
	b, err := json.MarshalIndent(s.cfg, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.cfgPath + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	s.fixOwner(tmp)
	if err := os.Rename(tmp, s.cfgPath); err != nil {
		return err
	}
	s.fixOwner(s.cfgPath)
	return nil
}

func (s *Store) Snapshot() AppConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	b, _ := json.Marshal(s.cfg)
	var copyCfg AppConfig
	_ = json.Unmarshal(b, &copyCfg)
	return copyCfg
}

func (s *Store) Update(fn func(cfg *AppConfig) error) (AppConfig, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := fn(&s.cfg); err != nil {
		return AppConfig{}, err
	}
	NormalizeClashConfig(&s.cfg.Clash)
	used := map[int]bool{
		s.cfg.DispatcherPort:       true,
		s.cfg.DispatcherPort + 1:   true,
		s.cfg.Clash.ListenPort:     true,
		s.cfg.Clash.ListenPort + 1: true,
		21899:                      true,
	}
	for i := range s.cfg.Proxies {
		if s.cfg.Proxies[i].LocalPort >= 21911 && !used[s.cfg.Proxies[i].LocalPort] {
			used[s.cfg.Proxies[i].LocalPort] = true
			continue
		}
		for used[s.cfg.NextLocalPort] {
			s.cfg.NextLocalPort++
		}
		s.cfg.Proxies[i].LocalPort = s.cfg.NextLocalPort
		used[s.cfg.Proxies[i].LocalPort] = true
		s.cfg.NextLocalPort++
	}
	if err := s.saveLocked(); err != nil {
		return AppConfig{}, err
	}
	b, _ := json.Marshal(s.cfg)
	var out AppConfig
	_ = json.Unmarshal(b, &out)
	return out, nil
}

// UpdateMemory mutates in-memory config atomically without immediate disk I/O,
// used for high-frequency streaming progress (e.g. per-node latency updates) before a final Update().
func (s *Store) UpdateMemory(fn func(cfg *AppConfig)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	fn(&s.cfg)
}

func NewID(prefix string) string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return prefix + "-" + hex.EncodeToString(b)
}

// ParseQuickProxy parses common residential proxy strings:
// 1) socks5://user:pass@host:port, http://user:pass@host:port, https://user:pass@host:port
// 2) host:port:username:password
// 3) username:password@host:port
// 4) host:port
func ParseQuickProxy(raw string, defaultProto string) (ResidentialProxy, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ResidentialProxy{}, errors.New("代理地址不能为空")
	}
	if defaultProto == "" {
		defaultProto = "socks5"
	}

	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil {
			return ResidentialProxy{}, fmt.Errorf("解析代理 URL 失败: %w", err)
		}
		proto := strings.ToLower(u.Scheme)
		switch proto {
		case "socks5", "socks5h", "socks":
			proto = "socks5"
		case "http":
			proto = "http"
		case "https":
			proto = "https"
		default:
			return ResidentialProxy{}, fmt.Errorf("不支持的住宅代理协议: %s（支持 socks5/http/https）", proto)
		}
		host := u.Hostname()
		port, err := strconv.Atoi(u.Port())
		if host == "" || err != nil || port <= 0 || port > 65535 {
			return ResidentialProxy{}, errors.New("代理 URL 缺少有效的主机或端口")
		}
		user := ""
		pass := ""
		if u.User != nil {
			user = u.User.Username()
			pass, _ = u.User.Password()
		}
		return ResidentialProxy{
			Name:     fmt.Sprintf("%s:%d", host, port),
			Protocol: proto,
			Server:   host,
			Port:     port,
			Username: user,
			Password: pass,
		}, nil
	}

	// Format: user:pass@host:port
	if idx := strings.LastIndex(s, "@"); idx > 0 {
		cred := s[:idx]
		hostPort := s[idx+1:]
		host, portStr, err := net.SplitHostPort(hostPort)
		if err == nil {
			port, pErr := strconv.Atoi(portStr)
			if pErr == nil && port > 0 && port <= 65535 {
				user, pass, _ := strings.Cut(cred, ":")
				return ResidentialProxy{
					Name:     fmt.Sprintf("%s:%d", host, port),
					Protocol: defaultProto,
					Server:   host,
					Port:     port,
					Username: user,
					Password: pass,
				}, nil
			}
		}
	}

	// Format: host:port:user:pass or host:port
	parts := strings.SplitN(s, ":", 4)
	if len(parts) == 2 {
		port, err := strconv.Atoi(parts[1])
		if err != nil || port <= 0 || port > 65535 || parts[0] == "" {
			return ResidentialProxy{}, errors.New("无效的 host:port 格式")
		}
		return ResidentialProxy{
			Name:     fmt.Sprintf("%s:%d", parts[0], port),
			Protocol: defaultProto,
			Server:   parts[0],
			Port:     port,
		}, nil
	}
	if len(parts) == 4 {
		port, err := strconv.Atoi(parts[1])
		if err != nil || port <= 0 || port > 65535 || parts[0] == "" {
			return ResidentialProxy{}, errors.New("无效的 host:port:user:pass 格式")
		}
		return ResidentialProxy{
			Name:     fmt.Sprintf("%s:%d", parts[0], port),
			Protocol: defaultProto,
			Server:   parts[0],
			Port:     port,
			Username: parts[2],
			Password: parts[3],
		}, nil
	}

	return ResidentialProxy{}, errors.New("无法识别格式，请使用 host:port:user:pass 或 socks5://user:pass@host:port")
}

// BuildTransitOutbound parses an optional single-line proxy URI (ss://, trojan://, vless://, hy2://, socks5://, http://)
// into a sing-box 1.13 outbound map bound to physNIC.
func BuildTransitOutbound(uriStr, tag, physNIC string) (map[string]any, error) {
	raw := strings.TrimSpace(uriStr)
	if raw == "" {
		return nil, nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("前置节点链接解析失败: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	base := map[string]any{
		"tag": tag,
	}
	if physNIC != "" {
		base["bind_interface"] = physNIC
	}

	switch scheme {
	case "socks5", "socks5h", "socks":
		port, err := strconv.Atoi(u.Port())
		if err != nil || u.Hostname() == "" {
			return nil, errors.New("socks5 前置节点缺少主机或端口")
		}
		base["type"] = "socks"
		base["server"] = u.Hostname()
		base["server_port"] = port
		base["version"] = "5"
		if u.User != nil {
			base["username"] = u.User.Username()
			if pw, ok := u.User.Password(); ok {
				base["password"] = pw
			}
		}
		return base, nil

	case "http", "https":
		port, _ := strconv.Atoi(u.Port())
		if port == 0 {
			if scheme == "https" {
				port = 443
			} else {
				port = 80
			}
		}
		if u.Hostname() == "" {
			return nil, errors.New("http(s) 前置节点缺少主机")
		}
		base["type"] = "http"
		base["server"] = u.Hostname()
		base["server_port"] = port
		if u.User != nil {
			base["username"] = u.User.Username()
			if pw, ok := u.User.Password(); ok {
				base["password"] = pw
			}
		}
		if scheme == "https" {
			base["tls"] = map[string]any{
				"enabled":     true,
				"server_name": u.Hostname(),
			}
		}
		return base, nil

	case "ss":
		return parseSSOutbound(raw, base)

	case "trojan":
		port, err := strconv.Atoi(u.Port())
		if err != nil || u.Hostname() == "" || u.User == nil {
			return nil, errors.New("trojan 链接缺少密码、主机或端口")
		}
		sni := u.Query().Get("sni")
		if sni == "" {
			sni = u.Query().Get("peer")
		}
		if sni == "" {
			sni = u.Hostname()
		}
		base["type"] = "trojan"
		base["server"] = u.Hostname()
		base["server_port"] = port
		base["password"] = u.User.Username()
		base["tls"] = map[string]any{
			"enabled":     true,
			"server_name": sni,
			"insecure":    u.Query().Get("allowInsecure") == "1" || u.Query().Get("insecure") == "1",
		}
		return base, nil

	case "vless":
		port, err := strconv.Atoi(u.Port())
		if err != nil || u.Hostname() == "" || u.User == nil {
			return nil, errors.New("vless 链接缺少 UUID、主机或端口")
		}
		q := u.Query()
		base["type"] = "vless"
		base["server"] = u.Hostname()
		base["server_port"] = port
		base["uuid"] = u.User.Username()
		if flow := NormalizeVLESSFlow(q.Get("flow")); flow != "" {
			base["flow"] = flow
		}
		sec := strings.ToLower(q.Get("security"))
		if sec == "tls" || sec == "reality" {
			sni := q.Get("sni")
			if sni == "" {
				sni = u.Hostname()
			}
			tlsObj := map[string]any{
				"enabled":     true,
				"server_name": sni,
				"insecure":    q.Get("allowInsecure") == "1" || q.Get("insecure") == "1",
			}
			if alpn := parseYAMLStringList(q.Get("alpn")); len(alpn) > 0 {
				tlsObj["alpn"] = alpn
			}
			fp := NormalizeUTLSFingerprint(q.Get("fp"))
			if sec == "reality" && fp == "" {
				fp = "chrome"
			}
			if fp != "" {
				tlsObj["utls"] = map[string]any{"enabled": true, "fingerprint": fp}
			}
			if sec == "reality" {
				if pbk := strings.TrimSpace(q.Get("pbk")); pbk != "" && !strings.EqualFold(pbk, "null") {
					tlsObj["reality"] = map[string]any{
						"enabled":    true,
						"public_key": pbk,
						"short_id":   NormalizeRealityShortID(q.Get("sid")),
					}
				}
			}
			base["tls"] = tlsObj
		}
		switch strings.ToLower(q.Get("type")) {
		case "ws":
			ws := map[string]any{"type": "ws"}
			if p := q.Get("path"); p != "" {
				ws["path"] = p
			}
			if h := q.Get("host"); h != "" {
				ws["headers"] = map[string]any{"Host": h}
			}
			base["transport"] = ws
		case "grpc":
			base["transport"] = map[string]any{
				"type":         "grpc",
				"service_name": q.Get("serviceName"),
			}
		}
		return base, nil

	case "hy2", "hysteria2":
		port, _ := strconv.Atoi(u.Port())
		if port == 0 {
			port = 443
		}
		if u.Hostname() == "" || u.User == nil {
			return nil, errors.New("hysteria2 链接缺少认证信息或主机")
		}
		pw := u.User.Username()
		if p2, ok := u.User.Password(); ok && p2 != "" {
			pw = pw + ":" + p2
		}
		q := u.Query()
		sni := q.Get("sni")
		if sni == "" {
			sni = u.Hostname()
		}
		base["type"] = "hysteria2"
		base["server"] = u.Hostname()
		base["server_port"] = port
		base["password"] = pw
		if mport := q.Get("mport"); mport != "" {
			// sing-box 1.13 format uses "min:max" instead of "min-max"
			norm := strings.ReplaceAll(mport, "-", ":")
			base["server_ports"] = []string{norm}
		}
		base["tls"] = map[string]any{
			"enabled":     true,
			"server_name": sni,
			"insecure":    q.Get("insecure") == "1" || q.Get("allowInsecure") == "1",
		}
		return base, nil

	case "tuic":
		port, _ := strconv.Atoi(u.Port())
		if port == 0 {
			port = 443
		}
		if u.Hostname() == "" || u.User == nil || u.User.Username() == "" {
			return nil, errors.New("tuic 链接缺少 UUID 或主机")
		}
		pw, _ := u.User.Password()
		q := u.Query()
		if pw == "" {
			pw = q.Get("password")
		}
		sni := q.Get("sni")
		if sni == "" {
			sni = u.Hostname()
		}
		tlsObj := map[string]any{
			"enabled":     true,
			"server_name": sni,
			"insecure":    q.Get("allow_insecure") == "1" || q.Get("allowInsecure") == "1" || q.Get("insecure") == "1",
		}
		if alpn := parseYAMLStringList(q.Get("alpn")); len(alpn) > 0 {
			tlsObj["alpn"] = alpn
		}
		base["type"] = "tuic"
		base["server"] = u.Hostname()
		base["server_port"] = port
		base["uuid"] = u.User.Username()
		base["password"] = pw
		base["tls"] = tlsObj
		cc := strings.ToLower(strings.TrimSpace(q.Get("congestion_control")))
		switch cc {
		case "cubic", "new_reno", "bbr":
			base["congestion_control"] = cc
		default:
			if cc != "" {
				base["congestion_control"] = "bbr"
			}
		}
		urm := strings.ToLower(strings.TrimSpace(q.Get("udp_relay_mode")))
		if urm == "native" || urm == "quic" {
			base["udp_relay_mode"] = urm
		}
		return base, nil

	case "anytls":
		port, _ := strconv.Atoi(u.Port())
		if port == 0 {
			port = 443
		}
		if u.Hostname() == "" || u.User == nil || u.User.Username() == "" {
			return nil, errors.New("anytls 链接缺少认证密码或主机")
		}
		pw := u.User.Username()
		if p2, ok := u.User.Password(); ok && p2 != "" {
			pw = pw + ":" + p2
		}
		q := u.Query()
		sni := q.Get("sni")
		if sni == "" {
			sni = q.Get("peer")
		}
		if sni == "" {
			sni = u.Hostname()
		}
		tlsObj := map[string]any{
			"enabled":     true,
			"server_name": sni,
			"insecure":    q.Get("insecure") == "1" || q.Get("allowInsecure") == "1",
		}
		if alpn := parseYAMLStringList(q.Get("alpn")); len(alpn) > 0 {
			tlsObj["alpn"] = alpn
		}
		if fp := NormalizeUTLSFingerprint(q.Get("fp")); fp != "" {
			tlsObj["utls"] = map[string]any{"enabled": true, "fingerprint": fp}
		}
		base["type"] = "anytls"
		base["server"] = u.Hostname()
		base["server_port"] = port
		base["password"] = pw
		base["tls"] = tlsObj
		return base, nil
	}

	return nil, fmt.Errorf("不支持的前置节点协议: %s（支持 ss/trojan/vless/hy2/tuic/anytls/socks5/http）", scheme)
}

func parseSSOutbound(raw string, base map[string]any) (map[string]any, error) {
	trimmed := strings.TrimPrefix(raw, "ss://")
	if idx := strings.Index(trimmed, "#"); idx >= 0 {
		trimmed = trimmed[:idx]
	}
	if idx := strings.Index(trimmed, "?"); idx >= 0 {
		trimmed = trimmed[:idx]
	}
	var method, password, host string
	var port int
	if at := strings.LastIndex(trimmed, "@"); at > 0 {
		userinfo := trimmed[:at]
		hostPort := trimmed[at+1:]
		decoded, err := decodeBase64Flexible(userinfo)
		if err == nil && strings.Contains(decoded, ":") {
			userinfo = decoded
		} else {
			userinfo, _ = url.QueryUnescape(userinfo)
		}
		method, password, _ = strings.Cut(userinfo, ":")
		h, pStr, err := net.SplitHostPort(hostPort)
		if err != nil {
			return nil, errors.New("ss 链接主机端口格式错误")
		}
		host = h
		port, _ = strconv.Atoi(pStr)
	} else {
		decoded, err := decodeBase64Flexible(trimmed)
		if err != nil {
			return nil, errors.New("ss 链接 Base64 解码失败")
		}
		at := strings.LastIndex(decoded, "@")
		if at <= 0 {
			return nil, errors.New("ss 链接缺少 @ 分隔符")
		}
		method, password, _ = strings.Cut(decoded[:at], ":")
		h, pStr, err := net.SplitHostPort(decoded[at+1:])
		if err != nil {
			return nil, errors.New("ss 链接主机端口格式错误")
		}
		host = h
		port, _ = strconv.Atoi(pStr)
	}
	if method == "" || host == "" || port <= 0 {
		return nil, errors.New("ss 链接字段不完整")
	}
	base["type"] = "shadowsocks"
	base["server"] = host
	base["server_port"] = port
	base["method"] = method
	base["password"] = password
	return base, nil
}

func decodeBase64Flexible(s string) (string, error) {
	s = strings.TrimSpace(s)
	for _, enc := range []*base64.Encoding{
		base64.RawURLEncoding,
		base64.URLEncoding,
		base64.RawStdEncoding,
		base64.StdEncoding,
	} {
		if b, err := enc.DecodeString(s); err == nil {
			return string(b), nil
		}
	}
	return "", errors.New("invalid base64")
}

// NormalizeDomainRule normalizes a user-entered domain rule line into canonical form:
// - "full:accounts.google.com" (also accepts "domain:...")
// - "keyword:openai"
// - "google.com" (domain suffix, also accepts "*.google.com", ".google.com", or full URLs like "https://claude.ai/chats")
func NormalizeDomainRule(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || strings.HasPrefix(s, "#") {
		return ""
	}
	if idx := strings.Index(s, "#"); idx >= 0 {
		s = strings.TrimSpace(s[:idx])
	}
	if s == "" {
		return ""
	}

	mode := "suffix"
	lower := strings.ToLower(s)
	switch {
	case strings.HasPrefix(lower, "full:"):
		mode = "full"
		s = strings.TrimSpace(s[5:])
	case strings.HasPrefix(lower, "domain:"):
		mode = "full"
		s = strings.TrimSpace(s[7:])
	case strings.HasPrefix(lower, "keyword:"):
		mode = "keyword"
		s = strings.TrimSpace(s[8:])
	case strings.HasPrefix(lower, "suffix:"):
		mode = "suffix"
		s = strings.TrimSpace(s[7:])
	}

	if mode == "keyword" {
		kw := strings.ToLower(strings.TrimSpace(s))
		if kw == "" || strings.ContainsAny(kw, " \t/\\") {
			return ""
		}
		return "keyword:" + kw
	}

	disp, _, ok := NormalizeIDNDomain(s, false)
	if !ok {
		return ""
	}
	if mode == "full" {
		return "full:" + disp
	}
	return disp
}

// NormalizeDomainList splits, normalizes, and deduplicates domain rules while preserving order.
func NormalizeDomainList(items []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(items))
	for _, item := range items {
		for _, part := range strings.FieldsFunc(item, func(r rune) bool {
			return r == '\n' || r == '\r' || r == ',' || r == '，'
		}) {
			norm := NormalizeDomainRule(part)
			if norm == "" {
				continue
			}
			dedupKey := norm
			if strings.HasPrefix(norm, "full:") {
				if a := DomainToASCII(strings.TrimPrefix(norm, "full:")); a != "" {
					dedupKey = "full:" + a
				}
			} else if !strings.HasPrefix(norm, "keyword:") {
				if a := DomainToASCII(norm); a != "" {
					dedupKey = a
				}
			}
			if seen[dedupKey] {
				continue
			}
			seen[dedupKey] = true
			out = append(out, norm)
		}
	}
	return out
}

// EffectiveAppRules merges enabled Series.Apps and standalone AppRules, deduplicating by cleaned AppPath
// and skipping any application that is explicitly configured in BypassApps (forced-direct).
func EffectiveAppRules(cfg AppConfig) []AppRule {
	bypassSet := make(map[string]bool, len(cfg.BypassApps)*2)
	for _, ba := range cfg.BypassApps {
		if k := BypassAppKey(ba.AppPath); k != "" {
			bypassSet[k] = true
		}
	}
	isBypassedPath := func(cleanPath string) bool {
		if len(bypassSet) == 0 {
			return false
		}
		if bypassSet[BypassAppKey(cleanPath)] {
			return true
		}
		base := CrossPlatformAppName(cleanPath)
		if base != "" && bypassSet["proc:"+strings.ToLower(base)] {
			return true
		}
		return false
	}

	seen := map[string]bool{}
	var out []AppRule
	for _, s := range cfg.Series {
		if !s.Enabled || s.ProxyID == "" {
			continue
		}
		for _, a := range s.Apps {
			clean := CleanCrossPlatformAppPath(a.AppPath)
			key := CrossPlatformAppKey(clean)
			if clean == "" || key == "" || seen[key] || isBypassedPath(clean) {
				continue
			}
			seen[key] = true
			name := strings.TrimSpace(a.AppName)
			if name == "" {
				name = CrossPlatformAppName(clean)
			}
			backupID := strings.TrimSpace(s.BackupProxyID)
			if backupID == s.ProxyID {
				backupID = ""
			}
			out = append(out, AppRule{
				ID:            s.ID,
				AppName:       s.Name,
				AppPath:       clean,
				ProxyID:       s.ProxyID,
				BackupProxyID: backupID,
				FailMode:      EffectiveSeriesFailMode(s.FailMode),
				Enabled:       true,
			})
		}
	}
	for _, r := range cfg.Rules {
		if !r.Enabled || r.ProxyID == "" {
			continue
		}
		clean := CleanCrossPlatformAppPath(r.AppPath)
		key := CrossPlatformAppKey(clean)
		if clean == "" || key == "" || seen[key] || isBypassedPath(clean) {
			continue
		}
		seen[key] = true
		cp := r
		cp.AppPath = clean
		out = append(out, cp)
	}
	return out
}

// EffectiveDomainRules compiles domain matchers for all enabled Series.
func EffectiveDomainRules(cfg AppConfig) []DomainRuleGroup {
	var out []DomainRuleGroup
	for _, s := range cfg.Series {
		if !s.Enabled || s.ProxyID == "" {
			continue
		}
		backupID := strings.TrimSpace(s.BackupProxyID)
		if backupID == s.ProxyID {
			backupID = ""
		}
		grp := DomainRuleGroup{
			SeriesID:      s.ID,
			SeriesName:    s.Name,
			ProxyID:       s.ProxyID,
			BackupProxyID: backupID,
			FailMode:      EffectiveSeriesFailMode(s.FailMode),
		}
		for _, raw := range s.Domains {
			norm := NormalizeDomainRule(raw)
			switch {
			case norm == "":
				continue
			case strings.HasPrefix(norm, "full:"):
				body := strings.TrimPrefix(norm, "full:")
				if ascii := DomainToASCII(body); ascii != "" {
					grp.Full = append(grp.Full, ascii)
				} else {
					grp.Full = append(grp.Full, body)
				}
			case strings.HasPrefix(norm, "keyword:"):
				kw := strings.TrimPrefix(norm, "keyword:")
				grp.Keyword = append(grp.Keyword, ExpandKeywordForWire(kw)...)
			default:
				if ascii := DomainToASCII(norm); ascii != "" {
					grp.Suffix = append(grp.Suffix, ascii)
				} else {
					grp.Suffix = append(grp.Suffix, norm)
				}
			}
		}
		if len(grp.Full)+len(grp.Suffix)+len(grp.Keyword) > 0 {
			out = append(out, grp)
		}
	}
	return out
}

// MatchDomain checks whether a hostname matches any enabled Series domain rule.
func MatchDomain(host string, groups []DomainRuleGroup) (bool, DomainRuleGroup) {
	trimmed := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if trimmed == "" || net.ParseIP(trimmed) != nil {
		return false, DomainRuleGroup{}
	}
	h := CanonicalHostFast(trimmed)
	for _, g := range groups {
		for _, d := range g.Full {
			if h == d {
				return true, g
			}
		}
		for _, d := range g.Suffix {
			if h == d || strings.HasSuffix(h, "."+d) {
				return true, g
			}
		}
		for _, kw := range g.Keyword {
			if strings.Contains(h, kw) || (trimmed != h && strings.Contains(trimmed, kw)) {
				return true, g
			}
		}
	}
	return false, DomainRuleGroup{}
}

// HasActiveRouting reports whether at least one enabled app rule or Series domain rule exists.
func HasActiveRouting(cfg AppConfig) bool {
	return len(EffectiveAppRules(cfg)) > 0 || len(EffectiveDomainRules(cfg)) > 0
}
