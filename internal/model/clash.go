package model

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const ClashAutoNodeID = "__auto__"

// ClashCustomRule represents a user-defined custom rule in the Clash engine.
type ClashCustomRule struct {
	ID       string `json:"id"`
	Type     string `json:"type"`               // "DOMAIN-SUFFIX" | "DOMAIN" | "DOMAIN-KEYWORD" | "IP-CIDR" | "DST-PORT" | "PROCESS-NAME"
	Value    string `json:"value"`              // normalized domain, keyword, CIDR, port, or process name
	Action   string `json:"action"`             // "direct" | "proxy" | "reject"
	Position string `json:"position,omitempty"` // "prepend" (default) | "append"
	Note     string `json:"note,omitempty"`     // optional user remark
	Enabled  bool   `json:"enabled"`
}

// ClashRuleItem represents a single effective entry in the complete ordered Clash rule table.
type ClashRuleItem struct {
	Type     string `json:"type"`
	Payload  string `json:"payload"`
	Target   string `json:"target"` // "DIRECT" | "PROXY" | "REJECT"
	Source   string `json:"source"` // "prepend" | "subscription" | "append" | "builtin"
	CustomID string `json:"custom_id,omitempty"`
}

// ClashRuleChunk groups consecutive Clash YAML rules sharing the same action ("direct", "proxy", "reject")
// so top-to-bottom rule precedence is preserved inside sing-box route.rules.
type ClashRuleChunk struct {
	Action  string   `json:"action"` // "direct", "proxy", "reject"
	Domain  []string `json:"domain,omitempty"`
	Suffix  []string `json:"domain_suffix,omitempty"`
	Keyword []string `json:"domain_keyword,omitempty"`
	IPCIDR  []string `json:"ip_cidr,omitempty"`
}

// ClashNode represents a single proxy node parsed from a Clash subscription or URI list.
type ClashNode struct {
	ID            string         `json:"id"`
	SubID         string         `json:"sub_id"`
	Name          string         `json:"name"`
	Protocol      string         `json:"protocol"` // vless, hysteria2, vmess, trojan, shadowsocks, socks, http
	Server        string         `json:"server"`
	Port          int            `json:"port"`
	URI           string         `json:"uri,omitempty"`
	Outbound      map[string]any `json:"outbound,omitempty"`
	LatencyMs     int64          `json:"latency_ms,omitempty"`
	LastCheckedAt string         `json:"last_checked_at,omitempty"`
}

// IsClashAutoSelected reports whether Clash is configured to use automatic node selection ("__auto__").
func IsClashAutoSelected(c ClashConfig) bool {
	return c.SelectedNodeID == "" || c.SelectedNodeID == ClashAutoNodeID
}

// ClashNodeEndpointKey returns a normalized "protocol|server|port" key for deduplicating or quarantining shared gateways.
func ClashNodeEndpointKey(n ClashNode) string {
	return fmt.Sprintf("%s|%s|%d",
		strings.ToLower(strings.TrimSpace(n.Protocol)),
		strings.ToLower(strings.TrimSpace(n.Server)),
		n.Port,
	)
}

// IsClashInfoBannerNode reports whether a subscription entry is a non-proxy account/traffic notice banner.
func IsClashInfoBannerNode(name string) bool {
	ln := strings.ToLower(strings.TrimSpace(name))
	if ln == "" {
		return false
	}
	for _, kw := range []string{"剩余流量", "套餐到期", "距离下次", "官网", "最新网址", "发布页", "过期时间", "流量重置"} {
		if strings.Contains(ln, kw) {
			return true
		}
	}
	return false
}

// ClashSubscription stores an independent Clash profile (metadata, nodes, rules, and last selected node).
type ClashSubscription struct {
	ID             string           `json:"id"`
	Name           string           `json:"name"`
	URL            string           `json:"url"`
	UpdatedAt      string           `json:"updated_at"`
	UploadBytes    int64            `json:"upload_bytes,omitempty"`
	DownloadBytes  int64            `json:"download_bytes,omitempty"`
	TotalBytes     int64            `json:"total_bytes,omitempty"`
	RemainingText  string           `json:"remaining_text,omitempty"`
	ExpireText     string           `json:"expire_text,omitempty"`
	NodeCount      int              `json:"node_count"`
	SelectedNodeID string           `json:"selected_node_id,omitempty"`
	AutoNodeID     string           `json:"auto_node_id,omitempty"`
	AutoNodeName   string           `json:"auto_node_name,omitempty"`
	AutoLatencyMs  int64            `json:"auto_latency_ms,omitempty"`
	AutoCheckedAt  string           `json:"auto_checked_at,omitempty"`
	Nodes          []ClashNode      `json:"nodes,omitempty"`
	RuleChunks     []ClashRuleChunk `json:"rule_chunks,omitempty"`
}

// ClashConfig holds built-in Clash proxy settings, switchable subscription profiles, active nodes, and custom rules.
type ClashConfig struct {
	Enabled             bool                `json:"enabled"`
	Mode                string              `json:"mode"` // "rule" | "global" | "direct"
	ListenPort          int                 `json:"listen_port"`
	SetSystemProxy      bool                `json:"set_system_proxy"`
	ActiveSubID         string              `json:"active_sub_id,omitempty"`
	SelectedNodeID      string              `json:"selected_node_id"`
	AutoNodeID          string              `json:"auto_node_id,omitempty"`
	AutoNodeName        string              `json:"auto_node_name,omitempty"`
	AutoLatencyMs       int64               `json:"auto_latency_ms,omitempty"`
	AutoCheckedAt       string              `json:"auto_checked_at,omitempty"`
	Subscriptions       []ClashSubscription `json:"subscriptions"`
	Nodes               []ClashNode         `json:"nodes"`
	CustomRules         []ClashCustomRule   `json:"custom_rules"`
	RuleChunks          []ClashRuleChunk    `json:"rule_chunks,omitempty"`
	CNDomainsCustomized bool                `json:"cn_domains_customized,omitempty"`
	CNDomains           []string            `json:"cn_domains,omitempty"`
}

func DefaultClashConfig() ClashConfig {
	return ClashConfig{
		Enabled:        false,
		Mode:           "rule",
		ListenPort:     21902,
		SetSystemProxy: true,
		SelectedNodeID: ClashAutoNodeID,
		Subscriptions:  []ClashSubscription{},
		Nodes:          []ClashNode{},
		CustomRules:    []ClashCustomRule{},
		RuleChunks:     []ClashRuleChunk{},
	}
}

func cloneClashNodes(src []ClashNode) []ClashNode {
	if len(src) == 0 {
		return []ClashNode{}
	}
	out := make([]ClashNode, len(src))
	copy(out, src)
	return out
}

func cloneRuleChunks(src []ClashRuleChunk) []ClashRuleChunk {
	if len(src) == 0 {
		return []ClashRuleChunk{}
	}
	out := make([]ClashRuleChunk, len(src))
	for i := range src {
		out[i] = ClashRuleChunk{
			Action:  src[i].Action,
			Domain:  append([]string(nil), src[i].Domain...),
			Suffix:  append([]string(nil), src[i].Suffix...),
			Keyword: append([]string(nil), src[i].Keyword...),
			IPCIDR:  append([]string(nil), src[i].IPCIDR...),
		}
	}
	return out
}

func sanitizeSelectedNodeID(sel string, nodes []ClashNode) string {
	if sel == "" || sel == ClashAutoNodeID {
		return ClashAutoNodeID
	}
	for _, n := range nodes {
		if n.ID == sel {
			return sel
		}
	}
	return ClashAutoNodeID
}

func sanitizeAutoNodeFields(autoID, autoName string, autoLat int64, autoChecked string, nodes []ClashNode) (string, string, int64, string) {
	if autoID == "" || len(nodes) == 0 {
		return "", "", 0, ""
	}
	for _, n := range nodes {
		if n.ID == autoID {
			return n.ID, n.Name, autoLat, autoChecked
		}
	}
	if autoName != "" {
		for _, n := range nodes {
			if n.Name == autoName && !IsClashInfoBannerNode(n.Name) {
				return n.ID, n.Name, autoLat, autoChecked
			}
		}
	}
	return "", "", 0, ""
}

// SyncActiveClashProfile writes the currently active `c.Nodes`, `c.RuleChunks`, and `c.SelectedNodeID`
// back into the active ClashSubscription entry so latencies and node selection persist across profile switches.
func SyncActiveClashProfile(c *ClashConfig) {
	if c == nil || c.ActiveSubID == "" || len(c.Subscriptions) == 0 {
		return
	}
	idx := -1
	for i := range c.Subscriptions {
		if c.Subscriptions[i].ID == c.ActiveSubID {
			idx = i
			break
		}
	}
	if idx < 0 {
		return
	}
	allMatch := len(c.Nodes) > 0
	for _, n := range c.Nodes {
		if n.SubID != c.ActiveSubID {
			allMatch = false
			break
		}
	}
	if allMatch {
		c.AutoNodeID, c.AutoNodeName, c.AutoLatencyMs, c.AutoCheckedAt = sanitizeAutoNodeFields(
			c.AutoNodeID, c.AutoNodeName, c.AutoLatencyMs, c.AutoCheckedAt, c.Nodes,
		)
		c.Subscriptions[idx].Nodes = cloneClashNodes(c.Nodes)
		c.Subscriptions[idx].NodeCount = len(c.Nodes)
		c.Subscriptions[idx].SelectedNodeID = sanitizeSelectedNodeID(c.SelectedNodeID, c.Nodes)
		c.Subscriptions[idx].AutoNodeID = c.AutoNodeID
		c.Subscriptions[idx].AutoNodeName = c.AutoNodeName
		c.Subscriptions[idx].AutoLatencyMs = c.AutoLatencyMs
		c.Subscriptions[idx].AutoCheckedAt = c.AutoCheckedAt
		c.Subscriptions[idx].RuleChunks = cloneRuleChunks(c.RuleChunks)
	}
}

// ActivateClashSubscription switches the active Clash subscription profile to `subID`,
// saving the outgoing profile's state and materializing the target profile's nodes, rules, and selected node.
func ActivateClashSubscription(c *ClashConfig, subID string) bool {
	if c == nil || subID == "" {
		return false
	}
	SyncActiveClashProfile(c)
	targetIdx := -1
	for i := range c.Subscriptions {
		if c.Subscriptions[i].ID == subID {
			targetIdx = i
			break
		}
	}
	if targetIdx < 0 {
		return false
	}
	target := &c.Subscriptions[targetIdx]
	c.ActiveSubID = target.ID
	c.Nodes = cloneClashNodes(target.Nodes)
	c.RuleChunks = cloneRuleChunks(target.RuleChunks)
	sel := sanitizeSelectedNodeID(target.SelectedNodeID, c.Nodes)
	c.SelectedNodeID = sel
	target.SelectedNodeID = sel
	c.AutoNodeID, c.AutoNodeName, c.AutoLatencyMs, c.AutoCheckedAt = sanitizeAutoNodeFields(
		target.AutoNodeID, target.AutoNodeName, target.AutoLatencyMs, target.AutoCheckedAt, c.Nodes,
	)
	target.AutoNodeID = c.AutoNodeID
	target.AutoNodeName = c.AutoNodeName
	target.AutoLatencyMs = c.AutoLatencyMs
	target.AutoCheckedAt = c.AutoCheckedAt
	target.NodeCount = len(target.Nodes)
	return true
}

// NormalizeClashConfig upgrades legacy configs missing Clash fields, migrates merged multi-sub nodes into
// independent switchable profiles, and keeps the active subscription materialized in `c.Nodes` / `c.RuleChunks`.
func NormalizeClashConfig(c *ClashConfig) {
	if c == nil {
		return
	}
	if c.ListenPort <= 0 {
		// Upgrading from pre-v2.0.0 config where clash was unset.
		c.ListenPort = 21902
		c.SetSystemProxy = true
	}
	switch strings.ToLower(strings.TrimSpace(c.Mode)) {
	case "rule", "global", "direct":
		c.Mode = strings.ToLower(strings.TrimSpace(c.Mode))
	default:
		c.Mode = "rule"
	}
	if c.Subscriptions == nil {
		c.Subscriptions = []ClashSubscription{}
	}
	if c.Nodes == nil {
		c.Nodes = []ClashNode{}
	}
	if c.CustomRules == nil {
		c.CustomRules = []ClashCustomRule{}
	}
	for i := range c.CustomRules {
		c.CustomRules[i].Position = NormalizeClashRulePosition(c.CustomRules[i].Position)
	}
	if c.RuleChunks == nil {
		c.RuleChunks = []ClashRuleChunk{}
	}
	if c.CNDomainsCustomized {
		c.CNDomains = NormalizeCNDomainText(strings.Join(c.CNDomains, "\n"))
	}

	// Self-heal persisted nodes (e.g. legacy YAML "null" scalars saved in Reality short_id or VLESS flow).
	for i := range c.Nodes {
		if len(c.Nodes[i].Outbound) > 0 {
			SanitizeSingBoxOutbound(c.Nodes[i].Outbound)
		}
	}
	for i := range c.Subscriptions {
		for j := range c.Subscriptions[i].Nodes {
			if len(c.Subscriptions[i].Nodes[j].Outbound) > 0 {
				SanitizeSingBoxOutbound(c.Subscriptions[i].Nodes[j].Outbound)
			}
		}
	}

	if len(c.Subscriptions) == 0 {
		c.ActiveSubID = ""
		c.SelectedNodeID = sanitizeSelectedNodeID(c.SelectedNodeID, c.Nodes)
		c.AutoNodeID, c.AutoNodeName, c.AutoLatencyMs, c.AutoCheckedAt = sanitizeAutoNodeFields(
			c.AutoNodeID, c.AutoNodeName, c.AutoLatencyMs, c.AutoCheckedAt, c.Nodes,
		)
		return
	}

	// 1. Migrate legacy flat `c.Nodes` into each subscription's isolated `Nodes` slice if not yet populated.
	for i := range c.Subscriptions {
		sub := &c.Subscriptions[i]
		if len(sub.Nodes) == 0 && len(c.Nodes) > 0 {
			var owned []ClashNode
			for _, n := range c.Nodes {
				if n.SubID == sub.ID || (len(c.Subscriptions) == 1 && n.SubID == "") {
					cp := n
					cp.SubID = sub.ID
					owned = append(owned, cp)
				}
			}
			if len(owned) > 0 {
				sub.Nodes = owned
			}
		}
		if len(sub.Nodes) > 0 {
			sub.NodeCount = len(sub.Nodes)
		}
	}

	// 2. Ensure a valid ActiveSubID (defaulting to the first subscription on legacy upgrade).
	activeIdx := -1
	for i := range c.Subscriptions {
		if c.Subscriptions[i].ID == c.ActiveSubID {
			activeIdx = i
			break
		}
	}
	if activeIdx < 0 {
		activeIdx = 0
		c.ActiveSubID = c.Subscriptions[0].ID
		if len(c.Subscriptions[0].RuleChunks) == 0 && len(c.RuleChunks) > 0 {
			c.Subscriptions[0].RuleChunks = cloneRuleChunks(c.RuleChunks)
		}
		if c.Subscriptions[0].SelectedNodeID == "" && c.SelectedNodeID != "" {
			c.Subscriptions[0].SelectedNodeID = c.SelectedNodeID
		}
	}

	// 3. Synchronize active `c.Nodes` / `c.RuleChunks` / `c.SelectedNodeID` with `c.Subscriptions[activeIdx]`.
	activeSub := &c.Subscriptions[activeIdx]
	cMatchesActive := len(c.Nodes) > 0
	for _, n := range c.Nodes {
		if n.SubID != c.ActiveSubID {
			cMatchesActive = false
			break
		}
	}
	if cMatchesActive {
		c.SelectedNodeID = sanitizeSelectedNodeID(c.SelectedNodeID, c.Nodes)
		if c.AutoNodeID == "" && activeSub.AutoNodeID != "" {
			c.AutoNodeID = activeSub.AutoNodeID
			c.AutoNodeName = activeSub.AutoNodeName
			c.AutoLatencyMs = activeSub.AutoLatencyMs
			c.AutoCheckedAt = activeSub.AutoCheckedAt
		}
		c.AutoNodeID, c.AutoNodeName, c.AutoLatencyMs, c.AutoCheckedAt = sanitizeAutoNodeFields(
			c.AutoNodeID, c.AutoNodeName, c.AutoLatencyMs, c.AutoCheckedAt, c.Nodes,
		)
		activeSub.Nodes = cloneClashNodes(c.Nodes)
		activeSub.NodeCount = len(c.Nodes)
		activeSub.SelectedNodeID = c.SelectedNodeID
		activeSub.AutoNodeID = c.AutoNodeID
		activeSub.AutoNodeName = c.AutoNodeName
		activeSub.AutoLatencyMs = c.AutoLatencyMs
		activeSub.AutoCheckedAt = c.AutoCheckedAt
		if len(c.RuleChunks) > 0 {
			activeSub.RuleChunks = cloneRuleChunks(c.RuleChunks)
		} else if len(activeSub.RuleChunks) > 0 {
			c.RuleChunks = cloneRuleChunks(activeSub.RuleChunks)
		}
	} else {
		c.Nodes = cloneClashNodes(activeSub.Nodes)
		c.RuleChunks = cloneRuleChunks(activeSub.RuleChunks)
		sel := activeSub.SelectedNodeID
		if sel == "" {
			sel = c.SelectedNodeID
		}
		c.SelectedNodeID = sanitizeSelectedNodeID(sel, c.Nodes)
		activeSub.SelectedNodeID = c.SelectedNodeID
		c.AutoNodeID, c.AutoNodeName, c.AutoLatencyMs, c.AutoCheckedAt = sanitizeAutoNodeFields(
			activeSub.AutoNodeID, activeSub.AutoNodeName, activeSub.AutoLatencyMs, activeSub.AutoCheckedAt, c.Nodes,
		)
		activeSub.AutoNodeID = c.AutoNodeID
		activeSub.AutoNodeName = c.AutoNodeName
		activeSub.AutoLatencyMs = c.AutoLatencyMs
		activeSub.AutoCheckedAt = c.AutoCheckedAt
	}
}

// ParseSubscriptionUserinfo parses Clash HTTP header: upload=...; download=...; total=...; expire=...
func ParseSubscriptionUserinfo(hdr string) (up, down, total int64, remText, expText string) {
	for _, part := range strings.Split(hdr, ";") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			continue
		}
		val, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
		if err != nil {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "upload":
			up = val
		case "download":
			down = val
		case "total":
			total = val
		case "expire":
			if val > 0 {
				expText = time.Unix(val, 0).Format("2006-01-02")
			}
		}
	}
	if total > 0 {
		rem := total - up - down
		if rem < 0 {
			rem = 0
		}
		remText = FormatByteSize(rem)
	}
	return
}

func FormatByteSize(b int64) string {
	const (
		kb = 1024.0
		mb = 1024.0 * kb
		gb = 1024.0 * mb
		tb = 1024.0 * gb
	)
	fb := float64(b)
	switch {
	case fb >= tb:
		return fmt.Sprintf("%.2f TB", fb/tb)
	case fb >= gb:
		return fmt.Sprintf("%.1f GB", fb/gb)
	case fb >= mb:
		return fmt.Sprintf("%.0f MB", fb/mb)
	default:
		return fmt.Sprintf("%d KB", b/1024)
	}
}

var (
	sizeTokenRe  = regexp.MustCompile(`(?i)(\d+(?:\.\d+)?)\s*(TB|GB|MB|KB|PB|T|G|M|K|B)`)
	remDirectRe  = regexp.MustCompile(`(?i)(?:剩余流量|流量剩余|可用流量|剩余|remaining)\s*[:：]?\s*(\d+(?:\.\d+)?\s*(?:TB|GB|MB|KB|T|G|M|K|B))`)
	expDateRe    = regexp.MustCompile(`(20\d{2}[-/.]\d{1,2}[-/.]\d{1,2}|长期有效|永久|不限时)`)
	upUsedRe     = regexp.MustCompile(`(?i)(?:↑|上传|上行|upload)\s*[:：=]?\s*(\d+(?:\.\d+)?)\s*(TB|GB|MB|KB|T|G|M|K|B)`)
	downUsedRe   = regexp.MustCompile(`(?i)(?:↓|下载|下行|download)\s*[:：=]?\s*(\d+(?:\.\d+)?)\s*(TB|GB|MB|KB|T|G|M|K|B)`)
	singleUsedRe = regexp.MustCompile(`(?i)(?:已用流量|已用|used)\s*[:：=]?\s*(\d+(?:\.\d+)?)\s*(TB|GB|MB|KB|T|G|M|K|B)`)
	totalQuotaRe = regexp.MustCompile(`(?i)(?:总流量|总计|套餐流量|总额|TOT|total)\s*[:：=]?\s*(\d+(?:\.\d+)?)\s*(TB|GB|MB|KB|T|G|M|K|B)`)
)

func parseHumanSizeToBytes(numStr, unitStr string) (int64, bool) {
	val, err := strconv.ParseFloat(strings.TrimSpace(numStr), 64)
	if err != nil || val < 0 {
		return 0, false
	}
	const (
		kb = 1024.0
		mb = 1024.0 * kb
		gb = 1024.0 * mb
		tb = 1024.0 * gb
		pb = 1024.0 * tb
	)
	switch strings.ToUpper(strings.TrimSpace(unitStr)) {
	case "PB":
		return int64(val * pb), true
	case "TB", "T":
		return int64(val * tb), true
	case "GB", "G":
		return int64(val * gb), true
	case "MB", "M":
		return int64(val * mb), true
	case "KB", "K":
		return int64(val * kb), true
	case "B":
		return int64(val), true
	default:
		return 0, false
	}
}

func normalizeSizeDisplay(raw string) string {
	if m := sizeTokenRe.FindStringSubmatch(raw); len(m) == 3 {
		if b, ok := parseHumanSizeToBytes(m[1], m[2]); ok {
			return FormatByteSize(b)
		}
	}
	return strings.TrimSpace(raw)
}

func isBannerNodeName(name string) bool {
	lower := strings.ToLower(name)
	for _, kw := range []string{"剩余流量", "流量剩余", "可用流量", "距离下次", "套餐到期", "到期时间", "官网", "网址", "群组", "剩余:", "剩余：", "到期:", "到期：", "已用流量", "重置剩余", "traffic:", "remaining:"} {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}

func extractBannerInfo(text string, remText, expText *string) {
	s := strings.TrimSpace(text)
	if s == "" {
		return
	}
	// Check embedded subscription-userinfo inside YAML comments (e.g. "# subscription-userinfo: upload=...; total=...")
	if idx := strings.Index(strings.ToLower(s), "subscription-userinfo"); idx >= 0 {
		rest := s[idx+len("subscription-userinfo"):]
		rest = strings.TrimLeft(rest, " \t:：=")
		_, _, _, r, e := ParseSubscriptionUserinfo(rest)
		if *remText == "" && r != "" {
			*remText = r
		}
		if *expText == "" && e != "" {
			*expText = e
		}
	}

	if *remText == "" {
		if m := remDirectRe.FindStringSubmatch(s); len(m) == 2 {
			*remText = normalizeSizeDisplay(m[1])
		} else if strings.Contains(s, "剩余流量") {
			if _, after, ok := strings.Cut(s, "："); ok {
				*remText = strings.TrimSpace(after)
			} else if _, after, ok := strings.Cut(s, ":"); ok {
				*remText = strings.TrimSpace(after)
			}
		}
	}

	// Fallback: compute Total - Used when provider only gives "已用 A / 总流量 B" or Shadowrocket "STATUS=↑:A,↓:B,TOT:C"
	if *remText == "" {
		if tm := totalQuotaRe.FindStringSubmatch(s); len(tm) == 3 {
			if totalB, ok := parseHumanSizeToBytes(tm[1], tm[2]); ok && totalB > 0 {
				var usedB int64
				hasUsed := false
				if um := upUsedRe.FindStringSubmatch(s); len(um) == 3 {
					if b, ok2 := parseHumanSizeToBytes(um[1], um[2]); ok2 {
						usedB += b
						hasUsed = true
					}
				}
				if dm := downUsedRe.FindStringSubmatch(s); len(dm) == 3 {
					if b, ok2 := parseHumanSizeToBytes(dm[1], dm[2]); ok2 {
						usedB += b
						hasUsed = true
					}
				}
				if !hasUsed {
					if sm := singleUsedRe.FindStringSubmatch(s); len(sm) == 3 {
						if b, ok2 := parseHumanSizeToBytes(sm[1], sm[2]); ok2 {
							usedB = b
							hasUsed = true
						}
					}
				}
				if hasUsed {
					rem := totalB - usedB
					if rem < 0 {
						rem = 0
					}
					*remText = FormatByteSize(rem)
				}
			}
		}
	}

	if *expText == "" {
		if em := expDateRe.FindStringSubmatch(s); len(em) == 2 {
			*expText = em[1]
		} else if strings.Contains(s, "套餐到期") || strings.Contains(s, "到期时间") {
			if _, after, ok := strings.Cut(s, "："); ok {
				*expText = strings.TrimSpace(after)
			} else if _, after, ok := strings.Cut(s, ":"); ok {
				*expText = strings.TrimSpace(after)
			}
		}
	}
}

// BuildClashNodeOutbound clones a ClashNode's sing-box outbound map and attaches tag + bind_interface.
func BuildClashNodeOutbound(n ClashNode, tag, physNIC string) (map[string]any, error) {
	var ob map[string]any
	if len(n.Outbound) > 0 {
		b, err := json.Marshal(n.Outbound)
		if err != nil {
			return nil, err
		}
		if err := json.Unmarshal(b, &ob); err != nil {
			return nil, err
		}
	} else if strings.TrimSpace(n.URI) != "" {
		var err error
		ob, err = BuildTransitOutbound(n.URI, tag, physNIC)
		if err != nil {
			return nil, err
		}
	} else {
		return nil, fmt.Errorf("节点 [%s] 缺少出站配置", n.Name)
	}
	if ob == nil {
		return nil, fmt.Errorf("节点 [%s] 出站为空", n.Name)
	}
	SanitizeSingBoxOutbound(ob)
	ob["tag"] = tag
	if physNIC != "" {
		ob["bind_interface"] = physNIC
	}
	return ob, nil
}

// NormalizeRealityShortID validates and canonicalizes a VLESS Reality short_id hex string (0-16 hex chars, even length).
// Unquoted YAML null tokens ("null", "~", "none", "nil") or non-hex values are normalized to "".
func NormalizeRealityShortID(raw string) string {
	s := strings.TrimSpace(raw)
	if strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X") {
		s = s[2:]
	}
	if s == "" || s == "~" || strings.EqualFold(s, "null") || strings.EqualFold(s, "none") || strings.EqualFold(s, "nil") {
		return ""
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
		if !isHex {
			return ""
		}
	}
	if len(s) > 16 {
		return ""
	}
	if len(s)%2 == 1 {
		s = "0" + s
	}
	return strings.ToLower(s)
}

// NormalizeVLESSFlow returns a sing-box-compatible VLESS flow ("xtls-rprx-vision" or "").
func NormalizeVLESSFlow(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "xtls-rprx-vision" {
		return "xtls-rprx-vision"
	}
	return ""
}

// NormalizeUTLSFingerprint returns a sing-box-compatible uTLS fingerprint name, or "" when unset/null.
func NormalizeUTLSFingerprint(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" || s == "~" || s == "null" || s == "none" || s == "nil" {
		return ""
	}
	switch s {
	case "chrome", "firefox", "edge", "safari", "360", "qq", "ios", "android", "random", "randomized":
		return s
	default:
		return "chrome"
	}
}

// SanitizeSingBoxOutbound self-heals a sing-box outbound map in place so stale or malformed YAML null tokens
// (such as short_id: "null" or flow: "null") never cause sing-box check to fail.
func SanitizeSingBoxOutbound(ob map[string]any) {
	if len(ob) == 0 {
		return
	}
	typ, _ := ob["type"].(string)
	srv, _ := ob["server"].(string)
	if typ == "vless" {
		if rawFlow, exists := ob["flow"]; exists {
			flowStr, _ := rawFlow.(string)
			if norm := NormalizeVLESSFlow(flowStr); norm != "" {
				ob["flow"] = norm
			} else {
				delete(ob, "flow")
			}
		}
	}
	if obfsObj, ok := ob["obfs"].(map[string]any); ok {
		pw, _ := obfsObj["password"].(string)
		pw = strings.TrimSpace(pw)
		if pw == "" || pw == "~" || strings.EqualFold(pw, "null") {
			delete(ob, "obfs")
		}
	}
	if tlsObj, ok := ob["tls"].(map[string]any); ok {
		if sn, ok := tlsObj["server_name"].(string); ok {
			snTrim := strings.TrimSpace(sn)
			if snTrim == "" || snTrim == "~" || strings.EqualFold(snTrim, "null") {
				if srv != "" {
					tlsObj["server_name"] = srv
				}
			}
		}
		if utlsObj, ok := tlsObj["utls"].(map[string]any); ok {
			fp, _ := utlsObj["fingerprint"].(string)
			if normFP := NormalizeUTLSFingerprint(fp); normFP != "" {
				utlsObj["fingerprint"] = normFP
			} else {
				delete(tlsObj, "utls")
			}
		}
		if realObj, ok := tlsObj["reality"].(map[string]any); ok {
			pbk, _ := realObj["public_key"].(string)
			pbkTrim := strings.TrimSpace(pbk)
			if pbkTrim == "" || pbkTrim == "~" || strings.EqualFold(pbkTrim, "null") {
				delete(tlsObj, "reality")
			} else {
				sid, _ := realObj["short_id"].(string)
				realObj["short_id"] = NormalizeRealityShortID(sid)
				// sing-box requires uTLS on every Reality client outbound; default to chrome when omitted/null.
				if _, hasUTLS := tlsObj["utls"]; !hasUTLS {
					tlsObj["utls"] = map[string]any{"enabled": true, "fingerprint": "chrome"}
				}
			}
		}
	}
}

// ParseClashSubscriptionContent parses Clash/Mihomo YAML, Base64 URI lists, or plain proxy URI lines.
func ParseClashSubscriptionContent(raw string, subID string) (nodes []ClashNode, remainingText, expireText string, err error) {
	nodes, _, remainingText, expireText, err = ParseClashSubscriptionFull(raw, subID)
	return
}

// ParseClashSubscriptionFull parses nodes AND any Clash YAML `rules:` section into ordered ClashRuleChunks.
func ParseClashSubscriptionFull(raw string, subID string) (nodes []ClashNode, ruleChunks []ClashRuleChunk, remainingText, expireText string, err error) {
	trimmed := strings.TrimSpace(strings.TrimPrefix(raw, "\xef\xbb\xbf"))
	if trimmed == "" {
		return nil, nil, "", "", errors.New("订阅内容为空")
	}

	// If not obvious YAML proxies block and not containing URI schemes, try Base64 decode.
	if !strings.Contains(trimmed, "proxies:") && !containsProxyScheme(trimmed) {
		if decoded, dErr := decodeBase64Flexible(trimmed); dErr == nil && (strings.Contains(decoded, "proxies:") || containsProxyScheme(decoded)) {
			trimmed = strings.TrimSpace(decoded)
		}
	}

	if strings.Contains(trimmed, "proxies:") {
		nodes, remainingText, expireText = parseClashYAMLProxies(trimmed, subID)
		ruleChunks = parseClashYAMLRules(trimmed)
	} else {
		nodes, remainingText, expireText = parseURILines(trimmed, subID)
	}

	if len(nodes) == 0 {
		return nil, nil, remainingText, expireText, errors.New("未解析到可用代理节点（支持 Clash YAML / Base64 / vless / hy2 / tuic / anytls / vmess / trojan / ss）")
	}
	return nodes, ruleChunks, remainingText, expireText, nil
}

func parseClashYAMLRules(yamlText string) []ClashRuleChunk {
	lines := strings.Split(yamlText, "\n")
	inRules := false
	rulesIndent := -1
	rulesHeaderRe := regexp.MustCompile(`^(\s*)rules\s*:\s*$`)

	var chunks []ClashRuleChunk
	appendRule := func(action, kind, val string) {
		if len(chunks) == 0 || chunks[len(chunks)-1].Action != action {
			chunks = append(chunks, ClashRuleChunk{Action: action})
		}
		cur := &chunks[len(chunks)-1]
		switch kind {
		case "DOMAIN":
			cur.Domain = append(cur.Domain, val)
		case "DOMAIN-SUFFIX":
			cur.Suffix = append(cur.Suffix, val)
		case "DOMAIN-KEYWORD":
			cur.Keyword = append(cur.Keyword, val)
		case "IP-CIDR":
			cur.IPCIDR = append(cur.IPCIDR, val)
		}
	}

	for _, rawLine := range lines {
		noCR := strings.TrimRight(rawLine, "\r")
		trimmed := strings.TrimSpace(noCR)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indent := countLeadingSpaces(noCR)
		if !inRules {
			if m := rulesHeaderRe.FindStringSubmatch(noCR); len(m) == 2 {
				inRules = true
				rulesIndent = len(m[1])
			}
			continue
		}
		if indent <= rulesIndent && !strings.HasPrefix(trimmed, "-") {
			break
		}
		if !strings.HasPrefix(trimmed, "-") {
			continue
		}
		entry := cleanYAMLValue(strings.TrimSpace(strings.TrimPrefix(trimmed, "-")))
		parts := strings.Split(entry, ",")
		if len(parts) < 3 {
			continue
		}
		kind := strings.ToUpper(strings.TrimSpace(parts[0]))
		val := strings.ToLower(strings.TrimSpace(parts[1]))
		target := strings.ToUpper(strings.TrimSpace(parts[2]))

		var action string
		switch target {
		case "DIRECT":
			action = "direct"
		case "REJECT", "REJECT-DROP":
			action = "reject"
		default:
			action = "proxy"
		}

		switch kind {
		case "DOMAIN", "DOMAIN-SUFFIX":
			if disp, _, ok := NormalizeIDNDomain(val, false); ok {
				appendRule(action, kind, disp)
			} else if val != "" && !strings.ContainsAny(val, " \t") {
				appendRule(action, kind, val)
			}
		case "DOMAIN-KEYWORD":
			if val != "" && !strings.ContainsAny(val, " \t") {
				appendRule(action, kind, val)
			}
		case "IP-CIDR":
			ip, ipNet, err := net.ParseCIDR(val)
			if err == nil && ip.To4() != nil && ipNet != nil {
				appendRule(action, "IP-CIDR", ipNet.String())
			}
		}
	}
	return chunks
}

func containsProxyScheme(s string) bool {
	lower := strings.ToLower(s)
	for _, sc := range []string{"vmess://", "vless://", "hy2://", "hysteria2://", "tuic://", "anytls://", "trojan://", "ss://", "socks5://", "socks://", "http://", "https://"} {
		if strings.Contains(lower, sc) {
			return true
		}
	}
	return false
}

func parseURILines(raw, subID string) (nodes []ClashNode, remText, expText string) {
	for _, line := range strings.Split(raw, "\n") {
		uStr := strings.TrimSpace(line)
		if uStr == "" {
			continue
		}
		if strings.HasPrefix(uStr, "#") || strings.HasPrefix(strings.ToUpper(uStr), "STATUS=") || strings.HasPrefix(strings.ToUpper(uStr), "REMARKS=") {
			extractBannerInfo(uStr, &remText, &expText)
			continue
		}
		lower := strings.ToLower(uStr)
		if strings.HasPrefix(lower, "vmess://") {
			if n, ok := parseVMessURI(uStr, subID); ok {
				if isBannerNodeName(n.Name) {
					extractBannerInfo(n.Name, &remText, &expText)
					continue
				}
				nodes = append(nodes, n)
			}
			continue
		}
		ob, err := BuildTransitOutbound(uStr, "check", "")
		if err != nil || ob == nil {
			continue
		}
		name := ""
		if u, uErr := url.Parse(uStr); uErr == nil {
			if u.Fragment != "" {
				if dec, dErr := url.QueryUnescape(u.Fragment); dErr == nil {
					name = dec
				} else {
					name = u.Fragment
				}
			}
		}
		srv, _ := ob["server"].(string)
		port, _ := toInt(ob["server_port"])
		typ, _ := ob["type"].(string)
		if name == "" {
			name = fmt.Sprintf("%s:%d", srv, port)
		}
		if isBannerNodeName(name) {
			extractBannerInfo(name, &remText, &expText)
			continue
		}
		delete(ob, "tag")
		delete(ob, "bind_interface")
		nodes = append(nodes, ClashNode{
			ID:       NewID("cnode"),
			SubID:    subID,
			Name:     name,
			Protocol: typ,
			Server:   srv,
			Port:     port,
			URI:      uStr,
			Outbound: ob,
		})
	}
	return
}

func parseVMessURI(raw, subID string) (ClashNode, bool) {
	payload := strings.TrimSpace(raw[len("vmess://"):])
	decoded, err := decodeBase64Flexible(payload)
	if err != nil {
		return ClashNode{}, false
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(decoded), &m); err != nil {
		return ClashNode{}, false
	}
	srv, _ := m["add"].(string)
	uuid, _ := m["id"].(string)
	port, ok := toInt(m["port"])
	if srv == "" || uuid == "" || !ok || port <= 0 {
		return ClashNode{}, false
	}
	name, _ := m["ps"].(string)
	if name == "" {
		name = fmt.Sprintf("%s:%d", srv, port)
	}
	aid, _ := toInt(m["aid"])
	scy, _ := m["scy"].(string)
	if scy == "" {
		scy = "auto"
	}
	ob := map[string]any{
		"type":        "vmess",
		"server":      srv,
		"server_port": port,
		"uuid":        uuid,
		"security":    scy,
		"alter_id":    aid,
	}
	tlsFlag, _ := m["tls"].(string)
	if strings.EqualFold(tlsFlag, "tls") {
		sni, _ := m["sni"].(string)
		if sni == "" {
			sni, _ = m["host"].(string)
		}
		if sni == "" {
			sni = srv
		}
		tlsObj := map[string]any{
			"enabled":     true,
			"server_name": sni,
		}
		if fp, _ := m["fp"].(string); fp != "" {
			tlsObj["utls"] = map[string]any{"enabled": true, "fingerprint": fp}
		}
		ob["tls"] = tlsObj
	}
	netType, _ := m["net"].(string)
	switch strings.ToLower(netType) {
	case "ws":
		ws := map[string]any{"type": "ws"}
		if p, _ := m["path"].(string); p != "" {
			ws["path"] = p
		}
		if h, _ := m["host"].(string); h != "" {
			ws["headers"] = map[string]any{"Host": h}
		}
		ob["transport"] = ws
	case "grpc":
		sn, _ := m["path"].(string)
		if sn == "" {
			sn, _ = m["serviceName"].(string)
		}
		ob["transport"] = map[string]any{
			"type":         "grpc",
			"service_name": sn,
		}
	}
	return ClashNode{
		ID:       NewID("cnode"),
		SubID:    subID,
		Name:     name,
		Protocol: "vmess",
		Server:   srv,
		Port:     port,
		Outbound: ob,
	}, true
}

func parseClashYAMLProxies(yamlText, subID string) (nodes []ClashNode, remText, expText string) {
	lines := strings.Split(yamlText, "\n")
	inProxies := false
	proxiesIndent := -1
	itemIndent := -1
	var cur map[string]string
	subSection := ""
	subSectionIndent := -1

	flush := func() {
		if len(cur) == 0 {
			return
		}
		if isBannerNodeName(strings.Trim(strings.TrimSpace(cur["name"]), `"'`)) {
			extractBannerInfo(strings.Trim(strings.TrimSpace(cur["name"]), `"'`), &remText, &expText)
			cur = nil
			return
		}
		if n, ok := clashMapToNode(cur, subID); ok {
			nodes = append(nodes, n)
		}
		cur = nil
	}

	proxiesHeaderRe := regexp.MustCompile(`^(\s*)proxies\s*:\s*$`)
	kvRe := regexp.MustCompile(`^([a-zA-Z0-9_.-]+)\s*:\s*(.*)$`)

	for _, rawLine := range lines {
		noCR := strings.TrimRight(rawLine, "\r")
		trimmed := strings.TrimSpace(noCR)
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "#") {
			extractBannerInfo(trimmed, &remText, &expText)
			continue
		}
		indent := countLeadingSpaces(noCR)

		if !inProxies {
			if m := proxiesHeaderRe.FindStringSubmatch(noCR); len(m) == 2 {
				inProxies = true
				proxiesIndent = len(m[1])
			}
			continue
		}

		// Left proxies: block when returning to same or smaller indent that is not "- "
		if indent <= proxiesIndent && !strings.HasPrefix(trimmed, "-") {
			flush()
			break
		}

		if strings.HasPrefix(trimmed, "- ") || trimmed == "-" {
			// Nested YAML sequence item inside a proxy mapping (e.g. alpn:\n  - h3)
			if cur != nil && itemIndent >= 0 && indent > itemIndent && subSection != "" {
				if indent > subSectionIndent {
					elem := cleanYAMLValue(strings.TrimSpace(strings.TrimPrefix(trimmed, "-")))
					if elem != "" {
						sk := strings.ToLower(subSection)
						if prev := cur[sk]; prev != "" {
							cur[sk] = prev + "," + elem
						} else {
							cur[sk] = elem
						}
					}
					continue
				}
			}
			flush()
			itemIndent = indent
			subSection = ""
			subSectionIndent = -1
			cur = map[string]string{}
			rest := strings.TrimSpace(strings.TrimPrefix(trimmed, "-"))
			if strings.HasPrefix(rest, "{") {
				parseInlineFlowMap(rest, "", cur)
				flush()
				continue
			}
			if m := kvRe.FindStringSubmatch(rest); len(m) == 3 {
				setYAMLField(cur, "", m[1], m[2])
			}
			continue
		}

		if cur == nil {
			continue
		}

		// Inside multi-line YAML proxy mapping
		if subSection != "" && indent <= subSectionIndent {
			subSection = ""
			subSectionIndent = -1
		}
		// Handle nested sub-headers inside ws-opts (e.g. headers:)
		m := kvRe.FindStringSubmatch(trimmed)
		if len(m) != 3 {
			continue
		}
		k := m[1]
		v := stripInlineYAMLComment(strings.TrimSpace(m[2]))
		if v == "" {
			if indent > itemIndent {
				if subSection != "" && indent > subSectionIndent {
					// e.g. ws-opts -> headers:
					subSection = subSection + "." + k
				} else {
					subSection = k
					subSectionIndent = indent
				}
			}
			continue
		}
		if strings.HasPrefix(v, "{") {
			prefix := k
			if subSection != "" {
				prefix = subSection + "." + k
			}
			parseInlineFlowMap(v, prefix, cur)
			continue
		}
		setYAMLField(cur, subSection, k, v)
	}
	flush()
	return
}

func setYAMLField(dst map[string]string, section, key, rawVal string) {
	val := cleanYAMLValue(rawVal)
	lk := strings.ToLower(key)
	if section != "" {
		dst[strings.ToLower(section)+"."+lk] = val
	}
	// Also keep leaf key when it doesn't collide with top-level "name"/"type"/"server"/"port"
	switch lk {
	case "name", "type", "server", "port":
		if section == "" {
			dst[lk] = val
		}
	default:
		if _, exists := dst[lk]; !exists || section == "" {
			dst[lk] = val
		}
	}
}

func parseInlineFlowMap(text, prefix string, dst map[string]string) {
	s := strings.TrimSpace(text)
	if strings.HasPrefix(s, "{") && strings.HasSuffix(s, "}") {
		s = s[1 : len(s)-1]
	} else {
		s = strings.TrimPrefix(s, "{")
		if idx := strings.LastIndex(s, "}"); idx >= 0 {
			s = s[:idx]
		}
	}
	for _, entry := range splitTopLevelComma(s) {
		colonIdx := indexTopLevelColon(entry)
		if colonIdx <= 0 {
			continue
		}
		k := cleanYAMLValue(entry[:colonIdx])
		v := strings.TrimSpace(entry[colonIdx+1:])
		if strings.HasPrefix(v, "{") {
			nextPref := strings.ToLower(k)
			if prefix != "" {
				nextPref = prefix + "." + nextPref
			}
			parseInlineFlowMap(v, nextPref, dst)
			continue
		}
		setYAMLField(dst, prefix, k, v)
	}
}

func splitTopLevelComma(s string) []string {
	var out []string
	depth := 0
	brack := 0
	var quote byte
	start := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if c == '\\' && i+1 < len(s) {
				i++
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '"', '\'':
			quote = c
		case '{':
			depth++
		case '}':
			if depth > 0 {
				depth--
			}
		case '[':
			brack++
		case ']':
			if brack > 0 {
				brack--
			}
		case ',':
			if depth == 0 && brack == 0 {
				out = append(out, s[start:i])
				start = i + 1
			}
		}
	}
	if start < len(s) {
		out = append(out, s[start:])
	}
	return out
}

func indexTopLevelColon(s string) int {
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '"' || c == '\'' {
			quote = c
			continue
		}
		if c == ':' {
			return i
		}
	}
	return -1
}

func countLeadingSpaces(s string) int {
	n := 0
	for i := 0; i < len(s); i++ {
		if s[i] == ' ' {
			n++
		} else if s[i] == '\t' {
			n += 2
		} else {
			break
		}
	}
	return n
}

func stripInlineYAMLComment(s string) string {
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '"' || c == '\'' {
			quote = c
			continue
		}
		if c == '#' && i > 0 && s[i-1] == ' ' {
			return strings.TrimSpace(s[:i])
		}
	}
	return s
}

func cleanYAMLValue(v string) string {
	s := strings.TrimSpace(stripInlineYAMLComment(v))
	if s == "~" || strings.EqualFold(s, "null") {
		return ""
	}
	if len(s) >= 2 {
		if (s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'') {
			return strings.TrimSpace(s[1 : len(s)-1])
		}
	}
	return strings.TrimSpace(s)
}

func parseYAMLStringList(raw string) []string {
	s := strings.TrimSpace(raw)
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		s = strings.TrimSpace(s[1 : len(s)-1])
	}
	if s == "" {
		return nil
	}
	var out []string
	for _, part := range strings.Split(s, ",") {
		item := cleanYAMLValue(part)
		if item != "" {
			out = append(out, item)
		}
	}
	return out
}

func clashMapToNode(cur map[string]string, subID string) (ClashNode, bool) {
	typ := strings.ToLower(cur["type"])
	name := cur["name"]
	server := cur["server"]
	port, _ := strconv.Atoi(cur["port"])
	if typ == "" || name == "" || server == "" || port <= 0 || port > 65535 {
		return ClashNode{}, false
	}

	get := func(keys ...string) string {
		for _, k := range keys {
			if v := cur[strings.ToLower(k)]; v != "" {
				return v
			}
		}
		return ""
	}
	skipCert := strings.EqualFold(get("skip-cert-verify"), "true")
	sni := get("sni", "servername")
	netType := strings.ToLower(get("network"))
	if netType == "" {
		netType = "tcp"
	}

	attachTransport := func(ob map[string]any) {
		switch netType {
		case "ws":
			ws := map[string]any{"type": "ws"}
			if p := get("ws-opts.path", "path"); p != "" {
				ws["path"] = p
			}
			if h := get("ws-opts.headers.host", "ws-opts.headers.Host", "host"); h != "" {
				ws["headers"] = map[string]any{"Host": h}
			}
			ob["transport"] = ws
		case "grpc":
			if sn := get("grpc-opts.grpc-service-name", "grpc-service-name"); sn != "" {
				ob["transport"] = map[string]any{
					"type":         "grpc",
					"service_name": sn,
				}
			}
		case "h2", "http":
			tr := map[string]any{"type": "http"}
			if p := get("h2-opts.path", "path"); p != "" {
				tr["path"] = p
			}
			if h := get("h2-opts.host", "host"); h != "" {
				h = strings.Trim(h, "[] ")
				if h != "" {
					tr["host"] = []string{h}
				}
			}
			ob["transport"] = tr
		}
	}

	switch typ {
	case "hysteria2", "hy2":
		password := get("password")
		if password == "" {
			return ClashNode{}, false
		}
		if sni == "" {
			sni = server
		}
		ob := map[string]any{
			"type":        "hysteria2",
			"server":      server,
			"server_port": port,
			"password":    password,
			"tls": map[string]any{
				"enabled":     true,
				"server_name": sni,
				"insecure":    skipCert,
			},
		}
		ports := get("ports", "mport")
		if ports != "" {
			var ranges []string
			for _, part := range strings.Split(ports, ",") {
				part = strings.TrimSpace(part)
				if strings.Contains(part, "-") || strings.Contains(part, ":") {
					ranges = append(ranges, strings.ReplaceAll(part, "-", ":"))
				}
			}
			if len(ranges) > 0 {
				ob["server_ports"] = ranges
			}
		}
		if obfs := strings.ToLower(get("obfs")); obfs == "salamander" {
			if obfsPw := get("obfs-password"); obfsPw != "" {
				ob["obfs"] = map[string]any{
					"type":     "salamander",
					"password": obfsPw,
				}
			}
		}
		q := url.Values{}
		q.Set("sni", sni)
		if ports != "" {
			q.Set("mport", ports)
		}
		if skipCert {
			q.Set("insecure", "1")
		}
		uri := fmt.Sprintf("hy2://%s@%s:%d?%s#%s", url.PathEscape(password), server, port, q.Encode(), url.PathEscape(name))
		return ClashNode{
			ID:       NewID("cnode"),
			SubID:    subID,
			Name:     name,
			Protocol: "hysteria2",
			Server:   server,
			Port:     port,
			URI:      uri,
			Outbound: ob,
		}, true

	case "vless":
		uuid := get("uuid")
		if uuid == "" {
			return ClashNode{}, false
		}
		ob := map[string]any{
			"type":        "vless",
			"server":      server,
			"server_port": port,
			"uuid":        uuid,
		}
		flow := NormalizeVLESSFlow(get("flow"))
		if flow != "" {
			ob["flow"] = flow
		}
		pbk := get("reality-opts.public-key", "public-key")
		sid := NormalizeRealityShortID(get("reality-opts.short-id", "short-id"))
		fp := NormalizeUTLSFingerprint(get("client-fingerprint"))
		if pbk != "" && fp == "" {
			fp = "chrome"
		}
		isTLS := strings.EqualFold(get("tls"), "true") || pbk != ""
		if isTLS {
			if sni == "" {
				sni = server
			}
			tlsObj := map[string]any{
				"enabled":     true,
				"server_name": sni,
				"insecure":    skipCert,
			}
			if alpn := parseYAMLStringList(get("alpn")); len(alpn) > 0 {
				tlsObj["alpn"] = alpn
			}
			if fp != "" {
				tlsObj["utls"] = map[string]any{"enabled": true, "fingerprint": fp}
			}
			if pbk != "" {
				tlsObj["reality"] = map[string]any{
					"enabled":    true,
					"public_key": pbk,
					"short_id":   sid,
				}
			}
			ob["tls"] = tlsObj
		}
		attachTransport(ob)

		q := url.Values{}
		q.Set("type", netType)
		if pbk != "" {
			q.Set("security", "reality")
			q.Set("pbk", pbk)
			if sid != "" {
				q.Set("sid", sid)
			}
		} else if isTLS {
			q.Set("security", "tls")
		}
		if sni != "" {
			q.Set("sni", sni)
		}
		if skipCert {
			q.Set("allowInsecure", "1")
		}
		if fp != "" {
			q.Set("fp", fp)
		}
		if flow != "" {
			q.Set("flow", flow)
		}
		uri := fmt.Sprintf("vless://%s@%s:%d?%s#%s", url.PathEscape(uuid), server, port, q.Encode(), url.PathEscape(name))
		return ClashNode{
			ID:       NewID("cnode"),
			SubID:    subID,
			Name:     name,
			Protocol: "vless",
			Server:   server,
			Port:     port,
			URI:      uri,
			Outbound: ob,
		}, true

	case "tuic":
		uuid := get("uuid")
		if uuid == "" {
			return ClashNode{}, false
		}
		password := get("password")
		if sni == "" {
			sni = server
		}
		tlsObj := map[string]any{
			"enabled":     true,
			"server_name": sni,
			"insecure":    skipCert,
		}
		if strings.EqualFold(get("disable-sni"), "true") {
			tlsObj["disable_sni"] = true
		}
		alpn := parseYAMLStringList(get("alpn"))
		if len(alpn) > 0 {
			tlsObj["alpn"] = alpn
		}
		ob := map[string]any{
			"type":        "tuic",
			"server":      server,
			"server_port": port,
			"uuid":        uuid,
			"password":    password,
			"tls":         tlsObj,
		}
		cc := strings.ToLower(get("congestion-controller", "congestion_control"))
		switch cc {
		case "cubic", "new_reno", "bbr":
			ob["congestion_control"] = cc
		default:
			if cc != "" {
				cc = "bbr"
				ob["congestion_control"] = cc
			}
		}
		urm := strings.ToLower(get("udp-relay-mode", "udp_relay_mode"))
		if urm == "native" || urm == "quic" {
			ob["udp_relay_mode"] = urm
		}
		if strings.EqualFold(get("reduce-rtt", "zero-rtt-handshake"), "true") {
			ob["zero_rtt_handshake"] = true
		}
		q := url.Values{}
		if sni != "" {
			q.Set("sni", sni)
		}
		if skipCert {
			q.Set("allow_insecure", "1")
		}
		if len(alpn) > 0 {
			q.Set("alpn", strings.Join(alpn, ","))
		}
		if cc != "" {
			q.Set("congestion_control", cc)
		}
		if urm == "native" || urm == "quic" {
			q.Set("udp_relay_mode", urm)
		}
		uri := fmt.Sprintf("tuic://%s:%s@%s:%d?%s#%s", url.PathEscape(uuid), url.PathEscape(password), server, port, q.Encode(), url.PathEscape(name))
		return ClashNode{
			ID:       NewID("cnode"),
			SubID:    subID,
			Name:     name,
			Protocol: "tuic",
			Server:   server,
			Port:     port,
			URI:      uri,
			Outbound: ob,
		}, true

	case "anytls":
		password := get("password")
		if password == "" {
			password = get("uuid")
		}
		if password == "" {
			return ClashNode{}, false
		}
		if sni == "" {
			sni = server
		}
		fp := NormalizeUTLSFingerprint(get("client-fingerprint"))
		tlsObj := map[string]any{
			"enabled":     true,
			"server_name": sni,
			"insecure":    skipCert,
		}
		alpn := parseYAMLStringList(get("alpn"))
		if len(alpn) > 0 {
			tlsObj["alpn"] = alpn
		}
		if fp != "" {
			tlsObj["utls"] = map[string]any{"enabled": true, "fingerprint": fp}
		}
		ob := map[string]any{
			"type":        "anytls",
			"server":      server,
			"server_port": port,
			"password":    password,
			"tls":         tlsObj,
		}
		q := url.Values{}
		if sni != "" {
			q.Set("sni", sni)
		}
		if skipCert {
			q.Set("insecure", "1")
		}
		if len(alpn) > 0 {
			q.Set("alpn", strings.Join(alpn, ","))
		}
		if fp != "" {
			q.Set("fp", fp)
		}
		uri := fmt.Sprintf("anytls://%s@%s:%d?%s#%s", url.PathEscape(password), server, port, q.Encode(), url.PathEscape(name))
		return ClashNode{
			ID:       NewID("cnode"),
			SubID:    subID,
			Name:     name,
			Protocol: "anytls",
			Server:   server,
			Port:     port,
			URI:      uri,
			Outbound: ob,
		}, true

	case "vmess":
		uuid := get("uuid")
		if uuid == "" {
			return ClashNode{}, false
		}
		aid, _ := strconv.Atoi(get("alterid", "alterId"))
		cipher := get("cipher")
		if cipher == "" {
			cipher = "auto"
		}
		ob := map[string]any{
			"type":        "vmess",
			"server":      server,
			"server_port": port,
			"uuid":        uuid,
			"security":    cipher,
			"alter_id":    aid,
		}
		if strings.EqualFold(get("tls"), "true") {
			if sni == "" {
				sni = get("ws-opts.headers.host", "host")
			}
			if sni == "" {
				sni = server
			}
			tlsObj := map[string]any{
				"enabled":     true,
				"server_name": sni,
				"insecure":    skipCert,
			}
			if fp := get("client-fingerprint"); fp != "" {
				tlsObj["utls"] = map[string]any{"enabled": true, "fingerprint": fp}
			}
			ob["tls"] = tlsObj
		}
		attachTransport(ob)
		return ClashNode{
			ID:       NewID("cnode"),
			SubID:    subID,
			Name:     name,
			Protocol: "vmess",
			Server:   server,
			Port:     port,
			Outbound: ob,
		}, true

	case "trojan":
		password := get("password")
		if password == "" {
			return ClashNode{}, false
		}
		if sni == "" {
			sni = server
		}
		tlsObj := map[string]any{
			"enabled":     true,
			"server_name": sni,
			"insecure":    skipCert,
		}
		if fp := get("client-fingerprint"); fp != "" {
			tlsObj["utls"] = map[string]any{"enabled": true, "fingerprint": fp}
		}
		ob := map[string]any{
			"type":        "trojan",
			"server":      server,
			"server_port": port,
			"password":    password,
			"tls":         tlsObj,
		}
		attachTransport(ob)
		q := url.Values{}
		q.Set("sni", sni)
		if skipCert {
			q.Set("allowInsecure", "1")
		}
		uri := fmt.Sprintf("trojan://%s@%s:%d?%s#%s", url.PathEscape(password), server, port, q.Encode(), url.PathEscape(name))
		return ClashNode{
			ID:       NewID("cnode"),
			SubID:    subID,
			Name:     name,
			Protocol: "trojan",
			Server:   server,
			Port:     port,
			URI:      uri,
			Outbound: ob,
		}, true

	case "ss", "shadowsocks":
		cipher := strings.ToLower(get("cipher"))
		password := get("password")
		if cipher == "" || password == "" || !isSupportedSSMethod(cipher) {
			return ClashNode{}, false
		}
		ob := map[string]any{
			"type":        "shadowsocks",
			"server":      server,
			"server_port": port,
			"method":      cipher,
			"password":    password,
		}
		userinfo := base64.RawURLEncoding.EncodeToString([]byte(cipher + ":" + password))
		uri := fmt.Sprintf("ss://%s@%s:%d#%s", userinfo, server, port, url.PathEscape(name))
		return ClashNode{
			ID:       NewID("cnode"),
			SubID:    subID,
			Name:     name,
			Protocol: "shadowsocks",
			Server:   server,
			Port:     port,
			URI:      uri,
			Outbound: ob,
		}, true

	case "socks5", "socks":
		ob := map[string]any{
			"type":        "socks",
			"version":     "5",
			"server":      server,
			"server_port": port,
		}
		if u := get("username"); u != "" {
			ob["username"] = u
			ob["password"] = get("password")
		}
		return ClashNode{
			ID:       NewID("cnode"),
			SubID:    subID,
			Name:     name,
			Protocol: "socks",
			Server:   server,
			Port:     port,
			Outbound: ob,
		}, true

	case "http", "https":
		ob := map[string]any{
			"type":        "http",
			"server":      server,
			"server_port": port,
		}
		if u := get("username"); u != "" {
			ob["username"] = u
			ob["password"] = get("password")
		}
		if typ == "https" || strings.EqualFold(get("tls"), "true") {
			if sni == "" {
				sni = server
			}
			ob["tls"] = map[string]any{
				"enabled":     true,
				"server_name": sni,
				"insecure":    skipCert,
			}
		}
		return ClashNode{
			ID:       NewID("cnode"),
			SubID:    subID,
			Name:     name,
			Protocol: "http",
			Server:   server,
			Port:     port,
			Outbound: ob,
		}, true
	}

	return ClashNode{}, false
}

func isSupportedSSMethod(method string) bool {
	switch method {
	case "2022-blake3-aes-128-gcm",
		"2022-blake3-aes-256-gcm",
		"2022-blake3-chacha20-poly1305",
		"aes-128-gcm",
		"aes-192-gcm",
		"aes-256-gcm",
		"chacha20-ietf-poly1305",
		"xchacha20-ietf-poly1305",
		"aes-128-ctr",
		"aes-192-ctr",
		"aes-256-ctr",
		"aes-128-cfb",
		"aes-192-cfb",
		"aes-256-cfb",
		"rc4-md5",
		"chacha20-ietf",
		"xchacha20",
		"none":
		return true
	default:
		return false
	}
}

func toInt(v any) (int, bool) {
	switch x := v.(type) {
	case float64:
		return int(x), true
	case int:
		return x, true
	case string:
		n, err := strconv.Atoi(strings.TrimSpace(x))
		return n, err == nil
	default:
		return 0, false
	}
}

// NormalizeClashRulePosition normalizes custom rule placement to "prepend" (default) or "append".
func NormalizeClashRulePosition(raw string) string {
	if strings.EqualFold(strings.TrimSpace(raw), "append") {
		return "append"
	}
	return "prepend"
}

// NormalizeClashRuleAction normalizes Clash rule targets/actions into "direct", "proxy", or "reject".
func NormalizeClashRuleAction(raw string) (string, error) {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "", "DIRECT", "直连", "直连放行", "放行":
		return "direct", nil
	case "PROXY", "代理", "走代理":
		return "proxy", nil
	case "REJECT", "REJECT-DROP", "拦截", "屏蔽", "拦截屏蔽":
		return "reject", nil
	default:
		return "", fmt.Errorf("不支持的规则动作: %s（支持 direct / proxy / reject）", raw)
	}
}

// NormalizeClashCustomRule validates and canonicalizes a user-submitted custom rule.
// It also accepts full Clash rule lines such as "DOMAIN-SUFFIX,example.com,DIRECT" in rawValue.
func NormalizeClashCustomRule(rawType, rawValue, rawAction, rawNote string) (ClashCustomRule, error) {
	note := strings.TrimSpace(rawNote)
	valInput := strings.TrimSpace(rawValue)
	if idx := strings.Index(valInput, "#"); idx >= 0 {
		if note == "" {
			note = strings.TrimSpace(valInput[idx+1:])
		}
		valInput = strings.TrimSpace(valInput[:idx])
	}
	if strings.HasPrefix(valInput, "- ") || strings.HasPrefix(valInput, "-\t") {
		valInput = strings.TrimSpace(valInput[1:])
	}
	valInput = cleanYAMLValue(valInput)
	if strings.HasPrefix(valInput, "- ") || strings.HasPrefix(valInput, "-\t") {
		valInput = cleanYAMLValue(strings.TrimSpace(valInput[1:]))
	}

	rType := strings.ToUpper(strings.TrimSpace(rawType))
	actionStr := strings.TrimSpace(rawAction)

	// Detect inline Clash syntax: TYPE,VALUE,ACTION[,no-resolve], TYPE,VALUE, or VALUE,ACTION
	if strings.Contains(valInput, ",") {
		parts := strings.Split(valInput, ",")
		for i := range parts {
			parts[i] = strings.TrimSpace(parts[i])
		}
		if len(parts) >= 3 && isKnownClashRuleTypeToken(parts[0]) {
			rType = strings.ToUpper(parts[0])
			valInput = parts[1]
			actionStr = mapThirdPartyClashTarget(parts[2])
		} else if len(parts) == 2 && isKnownClashRuleTypeToken(parts[0]) {
			rType = strings.ToUpper(parts[0])
			valInput = parts[1]
		} else if len(parts) == 2 && !isKnownClashRuleTypeToken(parts[0]) {
			valInput = parts[0]
			actionStr = mapThirdPartyClashTarget(parts[1])
		}
	}

	if rType == "" {
		rType = "DOMAIN-SUFFIX"
	}
	switch rType {
	case "DOMAIN-SUFFIX", "SUFFIX":
		rType = "DOMAIN-SUFFIX"
	case "DOMAIN", "FULL", "HOST":
		rType = "DOMAIN"
	case "DOMAIN-KEYWORD", "KEYWORD":
		rType = "DOMAIN-KEYWORD"
	case "IP-CIDR", "IP-CIDR6", "CIDR":
		rType = "IP-CIDR"
	case "DST-PORT", "PORT":
		rType = "DST-PORT"
	case "PROCESS-NAME", "PROCESS":
		rType = "PROCESS-NAME"
	default:
		return ClashCustomRule{}, fmt.Errorf("不支持的规则类型: %s", rawType)
	}

	action, err := NormalizeClashRuleAction(actionStr)
	if err != nil {
		return ClashCustomRule{}, err
	}

	if valInput == "" {
		return ClashCustomRule{}, errors.New("规则匹配内容不能为空")
	}

	// Auto-upgrade bare IPv4 or CIDR entered under DOMAIN-SUFFIX / DOMAIN into IP-CIDR
	if rType == "DOMAIN-SUFFIX" || rType == "DOMAIN" {
		if cidr, ok := tryNormalizeIPv4OrCIDR(valInput); ok {
			rType = "IP-CIDR"
			valInput = cidr
		}
	}

	var normVal string
	switch rType {
	case "DOMAIN-SUFFIX", "DOMAIN":
		d := normalizeHostnameToken(valInput)
		if d == "" {
			return ClashCustomRule{}, fmt.Errorf("无效的域名格式: %s", valInput)
		}
		normVal = d
	case "DOMAIN-KEYWORD":
		kw := strings.ToLower(strings.TrimSpace(valInput))
		if kw == "" || strings.ContainsAny(kw, " \t/\\:") {
			return ClashCustomRule{}, fmt.Errorf("无效的域名关键字: %s", valInput)
		}
		normVal = kw
	case "IP-CIDR":
		cidr, ok := tryNormalizeIPv4OrCIDR(valInput)
		if !ok {
			return ClashCustomRule{}, fmt.Errorf("无效的 IPv4 地址或 CIDR 网段: %s", valInput)
		}
		normVal = cidr
	case "DST-PORT":
		portSpec, ok := tryNormalizePortSpec(valInput)
		if !ok {
			return ClashCustomRule{}, fmt.Errorf("无效的目标端口: %s（支持 1-65535）", valInput)
		}
		normVal = portSpec
	case "PROCESS-NAME":
		p := strings.TrimRight(strings.TrimSpace(valInput), `\/`)
		if strings.ContainsAny(p, `/\`) {
			idxSlash := strings.LastIndexByte(p, '/')
			idxBack := strings.LastIndexByte(p, '\\')
			if idxBack > idxSlash {
				p = p[idxBack+1:]
			} else if idxSlash >= 0 {
				p = p[idxSlash+1:]
			}
		}
		if strings.HasSuffix(strings.ToLower(p), ".app") {
			p = p[:len(p)-4]
		}
		if p == "" {
			return ClashCustomRule{}, errors.New("无效的进程名称")
		}
		normVal = p
	}

	return ClashCustomRule{
		ID:       NewID("crule"),
		Type:     rType,
		Value:    normVal,
		Action:   action,
		Position: "prepend",
		Note:     note,
		Enabled:  true,
	}, nil
}

// ParseClashCustomRulesText parses multi-line Clash rule syntax or shorthand lines into ordered ClashCustomRule items.
func ParseClashCustomRulesText(text string, defaultAction string) ([]ClashCustomRule, error) {
	if defaultAction == "" {
		defaultAction = "direct"
	}
	var out []ClashCustomRule
	seen := map[string]int{}
	currentPos := "prepend"
	for idx, rawLine := range strings.Split(text, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		hdr := strings.TrimSpace(stripInlineYAMLComment(line))
		switch strings.ToLower(hdr) {
		case "rules:", "rules: []", "prepend-rules:", "prepend-rules: []":
			currentPos = "prepend"
			continue
		case "append-rules:", "append-rules: []":
			currentPos = "append"
			continue
		}
		disabled := false
		if strings.HasPrefix(line, "//") {
			disabled = true
			line = strings.TrimSpace(strings.TrimPrefix(line, "//"))
			if line == "" {
				continue
			}
		} else if strings.HasPrefix(line, "- //") {
			disabled = true
			line = strings.TrimSpace(strings.TrimPrefix(line, "- //"))
			if line == "" {
				continue
			}
		}
		r, err := NormalizeClashCustomRule("DOMAIN-SUFFIX", line, defaultAction, "")
		if err != nil {
			return nil, fmt.Errorf("第 %d 行规则无效 (%s): %w", idx+1, rawLine, err)
		}
		r.Position = currentPos
		r.Enabled = !disabled
		key := r.Type + "|" + strings.ToLower(r.Value)
		if prevIdx, exists := seen[key]; exists {
			if out[prevIdx].Position == r.Position {
				out[prevIdx] = r
			} else {
				out = append(out[:prevIdx], out[prevIdx+1:]...)
				out = append(out, r)
				seen = make(map[string]int, len(out))
				for i, item := range out {
					seen[item.Type+"|"+strings.ToLower(item.Value)] = i
				}
			}
			continue
		}
		seen[key] = len(out)
		out = append(out, r)
	}
	return out, nil
}

// BuildMergedClashRuleItems builds the complete ordered Clash rule table:
// prepend custom rules -> subscription rules -> append custom rules -> built-in fallback rules.
func BuildMergedClashRuleItems(cfg ClashConfig) []ClashRuleItem {
	estCap := len(cfg.CustomRules) + 8
	for _, ch := range cfg.RuleChunks {
		estCap += len(ch.Domain) + len(ch.Suffix) + len(ch.Keyword) + len(ch.IPCIDR)
	}
	out := make([]ClashRuleItem, 0, estCap)

	// a) Enabled CustomRules where Position != "append" -> Source="prepend"
	for _, r := range cfg.CustomRules {
		if !r.Enabled || r.Value == "" {
			continue
		}
		if NormalizeClashRulePosition(r.Position) != "append" {
			out = append(out, ClashRuleItem{
				Type:     r.Type,
				Payload:  r.Value,
				Target:   clashRuleTargetUpper(r.Action),
				Source:   "prepend",
				CustomID: r.ID,
			})
		}
	}

	// b) Subscription rules expanded in order from cfg.RuleChunks
	for _, ch := range cfg.RuleChunks {
		target := clashRuleTargetUpper(ch.Action)
		for _, v := range ch.Domain {
			out = append(out, ClashRuleItem{Type: "DOMAIN", Payload: v, Target: target, Source: "subscription"})
		}
		for _, v := range ch.Suffix {
			out = append(out, ClashRuleItem{Type: "DOMAIN-SUFFIX", Payload: v, Target: target, Source: "subscription"})
		}
		for _, v := range ch.Keyword {
			out = append(out, ClashRuleItem{Type: "DOMAIN-KEYWORD", Payload: v, Target: target, Source: "subscription"})
		}
		for _, v := range ch.IPCIDR {
			out = append(out, ClashRuleItem{Type: "IP-CIDR", Payload: v, Target: target, Source: "subscription"})
		}
	}

	// c) Enabled CustomRules where Position == "append" -> Source="append"
	for _, r := range cfg.CustomRules {
		if !r.Enabled || r.Value == "" {
			continue
		}
		if NormalizeClashRulePosition(r.Position) == "append" {
			out = append(out, ClashRuleItem{
				Type:     r.Type,
				Payload:  r.Value,
				Target:   clashRuleTargetUpper(r.Action),
				Source:   "append",
				CustomID: r.ID,
			})
		}
	}

	// d) Built-in fallback items (evaluated after Prepend, Subscription, and Append rules)
	matchTarget := "PROXY"
	if strings.EqualFold(strings.TrimSpace(cfg.Mode), "direct") {
		matchTarget = "DIRECT"
	}
	if cnList := EffectiveCNDomains(cfg); len(cnList) > 0 {
		label := fmt.Sprintf("CN Domains + GeoSite-CN (大陆全量域名库 9680+ 条, 核心 %d 条)", len(cnList))
		if cfg.CNDomainsCustomized {
			label = fmt.Sprintf("CN Domains (大陆域名兜底, 自定义 %d 条)", len(cnList))
		}
		out = append(out, ClashRuleItem{
			Type:     "DOMAIN-SUFFIX",
			Payload:  label,
			Target:   "DIRECT",
			Source:   "builtin",
			CustomID: "__cn_domains__",
		})
	}
	out = append(out,
		ClashRuleItem{Type: "GEOIP", Payload: "CN", Target: "DIRECT", Source: "builtin"},
		ClashRuleItem{Type: "MATCH", Payload: "*", Target: matchTarget, Source: "builtin"},
	)
	return out
}

func clashRuleTargetUpper(action string) string {
	switch strings.ToLower(strings.TrimSpace(action)) {
	case "direct":
		return "DIRECT"
	case "reject":
		return "REJECT"
	case "proxy":
		return "PROXY"
	default:
		u := strings.ToUpper(strings.TrimSpace(action))
		if u == "" {
			return "PROXY"
		}
		return u
	}
}

// MatchCustomDirectHost reports whether host matches an enabled custom DIRECT domain rule.
func MatchCustomDirectHost(host string, rules []ClashCustomRule) bool {
	trimmed := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if trimmed == "" {
		return false
	}
	h := CanonicalHostFast(trimmed)
	for _, passAppend := range []bool{false, true} {
		for _, r := range rules {
			if !r.Enabled {
				continue
			}
			isAppend := NormalizeClashRulePosition(r.Position) == "append"
			if isAppend != passAppend {
				continue
			}
			matched := false
			switch r.Type {
			case "DOMAIN":
				rv := CanonicalHostFast(r.Value)
				matched = h == rv
			case "DOMAIN-SUFFIX":
				rv := CanonicalHostFast(r.Value)
				matched = h == rv || strings.HasSuffix(h, "."+rv)
			case "DOMAIN-KEYWORD":
				for _, kw := range ExpandKeywordForWire(r.Value) {
					if strings.Contains(h, kw) || (trimmed != h && strings.Contains(trimmed, kw)) {
						matched = true
						break
					}
				}
			}
			if matched {
				return r.Action == "direct"
			}
		}
	}
	return false
}

// MatchClashHostRule evaluates host against Prepend -> Subscription -> Append domain rules in order.
// Returns (action, isCustom, matched).
func MatchClashHostRule(host string, cfg ClashConfig) (string, bool, bool) {
	trimmed := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if trimmed == "" {
		return "", false, false
	}
	h := CanonicalHostFast(trimmed)
	matchCustomPass := func(wantAppend bool) (string, bool) {
		for _, r := range cfg.CustomRules {
			if !r.Enabled {
				continue
			}
			isAppend := NormalizeClashRulePosition(r.Position) == "append"
			if isAppend != wantAppend {
				continue
			}
			matched := false
			switch r.Type {
			case "DOMAIN":
				rv := CanonicalHostFast(r.Value)
				matched = h == rv
			case "DOMAIN-SUFFIX":
				rv := CanonicalHostFast(r.Value)
				matched = h == rv || strings.HasSuffix(h, "."+rv)
			case "DOMAIN-KEYWORD":
				for _, kw := range ExpandKeywordForWire(r.Value) {
					if strings.Contains(h, kw) || (trimmed != h && strings.Contains(trimmed, kw)) {
						matched = true
						break
					}
				}
			}
			if matched {
				return r.Action, true
			}
		}
		return "", false
	}

	if act, ok := matchCustomPass(false); ok {
		return act, true, true
	}
	for _, ch := range cfg.RuleChunks {
		for _, d := range ch.Domain {
			if h == CanonicalHostFast(d) {
				return ch.Action, false, true
			}
		}
		for _, sfx := range ch.Suffix {
			asfx := CanonicalHostFast(sfx)
			if h == asfx || strings.HasSuffix(h, "."+asfx) {
				return ch.Action, false, true
			}
		}
		for _, kw := range ch.Keyword {
			if kw == "" {
				continue
			}
			for _, wkw := range ExpandKeywordForWire(kw) {
				if strings.Contains(h, wkw) || (trimmed != h && strings.Contains(trimmed, wkw)) {
					return ch.Action, false, true
				}
			}
		}
	}
	if act, ok := matchCustomPass(true); ok {
		return act, true, true
	}
	return "", false, false
}

func isKnownClashRuleTypeToken(tok string) bool {
	switch strings.ToUpper(strings.TrimSpace(tok)) {
	case "DOMAIN-SUFFIX", "SUFFIX", "DOMAIN", "FULL", "HOST", "DOMAIN-KEYWORD", "KEYWORD", "IP-CIDR", "IP-CIDR6", "CIDR", "DST-PORT", "PORT", "PROCESS-NAME", "PROCESS":
		return true
	default:
		return false
	}
}

func tryNormalizePortSpec(s string) (string, bool) {
	v := strings.TrimSpace(s)
	if v == "" {
		return "", false
	}
	if p, err := strconv.Atoi(v); err == nil {
		if p >= 1 && p <= 65535 {
			return strconv.Itoa(p), true
		}
		return "", false
	}
	sepIdx := strings.IndexAny(v, "-:")
	if sepIdx <= 0 || sepIdx >= len(v)-1 {
		return "", false
	}
	lo, err1 := strconv.Atoi(strings.TrimSpace(v[:sepIdx]))
	hi, err2 := strconv.Atoi(strings.TrimSpace(v[sepIdx+1:]))
	if err1 != nil || err2 != nil || lo < 1 || hi > 65535 || lo > hi {
		return "", false
	}
	if lo == hi {
		return strconv.Itoa(lo), true
	}
	return fmt.Sprintf("%d-%d", lo, hi), true
}

func mapThirdPartyClashTarget(raw string) string {
	u := strings.ToUpper(strings.TrimSpace(raw))
	switch u {
	case "DIRECT", "直连", "直连放行", "放行":
		return "direct"
	case "REJECT", "REJECT-DROP", "拦截", "屏蔽", "拦截屏蔽":
		return "reject"
	default:
		return "proxy"
	}
}

func tryNormalizeIPv4OrCIDR(s string) (string, bool) {
	v := strings.TrimSpace(s)
	if !strings.Contains(v, "/") {
		ip := net.ParseIP(v)
		if ip != nil && ip.To4() != nil {
			return ip.To4().String() + "/32", true
		}
		return "", false
	}
	ip, ipNet, err := net.ParseCIDR(v)
	if err != nil || ip == nil || ip.To4() == nil || ipNet == nil {
		return "", false
	}
	return ipNet.String(), true
}

func normalizeHostnameToken(raw string) string {
	disp, _, ok := NormalizeIDNDomain(raw, false)
	if !ok {
		return ""
	}
	return disp
}
