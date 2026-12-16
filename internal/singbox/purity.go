package singbox

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// PurityAuditResult holds the ISP/ASN/Hosting purity and DNS consistency inspection result for a residential exit.
type PurityAuditResult struct {
	Success       bool   `json:"success"`
	ExitIP        string `json:"exit_ip,omitempty"`
	Country       string `json:"country,omitempty"`
	Colo          string `json:"colo,omitempty"`
	LatencyMs     int64  `json:"latency_ms,omitempty"`
	ASN           string `json:"asn,omitempty"`
	ISP           string `json:"isp,omitempty"`
	IPType        string `json:"ip_type,omitempty"`      // "isp", "cellular", "business", "hosting", "unknown"
	PurityGrade   string `json:"purity_grade,omitempty"` // "clean", "normal", "risk"
	DNSCountry    string `json:"dns_country,omitempty"`
	DNSConsistent *bool  `json:"dns_consistent,omitempty"`
	Summary       string `json:"summary,omitempty"`
	Error         string `json:"error,omitempty"`
}

var hostingKeywords = []string{
	"amazon", "aws", "digitalocean", "choopa", "vultr", "constant company",
	"linode", "akamai connected cloud", "hetzner", "ovh", "contabo", "leaseweb",
	"m247", "datacamp", "cdn77", "packethub", "cogent", "frantech", "buyvm",
	"racknerd", "cloudflare", "google cloud", "google llc", "microsoft corporation",
	"oracle", "alibaba", "aliyun", "tencent", "huawei cloud", "zenlayer",
	"gsl networks", "performive", "multacom", "psychz", "quadranet", "colocrossing",
	"hostroyale", "sharktech", "kamatera", "upcloud", "scaleway", "equinix",
	"datacenter", "data center", "hosting", "cloud", "vps", "dedicated", "server",
}

var residentialISPKeywords = []string{
	"comcast", "xfinity", "at&t", "att ", "verizon", "charter", "spectrum",
	"cox ", "t-mobile", "tmobile", "frontier", "centurylink", "qwest", "lumen",
	"optimum", "altice", "cablevision", "windstream", "mediacom", "astound",
	"rcn", "bell canada", "rogers", "telus", "shaw", "videotron",
	"bt ", "british telecommunications", "virgin media", "sky uk", "talktalk", "vodafone",
	"deutsche telekom", "telefonica", "orange", "free sas", "proxad", "bouygues",
	"swisscom", "kpn", "ziggo", "telenor", "telia",
	"ntt", "ocn", "kddi", "softbank", "sony network", "j:com", "jupiter",
	"korea telecom", "kt ", "sk broadband", "lg uplus",
	"chunghwa", "hinet", "taiwan mobile", "far eastrans",
	"hkt", "pccw", "hong kong broadband", "hkbn", "smartone", "csl",
	"singtel", "starhub", "m1 ", "myrepublic", "telstra", "optus", "tpg",
	"telecom", "broadband", "cable", "fiber", "fibre", "communications",
}

var mobileCarrierKeywords = []string{
	"t-mobile", "tmobile", "verizon wireless", "at&t mobility", "vodafone",
	"docomo", "rakuten mobile", "smartone", "csl", "ee limited", "three",
	"cellular", "wireless", "mobile", "mobility",
}

// ClassifyASNAndOrg evaluates ASN/ISP/Org metadata and returns (ipType, purityGrade, summaryLabel).
// ipType: "isp" | "cellular" | "business" | "hosting" | "unknown"
// purityGrade: "clean" | "normal" | "risk"
func ClassifyASNAndOrg(asn, isp, org, upstreamType string, apiHosting, apiProxy, apiMobile bool) (ipType, grade, summary string) {
	combined := strings.ToLower(strings.TrimSpace(asn + " " + isp + " " + org))
	uType := strings.ToLower(strings.TrimSpace(upstreamType))

	matchedHostingKw := false
	for _, kw := range hostingKeywords {
		if strings.Contains(combined, kw) {
			matchedHostingKw = true
			break
		}
	}
	matchedISPKw := false
	for _, kw := range residentialISPKeywords {
		if strings.Contains(combined, kw) {
			matchedISPKw = true
			break
		}
	}
	matchedMobileKw := false
	for _, kw := range mobileCarrierKeywords {
		if strings.Contains(combined, kw) {
			matchedMobileKw = true
			break
		}
	}

	switch {
	case apiHosting || uType == "hosting" || (matchedHostingKw && !matchedISPKw):
		if apiProxy {
			return "hosting", "risk", "机房托管 / 公开代理特征（高风控风险）"
		}
		return "hosting", "risk", "机房 / 云服务器 ASN（非原生家宽）"

	case apiMobile || matchedMobileKw:
		return "cellular", "clean", "原生移动蜂窝网络 ISP"

	case uType == "isp" || matchedISPKw:
		if apiProxy {
			return "isp", "normal", "住宅宽带运营商（含共享代理标记）"
		}
		return "isp", "clean", "原生住宅宽带 ISP"

	case uType == "business" || uType == "education" || uType == "government":
		if apiProxy {
			return "business", "risk", "企业网络（含公开代理标记）"
		}
		return "business", "normal", "商业 / 机构专线网络"

	case combined != "":
		if apiProxy {
			return "business", "risk", "检测到共享代理标记"
		}
		return "business", "normal", "常规商业宽带 ASN"

	default:
		return "unknown", "normal", "未能识别 ASN 运营商类型"
	}
}

func newLocalPortHTTPClient(localPort int, timeout time.Duration) (*http.Client, func(), error) {
	pURL, err := url.Parse("http://127.0.0.1:" + strconv.Itoa(localPort))
	if err != nil {
		return nil, nil, err
	}
	tr := &http.Transport{
		Proxy: http.ProxyURL(pURL),
		DialContext: (&net.Dialer{
			Timeout:   timeout,
			KeepAlive: 10 * time.Second,
		}).DialContext,
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		DisableKeepAlives:     false,
	}
	client := &http.Client{
		Transport: tr,
		Timeout:   timeout,
	}
	return client, tr.CloseIdleConnections, nil
}

// AuditResidentialPurity inspects a residential proxy exit over its running local sing-box port:
// 1. Measures exit IP, country, colo, and RTT via Cloudflare trace.
// 2. Resolves ASN, ISP/Org, and Hosting vs Residential ISP purity across resilient metadata sources.
// 3. Verifies remote DNS resolver country consistency to detect split-country DNS leaks.
func AuditResidentialPurity(ctx context.Context, localPort int, hasTransit bool) PurityAuditResult {
	base := ProbeLocalPort(ctx, localPort, hasTransit)
	if !base.Success || base.ExitIP == "" {
		errMsg := base.Error
		if errMsg == "" {
			errMsg = base.Hint
		}
		if errMsg == "" {
			errMsg = "节点不可达，无法完成纯净度体检"
		}
		return PurityAuditResult{
			Success:   false,
			LatencyMs: base.LatencyMs,
			Error:     errMsg,
		}
	}

	out := PurityAuditResult{
		Success:   true,
		ExitIP:    base.ExitIP,
		Country:   strings.ToUpper(strings.TrimSpace(base.Country)),
		Colo:      base.Colo,
		LatencyMs: base.LatencyMs,
	}

	client, cleanup, err := newLocalPortHTTPClient(localPort, 6*time.Second)
	if err != nil {
		out.IPType = "unknown"
		out.PurityGrade = "normal"
		out.Summary = "出口连通正常（元数据客户端初始化失败）"
		return out
	}
	defer cleanup()

	type metaInfo struct {
		asn       string
		isp       string
		org       string
		uType     string
		country   string
		isHosting bool
		isProxy   bool
		isMobile  bool
		ok        bool
	}
	metaCh := make(chan metaInfo, 1)
	dnsCh := make(chan string, 1)

	go func() {
		metaCh <- fetchExitIPMetadata(ctx, client, out.ExitIP)
	}()
	go func() {
		dnsCh <- fetchRemoteDNSResolverCountry(ctx, client)
	}()

	meta := <-metaCh
	dnsCC := strings.ToUpper(strings.TrimSpace(<-dnsCh))

	if out.Country == "" && meta.country != "" {
		out.Country = strings.ToUpper(strings.TrimSpace(meta.country))
	}
	out.ASN = meta.asn
	out.ISP = meta.isp
	if out.ISP == "" {
		out.ISP = meta.org
	}

	ipType, grade, summary := ClassifyASNAndOrg(
		meta.asn,
		meta.isp,
		meta.org,
		meta.uType,
		meta.isHosting,
		meta.isProxy,
		meta.isMobile,
	)
	out.IPType = ipType
	out.PurityGrade = grade

	if dnsCC != "" {
		out.DNSCountry = dnsCC
		consistent := out.Country == "" || strings.EqualFold(out.Country, dnsCC)
		out.DNSConsistent = &consistent
		if !consistent {
			summary += fmt.Sprintf("，DNS 出口偏移 (%s)", dnsCC)
			if out.PurityGrade == "clean" {
				out.PurityGrade = "normal"
			}
		} else {
			summary += fmt.Sprintf("，DNS 出口一致 (%s)", dnsCC)
		}
	}
	out.Summary = summary
	return out
}

type exitMetaResult = struct {
	asn       string
	isp       string
	org       string
	uType     string
	country   string
	isHosting bool
	isProxy   bool
	isMobile  bool
	ok        bool
}

func fetchExitIPMetadata(ctx context.Context, client *http.Client, exitIP string) (res exitMetaResult) {
	// Source 1: api.ipapi.is (HTTPS, provides explicit asn.type "isp"/"hosting"/"business" + datacenter/proxy flags)
	{
		rCtx, cancel := context.WithTimeout(ctx, 4500*time.Millisecond)
		req, err := http.NewRequestWithContext(rCtx, http.MethodGet, "https://api.ipapi.is/?q="+url.QueryEscape(exitIP), nil)
		if err == nil {
			req.Header.Set("Accept", "application/json")
			req.Header.Set("User-Agent", "curl/8.7.1")
			if resp, dErr := client.Do(req); dErr == nil {
				body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
				_ = resp.Body.Close()
				cancel()
				if resp.StatusCode == 200 {
					var parsed struct {
						IsDatacenter bool `json:"is_datacenter"`
						IsProxy      bool `json:"is_proxy"`
						IsVPN        bool `json:"is_vpn"`
						IsMobile     bool `json:"is_mobile"`
						Location     struct {
							CountryCode string `json:"country_code"`
						} `json:"location"`
						Company struct {
							Name string `json:"name"`
							Type string `json:"type"`
						} `json:"company"`
						ASN struct {
							ASN  int    `json:"asn"`
							Org  string `json:"org"`
							Type string `json:"type"`
						} `json:"asn"`
					}
					if json.Unmarshal(body, &parsed) == nil && (parsed.ASN.ASN > 0 || parsed.ASN.Org != "" || parsed.Company.Name != "") {
						if parsed.ASN.ASN > 0 {
							res.asn = fmt.Sprintf("AS%d", parsed.ASN.ASN)
						}
						res.isp = strings.TrimSpace(parsed.ASN.Org)
						res.org = strings.TrimSpace(parsed.Company.Name)
						res.uType = strings.TrimSpace(parsed.ASN.Type)
						if res.uType == "" {
							res.uType = strings.TrimSpace(parsed.Company.Type)
						}
						res.country = strings.TrimSpace(parsed.Location.CountryCode)
						res.isHosting = parsed.IsDatacenter || strings.EqualFold(res.uType, "hosting")
						res.isProxy = parsed.IsProxy || parsed.IsVPN
						res.isMobile = parsed.IsMobile
						res.ok = true
						return res
					}
				}
			} else {
				cancel()
			}
		} else {
			cancel()
		}
	}

	// Source 2: ip-api.com (exposes explicit hosting/mobile/proxy booleans and AS string)
	{
		rCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
		u := "http://ip-api.com/json/" + url.PathEscape(exitIP) + "?fields=status,countryCode,isp,org,as,mobile,proxy,hosting"
		req, err := http.NewRequestWithContext(rCtx, http.MethodGet, u, nil)
		if err == nil {
			req.Header.Set("User-Agent", "curl/8.7.1")
			if resp, dErr := client.Do(req); dErr == nil {
				body, _ := io.ReadAll(io.LimitReader(resp.Body, 32*1024))
				_ = resp.Body.Close()
				cancel()
				if resp.StatusCode == 200 {
					var parsed struct {
						Status      string `json:"status"`
						CountryCode string `json:"countryCode"`
						ISP         string `json:"isp"`
						Org         string `json:"org"`
						AS          string `json:"as"`
						Mobile      bool   `json:"mobile"`
						Proxy       bool   `json:"proxy"`
						Hosting     bool   `json:"hosting"`
					}
					if json.Unmarshal(body, &parsed) == nil && strings.EqualFold(parsed.Status, "success") {
						asFields := strings.Fields(parsed.AS)
						if len(asFields) > 0 && strings.HasPrefix(strings.ToUpper(asFields[0]), "AS") {
							res.asn = strings.ToUpper(asFields[0])
						}
						res.isp = strings.TrimSpace(parsed.ISP)
						res.org = strings.TrimSpace(parsed.Org)
						res.country = strings.TrimSpace(parsed.CountryCode)
						res.isHosting = parsed.Hosting
						res.isProxy = parsed.Proxy
						res.isMobile = parsed.Mobile
						res.ok = true
						return res
					}
				}
			} else {
				cancel()
			}
		} else {
			cancel()
		}
	}

	// Source 3: ipwho.is (HTTPS fallback)
	{
		rCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(rCtx, http.MethodGet, "https://ipwho.is/"+url.PathEscape(exitIP), nil)
		if err == nil {
			req.Header.Set("User-Agent", "curl/8.7.1")
			if resp, dErr := client.Do(req); dErr == nil {
				body, _ := io.ReadAll(io.LimitReader(resp.Body, 32*1024))
				_ = resp.Body.Close()
				if resp.StatusCode == 200 {
					var parsed struct {
						Success     bool   `json:"success"`
						CountryCode string `json:"country_code"`
						Connection  struct {
							ASN int    `json:"asn"`
							Org string `json:"org"`
							ISP string `json:"isp"`
						} `json:"connection"`
					}
					if json.Unmarshal(body, &parsed) == nil && parsed.Success {
						if parsed.Connection.ASN > 0 {
							res.asn = fmt.Sprintf("AS%d", parsed.Connection.ASN)
						}
						res.isp = strings.TrimSpace(parsed.Connection.ISP)
						res.org = strings.TrimSpace(parsed.Connection.Org)
						res.country = strings.TrimSpace(parsed.CountryCode)
						res.ok = true
					}
				}
			}
		}
	}
	return res
}

// fetchRemoteDNSResolverCountry forces a fresh wildcard hostname lookup through the residential proxy
// (`<nonce>.edns.ip-api.com`) to determine which country the residential proxy's recursive DNS resolver egresses in.
func fetchRemoteDNSResolverCountry(ctx context.Context, client *http.Client) string {
	var nonceBytes [6]byte
	_, _ = rand.Read(nonceBytes[:])
	nonce := hex.EncodeToString(nonceBytes[:])
	rCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(rCtx, http.MethodGet, "http://"+nonce+".edns.ip-api.com/json", nil)
	if err != nil {
		return ""
	}
	req.Header.Set("User-Agent", "curl/8.7.1")
	resp, err := client.Do(req)
	if err != nil {
		return ""
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 16*1024))
	_ = resp.Body.Close()
	if resp.StatusCode != 200 {
		return ""
	}
	var parsed struct {
		DNS struct {
			IP  string `json:"ip"`
			Geo string `json:"geo"`
		} `json:"dns"`
	}
	if json.Unmarshal(body, &parsed) != nil || parsed.DNS.Geo == "" {
		return ""
	}
	return countryNameToISO2(parsed.DNS.Geo)
}

func countryNameToISO2(geoText string) string {
	head := geoText
	if idx := strings.Index(head, " - "); idx >= 0 {
		head = head[:idx]
	}
	clean := strings.ToLower(strings.TrimSpace(head))
	if len(clean) == 2 {
		return strings.ToUpper(clean)
	}
	byName := map[string]string{
		"united states":        "US",
		"united states of america": "US",
		"usa":                  "US",
		"japan":                "JP",
		"singapore":            "SG",
		"hong kong":            "HK",
		"taiwan":               "TW",
		"united kingdom":       "GB",
		"great britain":        "GB",
		"germany":              "DE",
		"france":               "FR",
		"netherlands":          "NL",
		"the netherlands":      "NL",
		"canada":               "CA",
		"australia":            "AU",
		"south korea":          "KR",
		"republic of korea":    "KR",
		"korea":                "KR",
		"china":                "CN",
		"india":                "IN",
		"malaysia":             "MY",
		"thailand":             "TH",
		"vietnam":              "VN",
		"philippines":          "PH",
		"indonesia":            "ID",
		"brazil":               "BR",
		"switzerland":          "CH",
		"sweden":               "SE",
		"italy":                "IT",
		"spain":                "ES",
		"ireland":              "IE",
		"poland":               "PL",
		"finland":              "FI",
		"turkey":               "TR",
		"türkiye":              "TR",
		"united arab emirates": "AE",
		"mexico":               "MX",
		"new zealand":          "NZ",
		"russia":               "RU",
		"russian federation":   "RU",
	}
	if cc, ok := byName[clean]; ok {
		return cc
	}
	return ""
}
