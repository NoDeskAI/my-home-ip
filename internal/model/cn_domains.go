package model

import (
	"strings"
)

// DefaultCNDomainSuffixes holds the default Mainland China domain suffixes used as bottom fallback
// in Clash "rule" mode (after Prepend, Subscription, and Append rules).
var DefaultCNDomainSuffixes = []string{
	"cn",
	"xn--fiqs8s",
	"xn--55qx5d",
	"xn--io0a7i",
	// Tencent / WeChat
	"qq.com",
	"weixin.qq.com",
	"wechat.com",
	"servicewechat.com",
	"tenpay.com",
	"gtimg.cn",
	"gtimg.com",
	"qpic.cn",
	"qlogo.cn",
	"myapp.com",
	"tencent.com",
	"tencent-cloud.net",
	"tencentcloudapi.com",
	"myqcloud.com",
	"idqqimg.com",
	"qqmail.com",
	"wework.qq.com",
	"work.weixin.qq.com",
	// ByteDance / Douyin / Feishu / Volcengine
	"feishu.cn",
	"feishucdn.com",
	"feishuoffice.com",
	"larkoffice.com",
	"larksuite.com",
	"bytedance.com",
	"byteimg.com",
	"bytescm.com",
	"bytetos.com",
	"byted-static.com",
	"bytednsdoc.com",
	"bytegoofy.com",
	"bytegecko.com",
	"bytesfield.com",
	"byteacctimg.com",
	"byteeffecttos.com",
	"bdurl.net",
	"pstatp.com",
	"snssdk.com",
	"amemv.com",
	"zijieapi.com",
	"zjcdn.com",
	"douyin.com",
	"douyinpic.com",
	"douyinvod.com",
	"douyincdn.com",
	"douyinliving.com",
	"douyinstatic.com",
	"doubao.com",
	"ixigua.com",
	"ixiguavideo.com",
	"toutiao.com",
	"toutiaovod.com",
	"toutiaocdn.com",
	"toutiaopage.com",
	"huoshan.com",
	"huoshanzhibo.com",
	"volces.com",
	"volcengine.com",
	"volccdn.com",
	"ibytedtos.com",
	// Alibaba / Taobao / Aliyun
	"taobao.com",
	"tmall.com",
	"tbcdn.cn",
	"alicdn.com",
	"aliyun.com",
	"aliyuncs.com",
	"alipay.com",
	"alipayobjects.com",
	"1688.com",
	"dingtalk.com",
	"amap.com",
	"autonavi.com",
	"youku.com",
	"ele.me",
	"mmstat.com",
	// Baidu
	"baidu.com",
	"bdstatic.com",
	"bdimg.com",
	"baidupcs.com",
	"bcebos.com",
	// JD
	"jd.com",
	"360buyimg.com",
	"jdcloud.com",
	"jcloudcs.com",
	// Bilibili / NetEase / Xiaomi / Huawei / Meituan / PDD / XHS / Zhihu / Weibo
	"bilibili.com",
	"bilivideo.com",
	"bilivideo.cn",
	"hdslb.com",
	"biliimg.com",
	"163.com",
	"126.com",
	"126.net",
	"127.net",
	"netease.com",
	"xiaomi.com",
	"mi.com",
	"miui.com",
	"huawei.com",
	"vmall.com",
	"dbankcdn.com",
	"hicloud.com",
	"meituan.com",
	"meituan.net",
	"dianping.com",
	"sankuai.com",
	"pinduoduo.com",
	"yangkeduo.com",
	"xiaohongshu.com",
	"xhscdn.com",
	"zhihu.com",
	"zhimg.com",
	"weibo.com",
	"sina.com",
	"sinaimg.cn",
	"kuaishou.com",
	"kwaicdn.com",
	"kwai.net",
	"gifshow.com",
	"chenzhongtech.com",
	"yximgs.com",
	"ctrip.com",
	"iqiyi.com",
	"qiyi.com",
	"iqiyipic.com",
	"mgtv.com",
	"hunantv.com",
	"ykimg.com",
	"cibntv.net",
	"sohu.com",
	"douban.com",
	"csdn.net",
	"jianshu.com",
	"juejin.cn",
	"gitee.com",
	"oschina.net",
	"npmjs.taobao.org",
	"npmmirror.com",
	"tuna.tsinghua.edu.cn",
	"ustc.edu.cn",
	// Domestic banks, telecom, Apple CN CDNs, Microsoft CN
	"12306.cn",
	"icbc.com.cn",
	"cmbchina.com",
	"boc.cn",
	"ccb.com",
	"abchina.com",
	"10086.cn",
	"10010.com",
	"189.cn",
	"cdn-apple.com",
	"mzstatic.com",
	"icloud-content.com",
	"aaplimg.com",
	"akadns.net",
	"chinacache.net",
	"cdnetworks.com",
	"azure.cn",
	"21vbluecloud.com",
	// Domestic IP check & common CN apps/CDNs
	"ipip.net",
	"yunduns.com",
	"cip.cc",
	"ip138.com",
	"ip.cn",
	"speedtest.cn",
	"biligame.com",
	"biliapi.net",
	"biliapi.com",
	"mihoyo.com",
	"miyoushe.com",
	"bhsr.com",
	"anticheatexpert.com",
	"igamecj.com",
	"gameley.com",
	"wegame.com.cn",
	"hypergryph.com",
	"hg-cdn.com",
	"papegames.com",
	"kurogames.com",
	"wmupd.com",
	"wanmei.com",
	"steam.clngaa.com",
	"dl.steam.clngaa.com",
	"st.dl.eccdnx.com",
	"st.dl.bscstorage.net",
	"pphimalayanrt.com",
	"steamcontent.tnkjmec.com",
	"tnkjmec.com",
	"steamchina.com",
	"wmsjsteam.com",
	"steampowered.com.8686c.com",
	"steamstatic.com.8686c.com",
	"alibaba.cdn.steampipe.steamcontent.com",
	"steamserver.net",
	"steamconnecttest.com",
	"cainiao.com",
	"tbcache.com",
	"wechatpay.cn",
	"deepseek.com",
	"moonshot.cn",
	"taptap.cn",
	"quark.cn",
	"uc.cn",
	"wps.cn",
	"kingsoft.com",
	"alipan.com",
	"aliyundrive.com",
	"gaode.com",
	"didiglobal.com",
	"ximalaya.com",
	"kugou.com",
	"115.com",
	"yuque.com",
}

// BuiltInDirectServiceDomains lists latency-, port-, and anti-cheat/WAF-sensitive game session & launcher domains
// (Steam CM login/heartbeat servers on ports 27015-27030, Steam connectivity probes, and Escape from Tarkov /
// Battlestate Games login & raid backends that strictly blacklist public airport proxy IPs and require native
// direct sockets so per-process WFP game accelerators such as NetEase UU can intercept and accelerate them).
var BuiltInDirectServiceDomains = []string{
	"steamserver.net",
	"steamconnecttest.com",
	"escapefromtarkov.com",
	"tarkov.com",
	"battlestategames.com",
}

// ActiveBuiltInDirectServiceDomains returns BuiltInDirectServiceDomains excluding any domain explicitly
// claimed by an enabled Residential Series or an enabled non-direct user ClashCustomRule.
func ActiveBuiltInDirectServiceDomains(cfg AppConfig) []string {
	var domGroups []DomainRuleGroup
	if cfg.Enabled {
		domGroups = EffectiveDomainRules(cfg)
	}
	out := make([]string, 0, len(BuiltInDirectServiceDomains))
	for _, rawDom := range BuiltInDirectServiceDomains {
		if len(domGroups) > 0 {
			if matched, _ := MatchDomain(rawDom, domGroups); matched {
				continue
			}
		}
		if IsDomainOverriddenByCustomNonDirect(rawDom, cfg.Clash.CustomRules) {
			continue
		}
		out = append(out, rawDom)
	}
	return out
}

// IsDomainOverriddenByCustomNonDirect reports whether any enabled non-direct ClashCustomRule matches rawDom.
func IsDomainOverriddenByCustomNonDirect(rawDom string, customRules []ClashCustomRule) bool {
	if len(customRules) == 0 {
		return false
	}
	item := CanonicalHostFast(rawDom)
	for _, cr := range customRules {
		if !cr.Enabled || cr.Action == "direct" {
			continue
		}
		switch cr.Type {
		case "DOMAIN":
			if item == CanonicalHostFast(cr.Value) {
				return true
			}
		case "DOMAIN-SUFFIX":
			cv := CanonicalHostFast(cr.Value)
			if item == cv || strings.HasSuffix(item, "."+cv) {
				return true
			}
		case "DOMAIN-KEYWORD":
			for _, kw := range ExpandKeywordForWire(cr.Value) {
				if strings.Contains(item, kw) {
					return true
				}
			}
		}
	}
	return false
}

// EffectiveCNDomains returns the user's customized CN domain suffix list if modified,
// or a copy of DefaultCNDomainSuffixes otherwise.
func EffectiveCNDomains(cfg ClashConfig) []string {
	if cfg.CNDomainsCustomized {
		if cfg.CNDomains == nil {
			return []string{}
		}
		return append([]string(nil), cfg.CNDomains...)
	}
	return append([]string(nil), DefaultCNDomainSuffixes...)
}

// MatchDomainSuffixList checks whether host matches any domain suffix in suffixes (supporting both Unicode IDNs and Punycode).
func MatchDomainSuffixList(host string, suffixes []string) bool {
	trimmed := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if trimmed == "" {
		return false
	}
	h := CanonicalHostFast(trimmed)
	for _, rawSuf := range suffixes {
		suf := CanonicalHostFast(rawSuf)
		if h == suf || strings.HasSuffix(h, "."+suf) {
			return true
		}
	}
	return false
}

// MatchCNDomain checks whether host matches the Mainland China fallback: either any suffix in cnSuffixes
// or (when CN fallback is non-empty) any domain containing Chinese Hanzi characters.
func MatchCNDomain(host string, cnSuffixes []string) bool {
	if MatchDomainSuffixList(host, cnSuffixes) {
		return true
	}
	if len(cnSuffixes) > 0 && ContainsChineseHanzi(host) {
		return true
	}
	return false
}

// NormalizeCNDomainText parses newline- or comma-separated domain suffixes (including TLD suffixes like "cn", "中国", or IDNs like "新华网.com"),
// ignoring comments (# or //) and deduplicating while preserving order.
func NormalizeCNDomainText(raw string) []string {
	seen := map[string]bool{}
	var out []string
	for _, line := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == '\n' || r == '\r' || r == ',' || r == '，' || r == ';' || r == '；'
	}) {
		s := strings.TrimSpace(line)
		if s == "" || strings.HasPrefix(s, "#") || strings.HasPrefix(s, "//") {
			continue
		}
		if idx := strings.Index(s, "#"); idx >= 0 {
			s = strings.TrimSpace(s[:idx])
		}
		if idx := strings.Index(s, " //"); idx >= 0 {
			s = strings.TrimSpace(s[:idx])
		}
		if s == "" {
			continue
		}
		lower := strings.ToLower(s)
		for _, pfx := range []string{"suffix:", "domain-suffix:", "domain:", "full:"} {
			if strings.HasPrefix(lower, pfx) {
				s = strings.TrimSpace(s[len(pfx):])
				break
			}
		}
		disp, ascii, ok := NormalizeIDNDomain(s, true)
		if !ok || len(ascii) < 2 || seen[ascii] {
			continue
		}
		seen[ascii] = true
		out = append(out, disp)
	}
	if out == nil {
		return []string{}
	}
	return out
}
