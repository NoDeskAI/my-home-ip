import { type ReactNode, useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Activity,
  AppWindow,
  ArrowDown,
  ArrowRight,
  ArrowUp,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Compass,
  Copy,
  Download,
  ExternalLink,
  FolderOpen,
  Gauge,
  Globe,
  Layers,
  ListFilter,
  Loader2,
  Moon,
  Pencil,
  Plus,
  RefreshCw,
  Search,
  Server,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Sun,
  Trash2,
  X,
  Zap,
} from "lucide-react";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { NotifyViewport, type NotifyItem, type NotifyVariant } from "@/components/ui/notify";
import { GlobalTooltipLayer } from "@/components/ui/tooltip";
import {
  Dialog,
  DialogContent,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { coloCodeToZhCity } from "@/colo";
import {
  SERIES_PRESETS,
  analyzeSeriesApps,
  findMissingPresetDomains,
  findOwnerSeriesForApp,
  findSeriesConflict,
  matchPresetApps,
  normalizeAppPathKey,
  parseDomainInput,
  resolveSeriesPreset,
  type SeriesPreset,
} from "@/presets";
import {
  createPollCoordinator,
  isActiveUpdatePipelinePhase,
  mergeMonotonicUpdateStatus,
  startSerialPollLoop,
} from "@/polling";
import type {
  ActiveConnectionItem,
  ClashCustomRule,
  ClashMode,
  ClashRuleAction,
  ClashRuleItem,
  ClashRulePosition,
  ClashRulesResponse,
  ClashRuleType,
  ClashSubscription,
  DirectDNSMode,
  EngineCore,
  HealthWarning,
  InstalledApp,
  MonitorResponse,
  ResidentialProxy,
  RouteSimulateResponse,
  Series,
  SeriesApp,
  SeriesFailMode,
  SpeedPoint,
  StatusResponse,
  TransitMode,
  UpdateStatus,
} from "@/types";

declare global {
  interface Window {
    __MYHOMEIP_TOKEN__?: string;
    __MYHOMEIP_WIN_SHELL__?: boolean;
    __onWinMaximized?: (maximized: boolean) => void;
    __onPickedApp?: (path: string, name: string) => void;
    __onPrivilegeResult?: (ok: boolean, msg: string, newToken?: string) => void;
    chrome?: {
      webview?: {
        postMessage: (msg: string) => void;
      };
    };
    webkit?: {
      messageHandlers?: {
        nativeBridge?: {
          postMessage: (msg: unknown) => void;
        };
      };
    };
  }
}

type NavSection = "clash" | "rules" | "series" | "nodes" | "monitor" | "settings";
type MergedRuleFilter = "all" | "custom" | "DIRECT" | "PROXY" | "REJECT";
type RuleEditorTab = "visual" | "yaml" | "cn";
type MonitorCategory = "all" | "residential" | "proxy" | "direct";
type MonitorFilter = "all" | "domain" | "app" | "tun";
type MonitorTab = "live" | "history";
type LiveSortBy = "speed" | "traffic" | "recent";
type ChartScope = "all" | "residential" | "proxy" | "direct";
type ClashRegion = string;

const CLASH_RULE_TYPES: ClashRuleType[] = [
  "DOMAIN-SUFFIX",
  "DOMAIN",
  "DOMAIN-KEYWORD",
  "IP-CIDR",
  "DST-PORT",
  "PROCESS-NAME",
];

interface RegionSpec {
  key: string;
  label: string;
  keywords: string[];
  codes: string[];
}

const REGION_SPECS: RegionSpec[] = [
  { key: "hk", label: "香港", keywords: ["香港", "🇭🇰", "HONG KONG", "HONGKONG"], codes: ["HK", "HKG"] },
  { key: "tw", label: "台湾", keywords: ["台湾", "台灣", "台北", "新北", "彰化", "高雄", "🇹🇼", "TAIWAN", "TAIPEI"], codes: ["TW", "TWN", "TPE"] },
  { key: "mo", label: "澳门", keywords: ["澳门", "澳門", "🇲🇴", "MACAU", "MACAO"], codes: ["MO", "MAC"] },
  { key: "sg", label: "新加坡", keywords: ["新加坡", "狮城", "🇸🇬", "SINGAPORE"], codes: ["SG", "SGP", "SIN"] },
  { key: "jp", label: "日本", keywords: ["日本", "东京", "大阪", "名古屋", "埼玉", "🇯🇵", "TOKYO", "OSAKA", "JAPAN"], codes: ["JP", "JPN", "TYO", "NRT", "KIX", "OSA"] },
  { key: "kr", label: "韩国", keywords: ["韩国", "韓國", "首尔", "春川", "釜山", "🇰🇷", "KOREA", "SEOUL"], codes: ["KR", "KOR", "ICN", "SEL"] },
  {
    key: "us",
    label: "美国",
    keywords: ["美国", "美國", "洛杉矶", "圣何塞", "硅谷", "西雅图", "芝加哥", "纽约", "达拉斯", "弗吉尼亚", "凤凰城", "波特兰", "亚特兰大", "迈阿密", "🇺🇸", "LOS ANGELES", "SAN JOSE", "SEATTLE", "SILICON VALLEY"],
    codes: ["US", "USA", "LAX", "SJC", "SEA", "ORD", "EWR", "JFK", "NYC", "DFW", "IAD", "MIA", "PHX", "PDX", "ATL"],
  },
  { key: "gb", label: "英国", keywords: ["英国", "英國", "伦敦", "曼彻斯特", "🇬🇧", "LONDON", "BRITAIN", "ENGLAND"], codes: ["UK", "GB", "GBR", "LON", "LHR"] },
  { key: "de", label: "德国", keywords: ["德国", "德國", "法兰克福", "慕尼黑", "柏林", "🇩🇪", "GERMANY", "FRANKFURT"], codes: ["DE", "DEU", "FRA", "MUC", "BER"] },
  { key: "fr", label: "法国", keywords: ["法国", "法國", "巴黎", "马赛", "🇫🇷", "FRANCE", "PARIS"], codes: ["FR", "CDG", "PAR"] },
  { key: "nl", label: "荷兰", keywords: ["荷兰", "荷蘭", "阿姆斯特丹", "🇳🇱", "NETHERLANDS", "AMSTERDAM"], codes: ["NL", "NLD", "AMS"] },
  { key: "ca", label: "加拿大", keywords: ["加拿大", "多伦多", "温哥华", "蒙特利尔", "🇨🇦", "CANADA", "TORONTO", "VANCOUVER"], codes: ["CA", "CAN", "YYZ", "YVR", "YUL"] },
  { key: "au", label: "澳大利亚", keywords: ["澳大利亚", "澳洲", "悉尼", "墨尔本", "🇦🇺", "AUSTRALIA", "SYDNEY", "MELBOURNE"], codes: ["AU", "AUS", "SYD", "MEL"] },
  { key: "ru", label: "俄罗斯", keywords: ["俄罗斯", "俄羅斯", "莫斯科", "伯力", "圣彼得堡", "🇷🇺", "RUSSIA", "MOSCOW"], codes: ["RU", "RUS", "MOW", "SVO"] },
  { key: "in", label: "印度", keywords: ["印度", "孟买", "新德里", "🇮🇳", "INDIA", "MUMBAI"], codes: ["IN", "IND", "BOM", "DEL"] },
  { key: "tr", label: "土耳其", keywords: ["土耳其", "伊斯坦布尔", "🇹🇷", "TURKEY", "ISTANBUL"], codes: ["TR", "TUR", "IST"] },
  { key: "my", label: "马来西亚", keywords: ["马来西亚", "馬來西亞", "大马", "吉隆坡", "🇲🇾", "MALAYSIA"], codes: ["MY", "MYS", "KUL"] },
  { key: "th", label: "泰国", keywords: ["泰国", "泰國", "曼谷", "🇹🇭", "THAILAND", "BANGKOK"], codes: ["TH", "THA", "BKK"] },
  { key: "vn", label: "越南", keywords: ["越南", "胡志明", "河内", "🇻🇳", "VIETNAM"], codes: ["VN", "VNM", "SGN", "HAN"] },
  { key: "ph", label: "菲律宾", keywords: ["菲律宾", "菲律賓", "马尼拉", "🇵🇭", "PHILIPPINES", "MANILA"], codes: ["PH", "PHL", "MNL"] },
  { key: "id", label: "印尼", keywords: ["印尼", "印度尼西亚", "雅加达", "🇮🇩", "INDONESIA", "JAKARTA"], codes: ["ID", "IDN", "CGK"] },
  { key: "ae", label: "阿联酋", keywords: ["阿联酋", "迪拜", "阿布扎比", "🇦🇪", "DUBAI", "UAE"], codes: ["AE", "ARE", "DXB"] },
  { key: "br", label: "巴西", keywords: ["巴西", "圣保罗", "🇧🇷", "BRAZIL"], codes: ["BR", "BRA", "GRU"] },
  { key: "ar", label: "阿根廷", keywords: ["阿根廷", "布宜诺斯艾利斯", "🇦🇷", "ARGENTINA"], codes: ["AR", "ARG", "EZE"] },
  { key: "ch", label: "瑞士", keywords: ["瑞士", "苏黎世", "🇨🇭", "SWITZERLAND", "ZURICH"], codes: ["CH", "CHE", "ZRH"] },
  { key: "se", label: "瑞典", keywords: ["瑞典", "斯德哥尔摩", "🇸🇪", "SWEDEN"], codes: ["SE", "SWE", "ARN"] },
  { key: "it", label: "意大利", keywords: ["意大利", "米兰", "罗马", "🇮🇹", "ITALY", "MILAN"], codes: ["IT", "ITA", "MXP"] },
  { key: "es", label: "西班牙", keywords: ["西班牙", "马德里", "🇪🇸", "SPAIN", "MADRID"], codes: ["ES", "ESP", "MAD"] },
  { key: "ie", label: "爱尔兰", keywords: ["爱尔兰", "都柏林", "🇮🇪", "IRELAND", "DUBLIN"], codes: ["IE", "IRL", "DUB"] },
  { key: "pl", label: "波兰", keywords: ["波兰", "华沙", "🇵🇱", "POLAND"], codes: ["PL", "POL", "WAW"] },
  { key: "fi", label: "芬兰", keywords: ["芬兰", "赫尔辛基", "🇫🇮", "FINLAND"], codes: ["FI", "FIN", "HEL"] },
  { key: "nz", label: "新西兰", keywords: ["新西兰", "奥克兰", "🇳🇿", "NEW ZEALAND"], codes: ["NZ", "NZL", "AKL"] },
  { key: "za", label: "南非", keywords: ["南非", "约翰内斯堡", "🇿🇦", "SOUTH AFRICA"], codes: ["ZA", "ZAF", "JNB"] },
  { key: "mx", label: "墨西哥", keywords: ["墨西哥", "🇲🇽", "MEXICO"], codes: ["MX", "MEX"] },
];

const REGION_DISPLAY_NAMES =
  typeof Intl !== "undefined" && typeof Intl.DisplayNames !== "undefined"
    ? new Intl.DisplayNames(["zh-Hans"], { type: "region" })
    : null;

function extractFlagISOCode(text: string): string | null {
  const cps = Array.from(text);
  for (let i = 0; i < cps.length - 1; i++) {
    const a = cps[i].codePointAt(0) || 0;
    const b = cps[i + 1].codePointAt(0) || 0;
    if (a >= 0x1f1e6 && a <= 0x1f1ff && b >= 0x1f1e6 && b <= 0x1f1ff) {
      return String.fromCharCode(a - 0x1f1e6 + 65, b - 0x1f1e6 + 65);
    }
  }
  return null;
}

function countryCodeToFlag(code?: string): string | null {
  let c = (code || "").trim().toUpperCase();
  if (c === "UK") c = "GB";
  if (!/^[A-Z]{2}$/.test(c)) return null;
  return String.fromCodePoint(
    0x1f1e6 + c.charCodeAt(0) - 65,
    0x1f1e6 + c.charCodeAt(1) - 65
  );
}

function countryCodeToZhName(code?: string): string {
  let c = (code || "").trim().toUpperCase();
  if (c === "UK") c = "GB";
  if (!/^[A-Z]{2}$/.test(c)) return c;
  const spec = REGION_SPECS.find((s) => s.key === c.toLowerCase());
  if (spec) return spec.label;
  const zh = REGION_DISPLAY_NAMES?.of(c)?.replace(/特别行政区$/, "");
  return zh && zh !== c ? zh : c;
}

function detectNodeRegionInfo(name: string): { key: string; label: string } {
  const u = name.toUpperCase();
  // 1. Check explicit Chinese names, city names, and non-CN flag emojis first (handles cases like "🇨🇳台湾高速01")
  for (const spec of REGION_SPECS) {
    if (spec.keywords.some((kw) => u.includes(kw))) {
      return { key: spec.key, label: spec.label };
    }
  }
  // 2. Check standalone ASCII country / airport IATA codes on non-letter boundaries
  const tokens = u.split(/[^A-Z]+/).filter(Boolean);
  if (tokens.length > 0) {
    for (const spec of REGION_SPECS) {
      if (spec.codes.some((code) => tokens.includes(code))) {
        return { key: spec.key, label: spec.label };
      }
    }
  }
  // 3. Fallback to any Unicode flag emoji via Intl.DisplayNames (covers all 200+ ISO countries automatically)
  const iso = extractFlagISOCode(name);
  if (iso) {
    const key = iso.toLowerCase();
    const found = REGION_SPECS.find((s) => s.key === key);
    if (found) {
      return { key: found.key, label: found.label };
    }
    const zhLabel = REGION_DISPLAY_NAMES?.of(iso)?.replace(/特别行政区$/, "");
    if (zhLabel && zhLabel !== iso) {
      return { key, label: zhLabel };
    }
  }
  return { key: "other", label: "其他" };
}

function getToken(): string {
  if (window.__MYHOMEIP_TOKEN__) return window.__MYHOMEIP_TOKEN__;
  const q = new URLSearchParams(window.location.search).get("token");
  if (q) {
    sessionStorage.setItem("myhomeip_token", q);
    return q;
  }
  return sessionStorage.getItem("myhomeip_token") || "";
}

async function api<T = unknown>(path: string, method = "GET", body?: unknown): Promise<T> {
  const headers: Record<string, string> = {
    "X-MyHomeIP-Token": getToken(),
  };
  const opts: RequestInit = {
    method,
    headers,
    cache: "no-store",
  };
  if (body !== undefined) {
    headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(body);
  }
  const res = await fetch(path, opts);
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error((data as { error?: string }).error || `请求失败 (${res.status})`);
  }
  return data as T;
}

function effectiveTransitMode(p: ResidentialProxy): TransitMode {
  if (p.transit_mode === "auto") return "auto";
  if (p.transit_mode === "direct") return "direct";
  if (p.transit_mode === "custom" && p.transit_uri) return "custom";
  if (!p.transit_mode && p.transit_uri) return "custom";
  return "clash";
}

function transitLabel(uri?: string): string {
  if (!uri) return "";
  const idx = uri.indexOf("#");
  if (idx >= 0 && idx < uri.length - 1) {
    try {
      return decodeURIComponent(uri.slice(idx + 1));
    } catch {
      return uri.slice(idx + 1);
    }
  }
  return "独立前置";
}

function formatCountryAndColoText(country?: string, colo?: string): string {
  const zhCountry = countryCodeToZhName(country);
  const rawColo = (colo || "").trim().toUpperCase();
  if (!zhCountry && !rawColo) return "";
  if (!rawColo) return zhCountry;
  const zhCity = coloCodeToZhCity(rawColo);
  if (!zhCountry) {
    return zhCity ? `${zhCity} (${rawColo})` : rawColo;
  }
  if (!zhCity) {
    return `${zhCountry} / ${rawColo}`;
  }
  if (zhCity === zhCountry) {
    return `${zhCountry} (${rawColo})`;
  }
  return `${zhCountry} / ${zhCity} (${rawColo})`;
}

function proxyOptionLabel(p: ResidentialProxy): string {
  const flag = countryCodeToFlag(p.last_country);
  const locText = formatCountryAndColoText(p.last_country, p.last_colo);
  if (!p.last_exit_ip) {
    return flag ? `${flag} ${p.name}` : p.name;
  }
  const ipAlreadyInName = p.name.includes(p.last_exit_ip);
  const detail = ipAlreadyInName
    ? locText || p.last_exit_ip
    : locText
      ? `${locText}, ${p.last_exit_ip}`
      : p.last_exit_ip;
  return flag ? `${flag} ${p.name} (${detail})` : `${p.name} (${detail})`;
}

function rulePlaceholder(t: ClashRuleType): string {
  switch (t) {
    case "DOMAIN-SUFFIX":
      return "example.com";
    case "DOMAIN":
      return "sub.example.com";
    case "DOMAIN-KEYWORD":
      return "google";
    case "IP-CIDR":
      return "192.168.1.0/24";
    case "DST-PORT":
      return "8080";
    case "PROCESS-NAME":
      return "curl";
  }
}

function serializeCustomRulesToText(rules: ClashCustomRule[]): string {
  if (rules.length === 0) return "";
  const prependRules = rules.filter((r) => (r.position || "prepend") !== "append");
  const appendRules = rules.filter((r) => r.position === "append");
  const formatLine = (r: ClashCustomRule) => {
    const act = r.action.toUpperCase();
    const note = r.note ? ` # ${r.note}` : "";
    const body = `- ${r.type},${r.value},${act}${note}`;
    return r.enabled ? `  ${body}` : `  // ${body}`;
  };
  const sections: string[] = [
    ["prepend-rules:", ...prependRules.map(formatLine)].join("\n"),
  ];
  if (appendRules.length > 0) {
    sections.push(["append-rules:", ...appendRules.map(formatLine)].join("\n"));
  }
  return sections.join("\n\n");
}

function protocolBadgeLabel(proto: string): string {
  const p = (proto || "").toLowerCase();
  if (p === "hysteria2") return "HY2";
  if (p === "shadowsocks") return "SS";
  return p.toUpperCase();
}

function modeLabel(mode: ClashMode): string {
  if (mode === "global") return "全局";
  if (mode === "direct") return "直连";
  return "规则";
}

function AppIconBadge({ path, size = "sm" }: { path?: string; size?: "sm" | "xs" }) {
  const [failed, setFailed] = useState(false);
  useEffect(() => {
    setFailed(false);
  }, [path]);
  const dim = size === "xs" ? "h-4 w-4" : "h-5 w-5";
  if (!path || failed) {
    return (
      <span className={`inline-flex ${dim} shrink-0 items-center justify-center rounded bg-muted text-muted-foreground`}>
        <AppWindow className="h-3 w-3" />
      </span>
    );
  }
  const hasNativeAppIcon = Boolean(window.webkit?.messageHandlers?.nativeBridge);
  const iconSrc = hasNativeAppIcon
    ? `appicon://icon?path=${encodeURIComponent(path)}`
    : `/api/appicon?path=${encodeURIComponent(path)}&token=${encodeURIComponent(getToken())}`;
  return (
    <img
      src={iconSrc}
      alt=""
      onError={() => setFailed(true)}
      className={`${dim} shrink-0 rounded-sm object-contain`}
    />
  );
}

function parseCNDomainsPreview(raw: string): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const rawLine of raw.split("\n")) {
    let line = rawLine.trim();
    if (!line || line.startsWith("#") || line.startsWith("//")) continue;
    for (const seg of [" #", "\t#", " //", "\t//"]) {
      const idx = line.indexOf(seg);
      if (idx >= 0) line = line.slice(0, idx).trim();
    }
    for (let tok of line.split(/[,;，；\s]+/)) {
      tok = tok
        .trim()
        .replace(/^-\s*/, "")
        .replace(/[。．｡]/g, ".")
        .replace(/^\*\./, "")
        .replace(/^\.+|\.+$/g, "")
        .toLowerCase();
      if (tok.length < 2 || !/^[\p{L}\p{N}\p{M}._-]+$/u.test(tok)) continue;
      if (!seen.has(tok)) {
        seen.add(tok);
        out.push(tok);
      }
    }
  }
  return out;
}

function formatBytes(bytes?: number): string {
  const b = bytes && bytes > 0 ? bytes : 0;
  if (b === 0) return "0 B";
  if (b < 1024) return `${b} B`;
  const kb = b / 1024;
  if (kb < 1024) return kb >= 100 ? `${Math.round(kb)} KB` : `${kb.toFixed(1)} KB`;
  const mb = kb / 1024;
  if (mb < 1024) return mb >= 100 ? `${Math.round(mb)} MB` : `${mb.toFixed(1)} MB`;
  const gb = mb / 1024;
  return `${gb.toFixed(2)} GB`;
}

function formatSpeed(bps?: number): string {
  const v = bps && bps > 0 ? bps : 0;
  if (v === 0) return "0 B/s";
  return `${formatBytes(v)}/s`;
}

function formatDuration(sec?: number): string {
  const s = sec && sec > 0 ? Math.floor(sec) : 0;
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  const remS = s % 60;
  if (m < 60) return `${m}m ${remS}s`;
  const h = Math.floor(m / 60);
  const remM = m % 60;
  return `${h}h ${remM}m`;
}

function SpeedSparkline({
  history,
  scope,
}: {
  history: SpeedPoint[];
  scope: ChartScope;
}) {
  const slots = 60;
  const padded = useMemo(() => {
    const tail = history.slice(-slots);
    const padCount = Math.max(0, slots - tail.length);
    const empty: SpeedPoint = {
      time: "",
      up_bps: 0,
      down_bps: 0,
      res_up_bps: 0,
      res_down_bps: 0,
      proxy_up_bps: 0,
      proxy_down_bps: 0,
      direct_up_bps: 0,
      direct_down_bps: 0,
    };
    return [...Array.from({ length: padCount }, () => empty), ...tail];
  }, [history]);

  const downSeries = padded.map((p) =>
    scope === "residential"
      ? p.res_down_bps
      : scope === "proxy"
        ? p.proxy_down_bps
        : scope === "direct"
          ? p.direct_down_bps
          : p.down_bps
  );
  const upSeries = padded.map((p) =>
    scope === "residential"
      ? p.res_up_bps
      : scope === "proxy"
        ? p.proxy_up_bps
        : scope === "direct"
          ? p.direct_up_bps
          : p.up_bps
  );
  const rawMax = Math.max(0, ...downSeries, ...upSeries);
  const scaleCeil = Math.max(4 * 1024, rawMax);

  const w = 260;
  const h = 56;
  const buildPath = (vals: number[]) =>
    vals
      .map((v, i) => {
        const x = (i / (slots - 1)) * w;
        const y = h - 2 - Math.min(1, v / scaleCeil) * (h - 8);
        return `${i === 0 ? "M" : "L"}${x.toFixed(1)},${y.toFixed(1)}`;
      })
      .join(" ");

  const downLine = buildPath(downSeries);
  const downArea = `${downLine} L${w},${h} L0,${h} Z`;
  const upLine = buildPath(upSeries);

  return (
    <div className="relative h-11 w-full overflow-hidden rounded-md bg-muted/30">
      <svg viewBox={`0 0 ${w} ${h}`} preserveAspectRatio="none" className="h-full w-full">
        <defs>
          <linearGradient id="dlGrad" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="rgb(16 185 129)" stopOpacity="0.32" />
            <stop offset="100%" stopColor="rgb(16 185 129)" stopOpacity="0.02" />
          </linearGradient>
        </defs>
        <path d={downArea} fill="url(#dlGrad)" />
        <path
          d={upLine}
          fill="none"
          stroke="rgb(14 165 233)"
          strokeWidth="1.25"
          strokeOpacity="0.85"
          vectorEffect="non-scaling-stroke"
        />
        <path
          d={downLine}
          fill="none"
          stroke="rgb(16 185 129)"
          strokeWidth="1.6"
          vectorEffect="non-scaling-stroke"
        />
      </svg>
      <span className="pointer-events-none absolute right-1.5 top-1 font-mono text-[9.5px] text-muted-foreground/80">
        60s 峰值 {formatSpeed(rawMax)}
      </span>
    </div>
  );
}

function renderInlineMarkdown(text: string) {
  const parts = text.split(/(\*\*[^*]+\*\*|`[^`]+`)/g);
  return parts.map((part, idx) => {
    if (part.startsWith("**") && part.endsWith("**") && part.length > 4) {
      return (
        <strong key={idx} className="font-semibold text-foreground">
          {part.slice(2, -2)}
        </strong>
      );
    }
    if (part.startsWith("`") && part.endsWith("`") && part.length > 2) {
      return (
        <code
          key={idx}
          className="rounded bg-muted px-1 py-0.5 font-mono text-[10.5px] text-foreground break-all"
        >
          {part.slice(1, -1)}
        </code>
      );
    }
    return <span key={idx}>{part}</span>;
  });
}

function parseSemVerTuple(ver?: string): [number, number, number] | null {
  if (!ver) return null;
  const m = ver.trim().match(/^v?(\d+)\.(\d+)\.(\d+)$/);
  if (!m) return null;
  return [Number(m[1]), Number(m[2]), Number(m[3])];
}

function compareSemVerStrings(a?: string, b?: string): number {
  const pa = parseSemVerTuple(a);
  const pb = parseSemVerTuple(b);
  if (!pa || !pb) return 0;
  for (let i = 0; i < 3; i++) {
    if (pa[i] > pb[i]) return 1;
    if (pa[i] < pb[i]) return -1;
  }
  return 0;
}

function cleanReleaseNotesForDialog(markdown: string): string {
  const lines = markdown.replace(/\r\n/g, "\n").split("\n");
  const out: string[] = [];
  let skippingPkgSection = false;
  let seenContent = false;

  for (const raw of lines) {
    const trimmed = raw.trim();
    if (!seenContent && /^#{1,3}\s*MyHomeIP\s+v?\d+\.\d+\.\d+.*$/i.test(trimmed)) {
      continue;
    }
    if (/^#{1,4}\s*安装包说明\s*$/.test(trimmed)) {
      skippingPkgSection = true;
      continue;
    }
    if (skippingPkgSection) {
      if (/^#{1,3}\s+/.test(trimmed)) {
        skippingPkgSection = false;
      } else {
        continue;
      }
    }
    if (trimmed) {
      seenContent = true;
    }
    out.push(raw);
  }

  const cleaned = out.join("\n").trim();
  return cleaned || markdown.trim();
}

function ReleaseNotesView({ markdown }: { markdown: string }) {
  const lines = markdown.replace(/\r\n/g, "\n").split("\n");
  const blocks: ReactNode[] = [];
  let inCode = false;
  let codeLines: string[] = [];

  lines.forEach((raw, idx) => {
    const trimmed = raw.trim();
    if (trimmed.startsWith("```")) {
      if (inCode) {
        blocks.push(
          <pre
            key={`code-${idx}`}
            className="overflow-x-auto rounded-md border bg-muted/50 px-2.5 py-1.5 font-mono text-[10.5px] leading-relaxed text-foreground"
          >
            {codeLines.join("\n")}
          </pre>
        );
        codeLines = [];
        inCode = false;
      } else {
        inCode = true;
      }
      return;
    }
    if (inCode) {
      codeLines.push(raw);
      return;
    }
    if (!trimmed) {
      return;
    }
    if (trimmed.startsWith("### ")) {
      blocks.push(
        <div key={idx} className="pt-1 text-[11.5px] font-semibold text-foreground">
          {renderInlineMarkdown(trimmed.slice(4))}
        </div>
      );
      return;
    }
    if (trimmed.startsWith("## ") || trimmed.startsWith("# ")) {
      const hText = trimmed.replace(/^#+\s+/, "");
      blocks.push(
        <div key={idx} className="text-xs font-semibold text-foreground">
          {renderInlineMarkdown(hText)}
        </div>
      );
      return;
    }
    const isSubBullet = /^\s{2,}[-*]\s+/.test(raw);
    if (/^\s*[-*]\s+/.test(raw)) {
      const content = raw.replace(/^\s*[-*]\s+/, "");
      blocks.push(
        <div
          key={idx}
          className={`flex items-start gap-2 leading-relaxed text-foreground/90 ${
            isSubBullet ? "pl-3.5" : ""
          }`}
        >
          <span className="mt-2 h-1 w-1 shrink-0 rounded-full bg-muted-foreground/70" />
          <div className="min-w-0 flex-1 break-words">{renderInlineMarkdown(content)}</div>
        </div>
      );
      return;
    }
    const numMatch = raw.match(/^\s*(\d+\.)\s+(.*)$/);
    if (numMatch) {
      blocks.push(
        <div key={idx} className="flex items-start gap-1.5 leading-relaxed text-foreground/90">
          <span className="shrink-0 font-mono text-[10.5px] text-muted-foreground">
            {numMatch[1]}
          </span>
          <div className="min-w-0 flex-1 break-words">{renderInlineMarkdown(numMatch[2])}</div>
        </div>
      );
      return;
    }
    blocks.push(
      <p key={idx} className="leading-relaxed text-foreground/90 break-words">
        {renderInlineMarkdown(trimmed)}
      </p>
    );
  });

  if (codeLines.length > 0) {
    blocks.push(
      <pre
        key="code-tail"
        className="overflow-x-auto rounded-md border bg-muted/50 px-2.5 py-1.5 font-mono text-[10.5px] leading-relaxed text-foreground"
      >
        {codeLines.join("\n")}
      </pre>
    );
  }

  return <div className="space-y-1.5 text-[11.5px]">{blocks}</div>;
}

export default function App() {
  const [dark, setDark] = useState(() => {
    const saved = localStorage.getItem("myhomeip_theme");
    if (saved === "dark") return true;
    if (saved === "light") return false;
    return window.matchMedia?.("(prefers-color-scheme: dark)").matches ?? false;
  });

  const [winMaximized, setWinMaximized] = useState(false);

  useEffect(() => {
    document.documentElement.classList.toggle("dark", dark);
    if (window.__MYHOMEIP_WIN_SHELL__ && window.chrome?.webview) {
      window.chrome.webview.postMessage(JSON.stringify({ action: "setTheme", dark }));
    }
  }, [dark]);

  useEffect(() => {
    window.__onWinMaximized = (m: boolean) => {
      setWinMaximized(Boolean(m));
    };
  }, []);

  const sendWinShellAction = (payload: Record<string, unknown>) => {
    window.chrome?.webview?.postMessage(JSON.stringify(payload));
  };

  const openExternalURL = useCallback((url: string) => {
    if (!url || !url.startsWith("https://")) return;
    if (window.__MYHOMEIP_WIN_SHELL__ && window.chrome?.webview) {
      window.chrome.webview.postMessage(JSON.stringify({ action: "openExternalURL", url }));
      return;
    }
    if (window.webkit?.messageHandlers?.nativeBridge) {
      window.webkit.messageHandlers.nativeBridge.postMessage({ action: "openExternalURL", url });
      return;
    }
    window.open(url, "_blank", "noopener,noreferrer");
  }, []);

  const toggleTheme = () => {
    setDark((prev) => {
      const next = !prev;
      localStorage.setItem("myhomeip_theme", next ? "dark" : "light");
      return next;
    });
  };

  const [activeNav, setActiveNav] = useState<NavSection>("clash");
  const [status, setStatus] = useState<StatusResponse | null>(null);
  const [statusErr, setStatusErr] = useState("");
  const [installedApps, setInstalledApps] = useState<InstalledApp[]>([]);
  const [notifies, setNotifies] = useState<NotifyItem[]>([]);
  const notifyIdRef = useRef(1);
  const [privPending, setPrivPending] = useState(false);

  // Clash Proxy View State
  const [subDialogOpen, setSubDialogOpen] = useState(false);
  const [subNameInput, setSubNameInput] = useState("");
  const [subUrlInput, setSubUrlInput] = useState("");
  const [subContentInput, setSubContentInput] = useState("");
  const [quickImportInput, setQuickImportInput] = useState("");
  const [importingSub, setImportingSub] = useState(false);
  const [refreshingSubId, setRefreshingSubId] = useState<string | null>(null);
  const [switchingSubId, setSwitchingSubId] = useState<string | null>(null);
  const [testingClashAll, setTestingClashAll] = useState(false);
  const [testingClashNodeId, setTestingClashNodeId] = useState<string | null>(null);
  const [clashQuery, setClashQuery] = useState("");
  const [clashRegion, setClashRegion] = useState<ClashRegion>("all");

  // Clash Rules View & Editor State
  const [mergedRules, setMergedRules] = useState<ClashRuleItem[]>([]);
  const [rulesQuery, setRulesQuery] = useState("");
  const [rulesFilter, setRulesFilter] = useState<MergedRuleFilter>("all");
  const [displayLimit, setDisplayLimit] = useState(250);

  const [ruleEditorOpen, setRuleEditorOpen] = useState(false);
  const [ruleEditorTab, setRuleEditorTab] = useState<RuleEditorTab>("visual");
  const [newRulePosition, setNewRulePosition] = useState<ClashRulePosition>("prepend");
  const [newRuleType, setNewRuleType] = useState<ClashRuleType>("DOMAIN-SUFFIX");
  const [newRuleValue, setNewRuleValue] = useState("");
  const [newRuleAction, setNewRuleAction] = useState<ClashRuleAction>("direct");
  const [savingClashRule, setSavingClashRule] = useState(false);
  const [ruleBatchDraft, setRuleBatchDraft] = useState("");
  const [savingRuleBatch, setSavingRuleBatch] = useState(false);
  const [cnDomains, setCnDomains] = useState<string[]>([]);
  const [cnDomainsCustomized, setCnDomainsCustomized] = useState(false);
  const [cnDomainsDraft, setCnDomainsDraft] = useState("");
  const [savingCNDomains, setSavingCNDomains] = useState(false);

  // Route Simulator State
  const [simTargetInput, setSimTargetInput] = useState("");
  const [simAppPath, setSimAppPath] = useState("__any__");
  const [simRunning, setSimRunning] = useState(false);
  const [simResult, setSimResult] = useState<RouteSimulateResponse | null>(null);

  // Series View State
  const [expandedSeries, setExpandedSeries] = useState<Record<string, boolean>>({});
  const [seriesDialogOpen, setSeriesDialogOpen] = useState(false);
  const [seriesEditId, setSeriesEditId] = useState<string | null>(null);
  const [seriesName, setSeriesName] = useState("");
  const [seriesProxyId, setSeriesProxyId] = useState("");
  const [seriesBackupProxyId, setSeriesBackupProxyId] = useState("__none__");
  const [seriesFailMode, setSeriesFailMode] = useState<SeriesFailMode>("strict");
  const [seriesApps, setSeriesApps] = useState<SeriesApp[]>([]);
  const [seriesAppPicker, setSeriesAppPicker] = useState("");
  const [seriesDomainsText, setSeriesDomainsText] = useState("");
  const [savingSeries, setSavingSeries] = useState(false);
  const [syncingSeriesId, setSyncingSeriesId] = useState<string | null>(null);
  const [syncingAllPresets, setSyncingAllPresets] = useState(false);
  const [scanningApps, setScanningApps] = useState(false);
  const [manualPathOpen, setManualPathOpen] = useState(false);
  const [manualAppPath, setManualAppPath] = useState("");
  const [manualAppName, setManualAppName] = useState("");
  const pickAppTargetRef = useRef<{
    preferredName?: string;
    replacePath?: string;
    directSeries?: Series;
    forBypassApps?: boolean;
  } | null>(null);

  // Residential Node Dialog & Card State
  const [nodeDialogOpen, setNodeDialogOpen] = useState(false);
  const [proto, setProto] = useState("socks5");
  const [quickInput, setQuickInput] = useState("");
  const [proxyName, setProxyName] = useState("");
  const [savingProxy, setSavingProxy] = useState(false);
  const [testingProxyId, setTestingProxyId] = useState<string | null>(null);
  const [auditingProxyId, setAuditingProxyId] = useState<string | null>(null);

  // Monitor View State
  const [monitorData, setMonitorData] = useState<MonitorResponse | null>(null);
  const [monitorTab, setMonitorTab] = useState<MonitorTab>("live");
  const [chartScope, setChartScope] = useState<ChartScope>("all");
  const [liveSortBy, setLiveSortBy] = useState<LiveSortBy>("speed");
  const [monitorCategory, setMonitorCategory] = useState<MonitorCategory>("all");
  const [monitorFilter, setMonitorFilter] = useState<MonitorFilter>("all");
  const [monitorQuery, setMonitorQuery] = useState("");
  const [clearingStats, setClearingStats] = useState(false);
  const [selectedConnId, setSelectedConnId] = useState<string | null>(null);
  const [inspectedConn, setInspectedConn] = useState<ActiveConnectionItem | null>(null);
  const [closingConnId, setClosingConnId] = useState<string | null>(null);

  // Auto-Update State
  const [updateInfo, setUpdateInfo] = useState<UpdateStatus | null>(null);
  const [updateDialogOpen, setUpdateDialogOpen] = useState(false);
  const [selectedUpdateVersion, setSelectedUpdateVersion] = useState("");
  const [checkingUpdate, setCheckingUpdate] = useState(false);
  const [applyingUpdate, setApplyingUpdate] = useState(false);

  // Settings View State
  const [bypassInput, setBypassInput] = useState("");
  const [bypassBatchMode, setBypassBatchMode] = useState(false);
  const [bypassBatchDraft, setBypassBatchDraft] = useState("");
  const [bypassAppInput, setBypassAppInput] = useState("");
  const [bypassAppPicker, setBypassAppPicker] = useState("");
  const bypassAppInputRef = useRef<HTMLInputElement | null>(null);
  const [savingSettings, setSavingSettings] = useState(false);
  const [optimizingTransit, setOptimizingTransit] = useState(false);
  const [customIntervalDraft, setCustomIntervalDraft] = useState("");
  const [customTransitDialogOpen, setCustomTransitDialogOpen] = useState(false);
  const [customTransitDraft, setCustomTransitDraft] = useState("");
  const [reloadingDaemon, setReloadingDaemon] = useState(false);
  const [systemCacheBytes, setSystemCacheBytes] = useState(0);
  const [systemCacheText, setSystemCacheText] = useState("");
  const [clearingCache, setClearingCache] = useState(false);

  const seriesDialogOpenRef = useRef(false);
  useEffect(() => {
    seriesDialogOpenRef.current = seriesDialogOpen;
  }, [seriesDialogOpen]);
  const seriesEditIdRef = useRef<string | null>(null);
  useEffect(() => {
    seriesEditIdRef.current = seriesEditId;
  }, [seriesEditId]);
  const seriesListRef = useRef<Series[]>([]);
  useEffect(() => {
    seriesListRef.current = status?.config.series || [];
  }, [status?.config.series]);

  const dismissNotify = useCallback((id: number) => {
    setNotifies((prev) => prev.filter((item) => item.id !== id));
  }, []);

  const showMsg = useCallback((text: string, variant: NotifyVariant = "success") => {
    const id = notifyIdRef.current++;
    setNotifies((prev) => [...prev.slice(-3), { id, text, variant }]);
  }, []);

  const PENDING_TUN_AFTER_AUTH_KEY = "myhomeip_pending_tun_after_auth";
  const statusEpochRef = useRef(0);
  const statusPollRef = useRef(createPollCoordinator<StatusResponse>());
  const rulesPollRef = useRef(createPollCoordinator<ClashRulesResponse>());
  const monitorPollRef = useRef(createPollCoordinator<MonitorResponse>());
  const updatePollRef = useRef(createPollCoordinator<UpdateStatus>());

  const refreshStatus = useCallback(async (opts?: { force?: boolean }) => {
    const reqEpoch = statusEpochRef.current;
    await statusPollRef.current.run(
      async () => {
        let s = await api<StatusResponse>("/api/status");
        if (s.privileged) {
          let wantEnableTun = false;
          try {
            if (window.sessionStorage.getItem(PENDING_TUN_AFTER_AUTH_KEY) === "1") {
              window.sessionStorage.removeItem(PENDING_TUN_AFTER_AUTH_KEY);
              wantEnableTun = true;
            }
          } catch {
            // ignore sessionStorage errors
          }
          if (wantEnableTun && !s.config.tun_enabled) {
            try {
              await api("/api/toggle", "POST", { tun_enabled: true });
            } catch (tunErr) {
              showMsg(tunErr instanceof Error ? tunErr.message : "TUN 模式开启失败", "destructive");
            }
            s = await api<StatusResponse>("/api/status");
          }
        }
        return s;
      },
      (s) => {
        if (reqEpoch !== statusEpochRef.current) return;
        setStatus(s);
        setStatusErr("");
      },
      (e) => {
        if (reqEpoch !== statusEpochRef.current) return;
        setStatusErr(e instanceof Error ? e.message : "连接守护服务失败");
      },
      { force: opts?.force ?? true }
    );
  }, [showMsg]);

  const refreshMergedRules = useCallback(async (opts?: { force?: boolean }) => {
    await rulesPollRef.current.run(
      () => api<ClashRulesResponse>("/api/clash/rules"),
      (res) => {
        setMergedRules(res.rules || []);
        if (Array.isArray(res.cn_domains)) {
          setCnDomains(res.cn_domains);
        }
        setCnDomainsCustomized(Boolean(res.cn_domains_customized));
      },
      undefined,
      { force: opts?.force ?? true }
    );
  }, []);

  const refreshClashRulesAndStatus = useCallback(async () => {
    await Promise.all([refreshStatus({ force: true }), refreshMergedRules({ force: true })]);
  }, [refreshMergedRules, refreshStatus]);

  const refreshMonitor = useCallback(async (opts?: { force?: boolean }) => {
    await monitorPollRef.current.run(
      () => api<MonitorResponse>("/api/monitor"),
      (m) => {
        setMonitorData(m);
      },
      undefined,
      { force: opts?.force ?? false }
    );
  }, []);

  const applyIncomingUpdateStatus = useCallback((incoming: UpdateStatus) => {
    setUpdateInfo((prev) => {
      const merged = mergeMonotonicUpdateStatus(prev, incoming);
      if (merged.phase === "idle" || merged.phase === "done" || merged.phase === "error") {
        setApplyingUpdate(false);
      }
      return merged;
    });
  }, []);

  const refreshUpdate = useCallback(async (opts?: { force?: boolean }) => {
    await updatePollRef.current.run(
      () => api<UpdateStatus>("/api/update"),
      (u) => {
        applyIncomingUpdateStatus(u);
      },
      () => {
        setUpdateInfo((prev) => {
          if (!isActiveUpdatePipelinePhase(prev?.phase)) {
            setApplyingUpdate(false);
          }
          return prev;
        });
      },
      { force: opts?.force ?? false }
    );
  }, [applyIncomingUpdateStatus]);

  const refreshInstalledApps = useCallback(
    async (silent = true) => {
      if (!silent) setScanningApps(true);
      try {
        const appsRes = await api<{ apps: InstalledApp[] }>("/api/apps");
        const apps = appsRes.apps || [];
        setInstalledApps(apps);
        if (apps.length > 0) {
          setSeriesAppPicker((prev) => prev || apps[0].path);
        }
        if (!silent) {
          showMsg(`已刷新本机应用列表（共检测到 ${apps.length} 个应用）`, "success");
        }
      } catch (e) {
        if (!silent) {
          showMsg(e instanceof Error ? e.message : "扫描本机应用失败", "destructive");
        }
      } finally {
        if (!silent) setScanningApps(false);
      }
    },
    [showMsg]
  );

  const loadInit = useCallback(async () => {
    await refreshInstalledApps(true);
    await Promise.all([refreshStatus(), refreshMergedRules(), refreshMonitor(), refreshUpdate()]);
    try {
      window.sessionStorage.removeItem(PENDING_TUN_AFTER_AUTH_KEY);
    } catch {
      // ignore sessionStorage errors
    }
  }, [refreshInstalledApps, refreshMergedRules, refreshMonitor, refreshStatus, refreshUpdate]);

  useEffect(() => {
    void loadInit();
    const stopStatusLoop = startSerialPollLoop(() => refreshStatus({ force: false }), 2000);
    const stopUpdateBgLoop = startSerialPollLoop(() => refreshUpdate({ force: false }), 20000);
    const onFocus = () => {
      void refreshStatus({ force: false });
      void refreshInstalledApps(true);
    };
    window.addEventListener("focus", onFocus);
    return () => {
      stopStatusLoop();
      stopUpdateBgLoop();
      window.removeEventListener("focus", onFocus);
    };
  }, [loadInit, refreshInstalledApps, refreshStatus, refreshUpdate]);

  const refreshSystemCache = useCallback(async () => {
    try {
      const res = await api<{ cache_bytes: number; cache_text: string }>("/api/system/cache");
      setSystemCacheBytes(res.cache_bytes || 0);
      setSystemCacheText(res.cache_text || "");
    } catch {
      // ignore passive cache size lookup errors
    }
  }, []);

  useEffect(() => {
    if (activeNav === "series") {
      void refreshInstalledApps(true);
    } else if (activeNav === "settings") {
      void refreshSystemCache();
    }
  }, [activeNav, refreshInstalledApps, refreshSystemCache]);

  const isUpdatePipelineActive =
    applyingUpdate || isActiveUpdatePipelinePhase(updateInfo?.phase);

  useEffect(() => {
    if (!updateDialogOpen && !isUpdatePipelineActive) return;
    const intervalMs = isUpdatePipelineActive ? 350 : 4000;
    return startSerialPollLoop(() => refreshUpdate({ force: false }), intervalMs);
  }, [isUpdatePipelineActive, refreshUpdate, updateDialogOpen]);

  useEffect(() => {
    const intervalMs = activeNav === "monitor" ? 1000 : 2500;
    return startSerialPollLoop(() => refreshMonitor({ force: false }), intervalMs, {
      immediate: true,
    });
  }, [activeNav, refreshMonitor]);

  useEffect(() => {
    if (!selectedConnId || !monitorData) return;
    const live = monitorData.connections.find((c) => c.id === selectedConnId);
    if (live) {
      setInspectedConn(live);
    }
  }, [monitorData, selectedConnId]);

  useEffect(() => {
    const proxies = status?.config.proxies || [];
    if (proxies.length > 0) {
      setSeriesProxyId((prev) => (proxies.some((p) => p.id === prev) ? prev : proxies[0].id));
    }
  }, [status?.config.proxies]);

  useEffect(() => {
    window.__onPickedApp = (rawPath: string, rawName: string) => {
      const path = rawPath.trim();
      if (!path) return;
      const target = pickAppTargetRef.current;
      pickAppTargetRef.current = null;
      const fallbackBase =
        path
          .replace(/[\\/]+$/, "")
          .split(/[\\/]/)
          .pop()
          ?.replace(/\.(app|exe|lnk)$/i, "") || "App";
      const finalName = (target?.preferredName || rawName || "").trim() || fallbackBase;

      setInstalledApps((prev) =>
        prev.some((a) => a.path.toLowerCase() === path.toLowerCase())
          ? prev
          : [{ name: finalName, path }, ...prev]
      );

      if (target?.forBypassApps) {
        void (async () => {
          setSavingSettings(true);
          try {
            await api("/api/settings", "POST", {
              add_bypass_app: { app_name: finalName, app_path: path },
            });
            setBypassAppInput("");
            setBypassAppPicker("");
            await refreshStatus();
            showMsg(`已将「${finalName}」设为强制直连`, "success");
          } catch (e) {
            showMsg(e instanceof Error ? e.message : "添加强制直连失败", "destructive");
          } finally {
            setSavingSettings(false);
          }
        })();
        return;
      }

      setSeriesAppPicker(path);

      if (target?.directSeries) {
        const s = target.directSeries;
        const owner = findOwnerSeriesForApp(seriesListRef.current, path, s.id);
        if (owner) {
          showMsg(`应用「${finalName}」已关联在模板「${owner.name}」中，请勿重复绑定`, "warning");
          return;
        }
        const filtered = (s.apps || []).filter((a) => {
          if (target.replacePath && normalizeAppPathKey(a.app_path) === normalizeAppPathKey(target.replacePath)) {
            return false;
          }
          return normalizeAppPathKey(a.app_path) !== normalizeAppPathKey(path);
        });
        const nextApps = [...filtered, { app_name: finalName, app_path: path }];
        void (async () => {
          try {
            await api("/api/series", "POST", {
              id: s.id,
              name: s.name,
              proxy_id: s.proxy_id,
              backup_proxy_id: s.backup_proxy_id || "",
              fail_mode: s.fail_mode || "strict",
              enabled: s.enabled,
              apps: nextApps,
              domains: s.domains || [],
            });
            await refreshStatus();
            showMsg(`已为「${s.name}」关联 ${finalName}`, "success");
          } catch (e) {
            showMsg(e instanceof Error ? e.message : "保存关联应用失败", "destructive");
          }
        })();
        return;
      }

      if (seriesDialogOpenRef.current) {
        const owner = findOwnerSeriesForApp(seriesListRef.current, path, seriesEditIdRef.current);
        if (owner) {
          showMsg(`应用「${finalName}」已关联在模板「${owner.name}」中，请勿重复绑定`, "warning");
          return;
        }
        setSeriesApps((prev) => {
          const filtered = prev.filter((a) => {
            if (target?.replacePath && normalizeAppPathKey(a.app_path) === normalizeAppPathKey(target.replacePath)) {
              return false;
            }
            return normalizeAppPathKey(a.app_path) !== normalizeAppPathKey(path);
          });
          return [...filtered, { app_name: finalName, app_path: path }];
        });
      }
    };
    window.__onPrivilegeResult = async (ok: boolean, msg: string, newToken?: string) => {
      setPrivPending(false);
      if (!ok) {
        try {
          window.sessionStorage.removeItem(PENDING_TUN_AFTER_AUTH_KEY);
        } catch {
          // ignore sessionStorage errors
        }
      }
      if (newToken) window.__MYHOMEIP_TOKEN__ = newToken;
      await loadInit();
      if (msg) {
        showMsg(msg, ok ? "success" : "destructive");
      }
    };
  }, [loadInit, refreshStatus, showMsg]);

  const proxies = status?.config.proxies || [];
  const seriesList = status?.config.series || [];
  const clash = status?.config.clash;
  const clashSubs = clash?.subscriptions || [];
  const activeSubId = clash?.active_sub_id || clashSubs[0]?.id || "";
  const activeSubObj = clashSubs.find((s) => s.id === activeSubId) || clashSubs[0];
  const clashNodes = clash?.nodes || [];
  const clashCustomRules = clash?.custom_rules || [];
  const env = status?.environment;
  const stats = status?.stats;

  const parsedSeriesDomains = useMemo(() => parseDomainInput(seriesDomainsText), [seriesDomainsText]);
  const parsedCNDomainsDraft = useMemo(() => parseCNDomainsPreview(cnDomainsDraft), [cnDomainsDraft]);
  const enabledSeriesList = useMemo(() => seriesList.filter((s) => s.enabled), [seriesList]);
  const enabledSeriesCount = enabledSeriesList.length;
  const activeMonitorSeriesList = status?.config.enabled ? enabledSeriesList : [];

  const clashMode: ClashMode = clash?.mode || "rule";
  const clashSelectedId = clash?.selected_node_id || "__auto__";
  const clashSelectedNodeName = useMemo(() => {
    if (clashSelectedId === "__auto__") {
      return status?.clash_active_node ? `自动 / ${status.clash_active_node}` : "自动选择";
    }
    return clashNodes.find((n) => n.id === clashSelectedId)?.name || "自动选择";
  }, [clashNodes, clashSelectedId, status?.clash_active_node]);

  const activeClashDisplay = useMemo(() => {
    if (clashNodes.length === 0) return "待导入订阅";
    return (
      status?.clash_active_node ||
      (clashSelectedId !== "__auto__" ? clashNodes.find((n) => n.id === clashSelectedId)?.name : "") ||
      "自动选择"
    );
  }, [clashNodes, clashSelectedId, status?.clash_active_node]);

  const globalTransitMode: TransitMode = useMemo(() => {
    const raw = status?.config.residential_transit_mode;
    if (raw === "auto") return "auto";
    if (raw === "direct") return "direct";
    if (raw === "custom" && status?.config.residential_transit_uri) return "custom";
    if (!raw && proxies.length > 0) return effectiveTransitMode(proxies[0]);
    return "clash";
  }, [status?.config.residential_transit_mode, status?.config.residential_transit_uri, proxies]);

  const primaryAutoTransitProxy = useMemo(
    () => proxies.find((p) => p.auto_transit_node_name) || proxies[0],
    [proxies]
  );

  const globalTransitURI =
    status?.config.residential_transit_uri ||
    (proxies.length > 0 ? proxies[0].transit_uri || "" : "");
  const globalTransitLabel = transitLabel(globalTransitURI);

  const customRulesSig = useMemo(
    () =>
      clashCustomRules
        .map((r) => `${r.id}:${r.position || "prepend"}:${r.type}:${r.value}:${r.action}:${r.enabled ? 1 : 0}`)
        .join("|"),
    [clashCustomRules]
  );
  const subsSig = useMemo(
    () => clashSubs.map((s) => `${s.id}:${s.updated_at}:${s.node_count}`).join("|"),
    [clashSubs]
  );

  useEffect(() => {
    if (activeNav === "rules") {
      void refreshMergedRules();
    }
  }, [activeNav, customRulesSig, subsSig, clashMode, status?.clash_total_rule_count, refreshMergedRules]);

  useEffect(() => {
    setDisplayLimit(250);
  }, [rulesFilter, rulesQuery]);

  const indexedMergedRules = useMemo(
    () => mergedRules.map((rule, idx) => ({ rule, index: idx + 1 })),
    [mergedRules]
  );

  const filteredMergedRules = useMemo(() => {
    const q = rulesQuery.trim().toLowerCase();
    return indexedMergedRules.filter(({ rule }) => {
      const upperTarget = rule.target.toUpperCase();
      if (rulesFilter === "custom") {
        const isCustomRule =
          rule.source === "prepend" ||
          rule.source === "append" ||
          (rule.custom_id === "__cn_domains__" && cnDomainsCustomized);
        if (!isCustomRule) {
          return false;
        }
      } else if (rulesFilter !== "all") {
        if (upperTarget !== rulesFilter) {
          return false;
        }
      }
      if (!q) return true;
      const sourceLabel =
        rule.source === "prepend"
          ? "前置 prepend"
          : rule.source === "append"
            ? "后置 append"
            : rule.source === "subscription"
              ? "订阅 subscription"
              : "内置 兜底 builtin";
      return (
        rule.payload.toLowerCase().includes(q) ||
        rule.type.toLowerCase().includes(q) ||
        rule.target.toLowerCase().includes(q) ||
        sourceLabel.includes(q) ||
        (rule.custom_id === "__cn_domains__" && cnDomains.some((d) => d.includes(q)))
      );
    });
  }, [indexedMergedRules, rulesFilter, rulesQuery, cnDomains, cnDomainsCustomized]);

  const visibleMergedRules = useMemo(
    () => filteredMergedRules.slice(0, displayLimit),
    [filteredMergedRules, displayLimit]
  );

  const bestLatencyMs = useMemo(() => {
    let min = 0;
    for (const n of clashNodes) {
      if (n.latency_ms && n.latency_ms > 0 && (min === 0 || n.latency_ms < min)) {
        min = n.latency_ms;
      }
    }
    return min;
  }, [clashNodes]);

  const activeAutoLatencyMs = useMemo(() => {
    const autoLat = status?.config.clash.auto_latency_ms || 0;
    if (autoLat > 0) return autoLat;
    if (status?.clash_active_node) {
      const matched = clashNodes.find((n) => n.name === status.clash_active_node);
      if (matched?.latency_ms && matched.latency_ms > 0) return matched.latency_ms;
    }
    return bestLatencyMs;
  }, [status?.config.clash.auto_latency_ms, status?.clash_active_node, clashNodes, bestLatencyMs]);

  const [optimizingClash, setOptimizingClash] = useState(false);

  const testedClashCount = useMemo(
    () => clashNodes.filter((n) => (n.latency_ms || 0) !== 0).length,
    [clashNodes]
  );

  const availableClashRegions = useMemo(() => {
    const seen = new Map<string, string>();
    let hasOther = false;
    for (const n of clashNodes) {
      const info = detectNodeRegionInfo(n.name);
      if (info.key === "other") {
        hasOther = true;
      } else if (!seen.has(info.key)) {
        seen.set(info.key, info.label);
      }
    }
    const tabs: { key: string; label: string }[] = [{ key: "all", label: "全部" }];
    for (const [key, label] of seen.entries()) {
      tabs.push({ key, label });
    }
    if (hasOther) {
      tabs.push({ key: "other", label: "其他" });
    }
    return tabs;
  }, [clashNodes]);

  const activeClashRegion = useMemo(
    () => (availableClashRegions.some((r) => r.key === clashRegion) ? clashRegion : "all"),
    [availableClashRegions, clashRegion]
  );

  const filteredClashNodes = useMemo(() => {
    const q = clashQuery.trim().toLowerCase();
    return clashNodes.filter((n) => {
      if (activeClashRegion !== "all" && detectNodeRegionInfo(n.name).key !== activeClashRegion) {
        return false;
      }
      if (!q) return true;
      return (
        n.name.toLowerCase().includes(q) ||
        n.protocol.toLowerCase().includes(q) ||
        n.server.toLowerCase().includes(q)
      );
    });
  }, [clashNodes, clashQuery, activeClashRegion]);

  const filteredEvents = useMemo(() => {
    const resEvents = stats?.recent_events || [];
    const genEvents = stats?.general_events || [];

    let baseList: typeof resEvents;
    if (monitorCategory === "residential") {
      baseList =
        monitorFilter === "all"
          ? resEvents
          : resEvents.filter((ev) => ev.match_type === monitorFilter);
    } else if (monitorCategory === "proxy") {
      baseList = genEvents.filter((ev) => (ev.category || ev.match_type) === "proxy");
    } else if (monitorCategory === "direct") {
      baseList = genEvents.filter((ev) => (ev.category || ev.match_type) === "direct");
    } else {
      baseList = [...resEvents, ...genEvents].sort((a, b) => (b.seq || 0) - (a.seq || 0));
    }

    const q = monitorQuery.trim().toLowerCase();
    if (!q) return baseList;
    return baseList.filter(
      (ev) =>
        ev.target.toLowerCase().includes(q) ||
        ev.series_name.toLowerCase().includes(q) ||
        (ev.source_app || "").toLowerCase().includes(q) ||
        ev.proxy_name.toLowerCase().includes(q)
    );
  }, [stats?.recent_events, stats?.general_events, monitorCategory, monitorFilter, monitorQuery]);

  const filteredLiveConnections = useMemo(() => {
    const list = monitorData?.connections || [];
    const byCat =
      monitorCategory === "all"
        ? list
        : list.filter((c) => c.category === monitorCategory);
    const q = monitorQuery.trim().toLowerCase();
    const searched = !q
      ? byCat
      : byCat.filter(
          (c) =>
            c.target.toLowerCase().includes(q) ||
            (c.host || "").toLowerCase().includes(q) ||
            (c.dest_ip || "").toLowerCase().includes(q) ||
            c.series_name.toLowerCase().includes(q) ||
            (c.source_app || "").toLowerCase().includes(q) ||
            c.exit_name.toLowerCase().includes(q)
        );
    const sorted = [...searched];
    if (liveSortBy === "traffic") {
      sorted.sort((a, b) => {
        const diff = b.download_bytes + b.upload_bytes - (a.download_bytes + a.upload_bytes);
        return diff !== 0 ? diff : a.id.localeCompare(b.id);
      });
    } else if (liveSortBy === "recent") {
      sorted.sort((a, b) => {
        const diff = a.duration_sec - b.duration_sec;
        return diff !== 0 ? diff : a.id.localeCompare(b.id);
      });
    } else {
      sorted.sort((a, b) => {
        const sa = a.down_bps + a.up_bps;
        const sb = b.down_bps + b.up_bps;
        if (sa !== sb) return sb - sa;
        const bDiff = b.download_bytes + b.upload_bytes - (a.download_bytes + a.upload_bytes);
        return bDiff !== 0 ? bDiff : a.id.localeCompare(b.id);
      });
    }
    return sorted;
  }, [monitorData?.connections, monitorCategory, monitorQuery, liveSortBy]);

  const isSelectedConnActive = useMemo(() => {
    if (!selectedConnId || !monitorData) return false;
    return monitorData.connections.some((c) => c.id === selectedConnId);
  }, [monitorData, selectedConnId]);

  const hasMacNativeShell = Boolean(window.webkit?.messageHandlers?.nativeBridge);
  const hasWinNativeShell = Boolean(window.__MYHOMEIP_WIN_SHELL__ && window.chrome?.webview);
  const isWindows =
    hasWinNativeShell ||
    status?.platform === "windows" ||
    (!hasMacNativeShell && typeof navigator !== "undefined" && /Win/i.test(navigator.userAgent));

  useEffect(() => {
    document.documentElement.classList.toggle("is-windows", isWindows);
  }, [isWindows]);

  const browseAppNative = async (opts?: {
    preferredName?: string;
    replacePath?: string;
    directSeries?: Series;
    forBypassApps?: boolean;
  }) => {
    pickAppTargetRef.current = opts || null;
    const title = opts?.forBypassApps
      ? "选择强制直连的应用程序或可执行文件"
      : opts?.preferredName
        ? `选择 ${opts.preferredName} 安装路径`
        : "选择要关联的应用程序";

    if (window.webkit?.messageHandlers?.nativeBridge) {
      window.webkit.messageHandlers.nativeBridge.postMessage({ action: "pickApp", title });
      return;
    }
    if (hasWinNativeShell) {
      sendWinShellAction({ action: "pickApp", title });
      return;
    }
    try {
      const res = await api<{
        ok: boolean;
        cancelled?: boolean;
        unsupported?: boolean;
        name?: string;
        path?: string;
      }>("/api/apps/pick", "POST", { title });
      if (res.cancelled) {
        pickAppTargetRef.current = null;
        return;
      }
      if (res.ok && res.path && res.name) {
        window.__onPickedApp?.(res.path, res.name);
        return;
      }
    } catch (e) {
      pickAppTargetRef.current = null;
      if (opts?.forBypassApps || isWindows) {
        showMsg(e instanceof Error ? e.message : "打开文件选择器失败", "destructive");
        return;
      }
    }
    pickAppTargetRef.current = null;
    if (opts?.forBypassApps) {
      bypassAppInputRef.current?.focus();
      showMsg("请在输入框中粘贴可执行文件路径或进程名称", "warning");
      return;
    }
    if (opts?.directSeries) {
      openEditSeriesDialog(opts.directSeries);
    }
    setManualPathOpen(true);
    setManualAppName(opts?.preferredName || "");
  };

  // --- Global & Clash Controls ---
  const handleToggleClashEnabled = async (enabled: boolean) => {
    try {
      await api("/api/clash/toggle", "POST", { enabled });
      await refreshStatus();
    } catch (e) {
      showMsg(e instanceof Error ? e.message : "切换失败", "destructive");
    }
  };

  const handleChangeClashMode = async (mode: ClashMode) => {
    try {
      await api("/api/clash/toggle", "POST", { mode });
      await refreshClashRulesAndStatus();
    } catch (e) {
      showMsg(e instanceof Error ? e.message : "切换模式失败", "destructive");
    }
  };

  const handleOptimizeAutoClash = async (silentSwitchMsg?: boolean) => {
    if (optimizingClash) return;
    setOptimizingClash(true);
    try {
      const res = await api<{
        ok: boolean;
        result?: {
          node_id: string;
          node_name: string;
          latency_ms: number;
          switched: boolean;
          tested_count: number;
        };
      }>("/api/clash/optimize", "POST", {});
      await refreshStatus();
      const r = res.result;
      if (r && !silentSwitchMsg) {
        showMsg(
          r.switched
            ? `智能优选已切换至 ${r.node_name} (${r.latency_ms}ms)`
            : `当前已是最佳可用节点 ${r.node_name} (${r.latency_ms}ms)`
        );
      }
    } catch (e) {
      if (!silentSwitchMsg) {
        showMsg(e instanceof Error ? e.message : "智能优选节点失败", "destructive");
      }
    } finally {
      setOptimizingClash(false);
    }
  };

  const handleSelectClashNode = async (nodeId: string) => {
    if (nodeId === "__auto__" && clashSelectedId === "__auto__") {
      void handleOptimizeAutoClash();
      return;
    }
    try {
      await api("/api/clash/toggle", "POST", { selected_node_id: nodeId });
      await refreshStatus();
      if (nodeId === "__auto__") {
        void handleOptimizeAutoClash(true);
      }
    } catch (e) {
      showMsg(e instanceof Error ? e.message : "切换节点失败", "destructive");
    }
  };

  const handleImportSubscription = async (opts: {
    name?: string;
    url?: string;
    content?: string;
    import_local?: boolean;
  }) => {
    setImportingSub(true);
    try {
      const res = await api<{
        ok: boolean;
        added_count: number;
        subscription?: ClashSubscription;
      }>("/api/clash/subscriptions", "POST", opts);
      setSubDialogOpen(false);
      setSubNameInput("");
      setSubUrlInput("");
      setSubContentInput("");
      setQuickImportInput("");
      setClashRegion("all");
      setClashQuery("");
      await loadInit();
      showMsg(
        res.subscription?.name
          ? `已导入并切换至「${res.subscription.name}」（${res.added_count} 个节点）`
          : `已导入 ${res.added_count} 个节点`,
        "success"
      );
    } catch (e) {
      showMsg(e instanceof Error ? e.message : "导入失败", "destructive");
    } finally {
      setImportingSub(false);
    }
  };

  const handleSwitchSubscription = async (sub: ClashSubscription) => {
    if (sub.id === activeSubId || switchingSubId) return;
    setSwitchingSubId(sub.id);
    try {
      await api("/api/clash/toggle", "POST", { active_sub_id: sub.id });
      setClashRegion("all");
      setClashQuery("");
      await loadInit();
      showMsg(`已切换至订阅「${sub.name}」（${sub.node_count} 个节点）`, "success");
    } catch (e) {
      showMsg(e instanceof Error ? e.message : "切换订阅失败", "destructive");
    } finally {
      setSwitchingSubId(null);
    }
  };

  const handleRefreshSubscription = async (id: string) => {
    setRefreshingSubId(id);
    try {
      const res = await api<{ ok: boolean; node_count: number }>("/api/clash/subscriptions/refresh", "POST", { id });
      await loadInit();
      showMsg(`已更新 ${res.node_count} 个节点`, "success");
    } catch (e) {
      showMsg(e instanceof Error ? e.message : "刷新失败", "destructive");
    } finally {
      setRefreshingSubId(null);
    }
  };

  const handleDeleteSubscription = async (id: string) => {
    try {
      await api(`/api/clash/subscriptions?id=${encodeURIComponent(id)}`, "DELETE");
      await loadInit();
    } catch (e) {
      showMsg(e instanceof Error ? e.message : "删除失败", "destructive");
    }
  };

  const handleTestClashNodes = async (nodeId?: string) => {
    statusEpochRef.current += 1;
    setStatus((prev) => {
      if (!prev) return prev;
      return {
        ...prev,
        config: {
          ...prev.config,
          clash: {
            ...prev.config.clash,
            nodes: prev.config.clash.nodes.map((n) =>
              !nodeId || n.id === nodeId ? { ...n, latency_ms: 0, last_checked_at: "" } : n
            ),
          },
        },
      };
    });

    if (nodeId) {
      setTestingClashNodeId(nodeId);
    } else {
      setTestingClashAll(true);
    }

    let pollTimer: number | null = null;
    if (!nodeId) {
      pollTimer = window.setInterval(() => {
        void refreshStatus();
      }, 200);
    }

    try {
      await api("/api/clash/test", "POST", nodeId ? { node_id: nodeId } : {});
      await refreshStatus();
    } catch (e) {
      showMsg(e instanceof Error ? e.message : "测速失败", "destructive");
    } finally {
      if (pollTimer !== null) {
        window.clearInterval(pollTimer);
      }
      setTestingClashAll(false);
      setTestingClashNodeId(null);
    }
  };

  // --- Clash Custom Rules Actions ---
  const openRuleEditorDialog = (initialTab: RuleEditorTab = "visual") => {
    setRuleBatchDraft(serializeCustomRulesToText(clashCustomRules));
    setCnDomainsDraft(cnDomains.join("\n"));
    setRuleEditorTab(initialTab);
    setRuleEditorOpen(true);
  };

  const handleSwitchRuleEditorTab = (tab: RuleEditorTab) => {
    if (tab === "yaml") {
      setRuleBatchDraft(serializeCustomRulesToText(clashCustomRules));
    } else if (tab === "cn") {
      setCnDomainsDraft(cnDomains.join("\n"));
    }
    setRuleEditorTab(tab);
  };

  const handleSaveCNDomains = async () => {
    setSavingCNDomains(true);
    try {
      const res = await api<ClashRulesResponse>("/api/clash/rules", "POST", {
        cn_domains_text: cnDomainsDraft,
      });
      const nextList = Array.isArray(res.cn_domains) ? res.cn_domains : [];
      setCnDomains(nextList);
      setCnDomainsCustomized(Boolean(res.cn_domains_customized));
      setCnDomainsDraft(nextList.join("\n"));
      if (res.rules) setMergedRules(res.rules);
      setRuleEditorOpen(false);
      await refreshClashRulesAndStatus();
      showMsg(
        nextList.length > 0 ? `已保存大陆域名兜底列表 (${nextList.length} 条)` : "已清空大陆域名兜底列表",
        "success"
      );
    } catch (err) {
      showMsg(err instanceof Error ? err.message : "保存大陆域名失败", "destructive");
    } finally {
      setSavingCNDomains(false);
    }
  };

  const handleResetCNDomains = async () => {
    setSavingCNDomains(true);
    try {
      const res = await api<ClashRulesResponse>("/api/clash/rules", "POST", {
        reset_cn_domains: true,
      });
      const nextList = Array.isArray(res.cn_domains) ? res.cn_domains : [];
      setCnDomains(nextList);
      setCnDomainsCustomized(false);
      setCnDomainsDraft(nextList.join("\n"));
      if (res.rules) setMergedRules(res.rules);
      await refreshClashRulesAndStatus();
      showMsg(`已恢复默认大陆域名列表 (${nextList.length} 条)`, "success");
    } catch (err) {
      showMsg(err instanceof Error ? err.message : "恢复默认失败", "destructive");
    } finally {
      setSavingCNDomains(false);
    }
  };

  const handleCreateClashRule = async (e?: React.FormEvent) => {
    if (e) e.preventDefault();
    if (!newRuleValue.trim()) {
      showMsg("请输入规则匹配内容", "destructive");
      return;
    }
    setSavingClashRule(true);
    try {
      await api("/api/clash/rules", "POST", {
        position: newRulePosition,
        type: newRuleType,
        value: newRuleValue.trim(),
        action: newRuleAction,
      });
      setNewRuleValue("");
      await refreshClashRulesAndStatus();
    } catch (err) {
      showMsg(err instanceof Error ? err.message : "添加规则失败", "destructive");
    } finally {
      setSavingClashRule(false);
    }
  };

  const handleToggleClashRule = async (id: string, enabled: boolean) => {
    try {
      await api("/api/clash/rules", "POST", { id, enabled });
      await refreshClashRulesAndStatus();
    } catch (err) {
      showMsg(err instanceof Error ? err.message : "更新规则失败", "destructive");
    }
  };

  const handleUpdateClashRuleAction = async (id: string, action: ClashRuleAction) => {
    try {
      await api("/api/clash/rules", "POST", { id, action });
      await refreshClashRulesAndStatus();
    } catch (err) {
      showMsg(err instanceof Error ? err.message : "更新策略失败", "destructive");
    }
  };

  const handleUpdateClashRulePosition = async (id: string, position: ClashRulePosition) => {
    try {
      await api("/api/clash/rules", "POST", { id, position });
      await refreshClashRulesAndStatus();
    } catch (err) {
      showMsg(err instanceof Error ? err.message : "更新位置失败", "destructive");
    }
  };

  const handleDeleteClashRule = async (id: string) => {
    try {
      await api(`/api/clash/rules?id=${encodeURIComponent(id)}`, "DELETE");
      await refreshClashRulesAndStatus();
    } catch (err) {
      showMsg(err instanceof Error ? err.message : "删除规则失败", "destructive");
    }
  };

  const handleMoveClashRule = async (id: string, dir: -1 | 1) => {
    const idx = clashCustomRules.findIndex((r) => r.id === id);
    const targetIdx = idx + dir;
    if (idx < 0 || targetIdx < 0 || targetIdx >= clashCustomRules.length) return;
    const ids = clashCustomRules.map((r) => r.id);
    const [moved] = ids.splice(idx, 1);
    ids.splice(targetIdx, 0, moved);
    try {
      await api("/api/clash/rules", "POST", { ordered_ids: ids });
      await refreshClashRulesAndStatus();
    } catch (err) {
      showMsg(err instanceof Error ? err.message : "调整顺序失败", "destructive");
    }
  };

  const handleSaveBatchRules = async () => {
    setSavingRuleBatch(true);
    try {
      await api("/api/clash/rules", "POST", { batch_text: ruleBatchDraft });
      setRuleEditorOpen(false);
      await refreshClashRulesAndStatus();
      showMsg("已保存规则", "success");
    } catch (err) {
      showMsg(err instanceof Error ? err.message : "解析规则失败", "destructive");
    } finally {
      setSavingRuleBatch(false);
    }
  };

  const handleToggleMaster = async (enabled: boolean) => {
    try {
      await api("/api/toggle", "POST", { enabled });
      await refreshStatus();
    } catch (e) {
      showMsg(e instanceof Error ? e.message : "切换失败", "destructive");
    }
  };

  const requestPrivilegeChange = (wantEnable: boolean, opts?: { enableTunAfter?: boolean }): boolean => {
    const setPendingTun = () => {
      if (wantEnable && opts?.enableTunAfter) {
        try {
          window.sessionStorage.setItem(PENDING_TUN_AFTER_AUTH_KEY, "1");
        } catch {
          // ignore sessionStorage errors
        }
      }
    };
    if (window.webkit?.messageHandlers?.nativeBridge) {
      setPendingTun();
      setPrivPending(true);
      window.webkit.messageHandlers.nativeBridge.postMessage({
        action: "setPrivilege",
        enable: wantEnable,
      });
      return true;
    }
    if (hasWinNativeShell) {
      setPendingTun();
      setPrivPending(true);
      sendWinShellAction({
        action: "setPrivilege",
        enable: wantEnable,
      });
      return true;
    }
    if (!isWindows) {
      showMsg("请在桌面端 MyHomeIP.app 中开启授权", "warning");
      return false;
    }
    showMsg("请在 MyHomeIP 桌面客户端窗口或系统托盘菜单中切换管理员模式", "warning");
    return false;
  };

  const handleTogglePrivilege = async () => {
    const wantEnable = !(status?.privileged ?? false);
    requestPrivilegeChange(wantEnable);
  };

  const [togglingTun, setTogglingTun] = useState(false);

  const handleToggleTun = async (checked: boolean) => {
    if (!status?.privileged) {
      if (checked) {
        requestPrivilegeChange(true, { enableTunAfter: true });
      }
      return;
    }
    if (togglingTun) return;
    setTogglingTun(true);
    try {
      await api("/api/toggle", "POST", { tun_enabled: checked });
      await refreshStatus();
    } catch (e) {
      await refreshStatus();
      showMsg(e instanceof Error ? e.message : "TUN 模式开启失败", "destructive");
    } finally {
      setTogglingTun(false);
    }
  };

  const handleCleanShellProxy = async () => {
    try {
      await api("/api/clean-shell-proxy", "POST", {});
      await refreshStatus();
      showMsg("已清理旧代理环境变量", "success");
    } catch (e) {
      showMsg(e instanceof Error ? e.message : "清理失败", "destructive");
    }
  };

  // --- Series Actions ---
  const existingSeriesByPresetKey = useMemo(() => {
    const map = new Map<string, Series>();
    for (const s of seriesList) {
      const matched = resolveSeriesPreset(s.name, s.domains || []);
      if (matched && !map.has(matched.key)) {
        map.set(matched.key, s);
      }
    }
    return map;
  }, [seriesList]);

  const openNewSeriesDialog = (preset?: SeriesPreset) => {
    if (preset) {
      const existing = existingSeriesByPresetKey.get(preset.key);
      if (existing) {
        openEditSeriesDialog(existing);
        return;
      }
    }
    if (proxies.length === 0) {
      setActiveNav("nodes");
      setNodeDialogOpen(true);
      showMsg("请先添加住宅节点", "warning");
      return;
    }
    setSeriesEditId(null);
    setSeriesProxyId(proxies[0].id);
    setSeriesBackupProxyId("__none__");
    setSeriesFailMode("strict");
    setManualPathOpen(false);
    setManualAppPath("");
    setManualAppName("");
    if (preset) {
      setSeriesName(preset.name);
      setSeriesApps(
        matchPresetApps(preset, installedApps).filter(
          (item) => !findOwnerSeriesForApp(seriesList, item.app_path, null)
        )
      );
      setSeriesDomainsText(preset.domains.join("\n"));
    } else {
      setSeriesName("");
      setSeriesApps([]);
      setSeriesDomainsText("");
    }
    setSeriesDialogOpen(true);
  };

  const openEditSeriesDialog = (s: Series) => {
    setSeriesEditId(s.id);
    setSeriesName(s.name);
    setSeriesProxyId(s.proxy_id);
    setSeriesBackupProxyId(
      s.backup_proxy_id && s.backup_proxy_id !== s.proxy_id ? s.backup_proxy_id : "__none__"
    );
    setSeriesFailMode(s.fail_mode === "fallback_proxy" ? "fallback_proxy" : "strict");
    setSeriesApps(s.apps || []);
    setSeriesDomainsText((s.domains || []).join("\n"));
    setManualPathOpen(false);
    setManualAppPath("");
    setManualAppName("");
    setSeriesDialogOpen(true);
  };

  const dialogSeriesAnalysis = useMemo(
    () =>
      analyzeSeriesApps(
        resolveSeriesPreset(seriesName, parsedSeriesDomains),
        seriesApps,
        installedApps
      ),
    [installedApps, parsedSeriesDomains, seriesApps, seriesName]
  );

  const addManualPathToSeriesDraft = () => {
    const cleanPath = manualAppPath.trim().replace(/^["']+|["']+$/g, "");
    if (!cleanPath) {
      showMsg("请输入应用程序安装路径", "warning");
      return;
    }
    const inferredName =
      manualAppName.trim() ||
      cleanPath
        .replace(/[\\/]+$/, "")
        .split(/[\\/]/)
        .pop()
        ?.replace(/\.(app|exe|lnk)$/i, "") ||
      "App";
    const owner = findOwnerSeriesForApp(seriesList, cleanPath, seriesEditId);
    if (owner) {
      showMsg(`应用「${inferredName}」已关联在模板「${owner.name}」中，请勿重复绑定`, "warning");
      return;
    }
    setInstalledApps((prev) =>
      prev.some((a) => normalizeAppPathKey(a.path) === normalizeAppPathKey(cleanPath))
        ? prev
        : [{ name: inferredName, path: cleanPath }, ...prev]
    );
    setSeriesApps((prev) => {
      const filtered = prev.filter(
        (a) => normalizeAppPathKey(a.app_path) !== normalizeAppPathKey(cleanPath)
      );
      return [...filtered, { app_name: inferredName, app_path: cleanPath }];
    });
    setManualAppPath("");
    setManualAppName("");
    setManualPathOpen(false);
  };

  const handleQuickLinkSeriesApp = async (s: Series, appItem: SeriesApp) => {
    const exists = (s.apps || []).some(
      (a) => normalizeAppPathKey(a.app_path) === normalizeAppPathKey(appItem.app_path)
    );
    if (exists) return;
    const owner = findOwnerSeriesForApp(seriesList, appItem.app_path, s.id);
    if (owner) {
      showMsg(`应用「${appItem.app_name}」已关联在模板「${owner.name}」中，请勿重复绑定`, "warning");
      return;
    }
    try {
      await api("/api/series", "POST", {
        id: s.id,
        name: s.name,
        proxy_id: s.proxy_id,
        backup_proxy_id: s.backup_proxy_id || "",
        fail_mode: s.fail_mode || "strict",
        enabled: s.enabled,
        apps: [...(s.apps || []), appItem],
        domains: s.domains || [],
      });
      await refreshStatus();
      showMsg(`已为「${s.name}」关联 ${appItem.app_name}`, "success");
    } catch (e) {
      showMsg(e instanceof Error ? e.message : "关联应用失败", "destructive");
    }
  };

  const handleQuickUnlinkSeriesApp = async (s: Series, appPath: string, appName: string) => {
    const nextApps = (s.apps || []).filter(
      (a) => a.app_path.toLowerCase() !== appPath.toLowerCase()
    );
    if (nextApps.length === 0 && (s.domains || []).length === 0) {
      showMsg("该模板暂无域名规则，至少需保留 1 个关联应用", "warning");
      return;
    }
    try {
      await api("/api/series", "POST", {
        id: s.id,
        name: s.name,
        proxy_id: s.proxy_id,
        backup_proxy_id: s.backup_proxy_id || "",
        fail_mode: s.fail_mode || "strict",
        enabled: s.enabled,
        apps: nextApps,
        domains: s.domains || [],
      });
      await refreshStatus();
      showMsg(`已取消关联 ${appName}`, "success");
    } catch (e) {
      showMsg(e instanceof Error ? e.message : "取消关联失败", "destructive");
    }
  };

  const applyPresetToDialog = (preset: SeriesPreset) => {
    const existing = existingSeriesByPresetKey.get(preset.key);
    if (existing && existing.id !== seriesEditId) {
      if (!seriesEditId) {
        openEditSeriesDialog(existing);
        showMsg(`已存在「${existing.name}」，已切换为编辑`, "warning");
        return;
      }
      showMsg(`已存在「${existing.name}」，请勿合并重复预设`, "warning");
      return;
    }
    if (!seriesName.trim()) {
      setSeriesName(preset.name);
    }
    const matched = matchPresetApps(preset, installedApps).filter(
      (item) => !findOwnerSeriesForApp(seriesList, item.app_path, seriesEditId)
    );
    setSeriesApps((prev) => {
      const next = [...prev];
      for (const item of matched) {
        if (!next.some((x) => normalizeAppPathKey(x.app_path) === normalizeAppPathKey(item.app_path))) {
          next.push(item);
        }
      }
      return next;
    });
    const merged = Array.from(new Set([...parseDomainInput(seriesDomainsText), ...preset.domains]));
    setSeriesDomainsText(merged.join("\n"));
  };

  const addAppToSeriesDraft = () => {
    if (!seriesAppPicker) return;
    const found = installedApps.find((a) => a.path === seriesAppPicker);
    const name =
      found?.name ||
      seriesAppPicker
        .replace(/[\\/]+$/, "")
        .split(/[\\/]/)
        .pop()
        ?.replace(/\.(app|exe|lnk)$/i, "") ||
      "App";
    const owner = findOwnerSeriesForApp(seriesList, seriesAppPicker, seriesEditId);
    if (owner) {
      showMsg(`应用「${name}」已关联在模板「${owner.name}」中，请勿重复绑定`, "warning");
      return;
    }
    setSeriesApps((prev) =>
      prev.some((a) => normalizeAppPathKey(a.app_path) === normalizeAppPathKey(seriesAppPicker))
        ? prev
        : [...prev, { app_name: name, app_path: seriesAppPicker }]
    );
  };

  const handleSaveSeries = async () => {
    if (!seriesName.trim()) {
      showMsg("请填写模板名称", "destructive");
      return;
    }
    if (!seriesProxyId) {
      showMsg("请选择目标住宅节点", "destructive");
      return;
    }
    if (seriesApps.length === 0 && parsedSeriesDomains.length === 0) {
      showMsg("请至少添加 1 个应用或 1 条域名", "destructive");
      return;
    }
    const existing = seriesEditId ? seriesList.find((x) => x.id === seriesEditId) : undefined;
    const conflictMsg = findSeriesConflict(seriesList, {
      id: seriesEditId,
      name: seriesName.trim(),
      enabled: existing ? existing.enabled : true,
      apps: seriesApps,
      domains: parsedSeriesDomains,
    });
    if (conflictMsg) {
      showMsg(conflictMsg, "destructive");
      return;
    }
    setSavingSeries(true);
    try {
      const cleanBackup =
        seriesBackupProxyId && seriesBackupProxyId !== "__none__" && seriesBackupProxyId !== seriesProxyId
          ? seriesBackupProxyId
          : "";
      await api("/api/series", "POST", {
        id: seriesEditId || "",
        name: seriesName.trim(),
        proxy_id: seriesProxyId,
        backup_proxy_id: cleanBackup,
        fail_mode: seriesFailMode,
        enabled: existing ? existing.enabled : true,
        apps: seriesApps,
        domains: parsedSeriesDomains,
      });
      setSeriesDialogOpen(false);
      await refreshStatus();
      showMsg(`已保存「${seriesName.trim()}」`, "success");
    } catch (e) {
      showMsg(e instanceof Error ? e.message : "保存失败", "destructive");
    } finally {
      setSavingSeries(false);
    }
  };

  const handleToggleSeries = async (s: Series, enabled: boolean) => {
    try {
      await api("/api/series", "POST", {
        id: s.id,
        name: s.name,
        proxy_id: s.proxy_id,
        backup_proxy_id: s.backup_proxy_id || "",
        fail_mode: s.fail_mode || "strict",
        enabled,
        apps: s.apps || [],
        domains: s.domains || [],
      });
      await refreshStatus();
    } catch (e) {
      showMsg(e instanceof Error ? e.message : "更新失败", "destructive");
    }
  };

  const handleChangeSeriesProxy = async (s: Series, nextProxyId: string) => {
    try {
      const nextBackup =
        s.backup_proxy_id && s.backup_proxy_id !== nextProxyId ? s.backup_proxy_id : "";
      await api("/api/series", "POST", {
        id: s.id,
        name: s.name,
        proxy_id: nextProxyId,
        backup_proxy_id: nextBackup,
        fail_mode: s.fail_mode || "strict",
        enabled: s.enabled,
        apps: s.apps || [],
        domains: s.domains || [],
      });
      await refreshStatus();
    } catch (e) {
      showMsg(e instanceof Error ? e.message : "切换失败", "destructive");
    }
  };

  const handleDeleteSeries = async (id: string) => {
    try {
      await api(`/api/series?id=${encodeURIComponent(id)}`, "DELETE");
      await refreshStatus();
    } catch (e) {
      showMsg(e instanceof Error ? e.message : "删除失败", "destructive");
    }
  };

  const outdatedSeriesEntries = useMemo(() => {
    const out: Array<{ series: Series; missing: string[] }> = [];
    for (const s of seriesList) {
      const diff = findMissingPresetDomains(s);
      if (diff && diff.missing.length > 0) {
        out.push({ series: s, missing: diff.missing });
      }
    }
    return out;
  }, [seriesList]);

  const handleSyncSeriesPreset = async (s: Series, missing: string[]) => {
    if (missing.length === 0) return;
    setSyncingSeriesId(s.id);
    try {
      const mergedDomains = [...(s.domains || []), ...missing];
      await api("/api/series", "POST", {
        id: s.id,
        name: s.name,
        proxy_id: s.proxy_id,
        backup_proxy_id: s.backup_proxy_id || "",
        fail_mode: s.fail_mode || "strict",
        enabled: s.enabled,
        apps: s.apps || [],
        domains: mergedDomains,
      });
      await refreshStatus();
      showMsg(`已为「${s.name}」补齐 ${missing.length} 个预设域名`, "success");
    } catch (e) {
      showMsg(e instanceof Error ? e.message : "补齐失败", "destructive");
    } finally {
      setSyncingSeriesId(null);
    }
  };

  const handleSyncAllSeriesPresets = async () => {
    if (outdatedSeriesEntries.length === 0) return;
    setSyncingAllPresets(true);
    let totalAdded = 0;
    try {
      for (const item of outdatedSeriesEntries) {
        totalAdded += item.missing.length;
        await api("/api/series", "POST", {
          id: item.series.id,
          name: item.series.name,
          proxy_id: item.series.proxy_id,
          backup_proxy_id: item.series.backup_proxy_id || "",
          fail_mode: item.series.fail_mode || "strict",
          enabled: item.series.enabled,
          apps: item.series.apps || [],
          domains: [...(item.series.domains || []), ...item.missing],
        });
      }
      await refreshStatus();
      showMsg(
        `已为 ${outdatedSeriesEntries.length} 个模板共补齐 ${totalAdded} 个预设域名`,
        "success"
      );
    } catch (e) {
      showMsg(e instanceof Error ? e.message : "批量补齐失败", "destructive");
    } finally {
      setSyncingAllPresets(false);
    }
  };

  // --- Residential Node Actions ---
  const handleAuditProxy = async (id: string) => {
    setAuditingProxyId(id);
    try {
      const r = await api<{
        success: boolean;
        exit_ip?: string;
        country?: string;
        asn?: string;
        isp?: string;
        purity_grade?: string;
        summary?: string;
        error?: string;
      }>("/api/proxies/audit", "POST", { id });
      await refreshStatus();
      if (r.success) {
        const ispPart = [r.asn, r.isp].filter(Boolean).join(" ");
        showMsg(
          `${r.summary || "体检完成"}${ispPart ? ` (${ispPart})` : ""}`,
          r.purity_grade === "risk" ? "warning" : "success"
        );
      } else {
        showMsg(`体检失败：${r.error || "目标节点不可达"}`, "destructive");
      }
    } catch (e) {
      showMsg(e instanceof Error ? e.message : "纯净度体检失败", "destructive");
    } finally {
      setAuditingProxyId(null);
    }
  };

  const handleRunRouteSimulate = async () => {
    const raw = simTargetInput.trim();
    if (!raw) {
      showMsg("请输入要测试的域名、URL 或 IP 地址", "warning");
      return;
    }
    setSimRunning(true);
    try {
      const res = await api<RouteSimulateResponse>("/api/simulate", "POST", {
        target: raw,
        app_path: simAppPath === "__any__" ? "" : simAppPath,
      });
      setSimResult(res);
    } catch (e) {
      showMsg(e instanceof Error ? e.message : "分流测试失败", "destructive");
    } finally {
      setSimRunning(false);
    }
  };

  const handleTestProxy = async (id: string) => {
    setTestingProxyId(id);
    try {
      const r = await api<{
        success: boolean;
        exit_ip?: string;
        country?: string;
        colo?: string;
        latency_ms?: number;
        error?: string;
        hint?: string;
      }>("/api/proxies/test", "POST", { id });
      await refreshStatus();
      if (r.success) {
        const flag = countryCodeToFlag(r.country);
        const loc = formatCountryAndColoText(r.country, r.colo);
        const locBadge = [flag, loc].filter(Boolean).join(" ");
        showMsg(
          `出口 IP ${r.exit_ip}${locBadge ? ` (${locBadge})` : ""}，延迟 ${r.latency_ms}ms`,
          "success"
        );
      } else {
        showMsg(`测速失败：${r.hint || r.error || "目标节点不可达"}`, "destructive");
      }
    } catch (e) {
      showMsg(e instanceof Error ? e.message : "测速失败", "destructive");
    } finally {
      setTestingProxyId(null);
    }
  };

  const handleSaveProxy = async () => {
    if (!quickInput.trim()) {
      showMsg("请输入住宅代理信息", "destructive");
      return;
    }
    setSavingProxy(true);
    try {
      const res = await api<{ ok: boolean; id?: string }>("/api/proxies", "POST", {
        name: proxyName.trim(),
        quick_input: quickInput.trim(),
        protocol: proto,
      });
      setQuickInput("");
      setProxyName("");
      setNodeDialogOpen(false);
      if (res.id) {
        await handleTestProxy(res.id);
      } else {
        await refreshStatus();
      }
    } catch (e) {
      showMsg(e instanceof Error ? e.message : "保存失败", "destructive");
    } finally {
      setSavingProxy(false);
    }
  };

  const handleDeleteProxy = async (id: string) => {
    try {
      await api(`/api/proxies?id=${encodeURIComponent(id)}`, "DELETE");
      await refreshStatus();
    } catch (e) {
      showMsg(e instanceof Error ? e.message : "删除失败", "destructive");
    }
  };

  const handleClearStats = async () => {
    setClearingStats(true);
    try {
      await api("/api/stats/clear", "POST", {});
      await Promise.all([refreshStatus(), refreshMonitor()]);
      showMsg("已清空流量统计与监控记录", "success");
    } catch (e) {
      showMsg(e instanceof Error ? e.message : "清空失败", "destructive");
    } finally {
      setClearingStats(false);
    }
  };

  const handleCloseConnection = async (id: string) => {
    setClosingConnId(id);
    try {
      await api(`/api/monitor/connections?id=${encodeURIComponent(id)}`, "DELETE");
      await refreshMonitor();
      showMsg("已断开该连接", "success");
    } catch (e) {
      showMsg(e instanceof Error ? e.message : "断开连接失败", "destructive");
    } finally {
      setClosingConnId(null);
    }
  };

  const openConnDetail = (conn: ActiveConnectionItem) => {
    setSelectedConnId(conn.id);
    setInspectedConn(conn);
  };

  const closeConnDetail = () => {
    setSelectedConnId(null);
    setInspectedConn(null);
  };

  const handleCheckUpdate = async (opts?: { silent?: boolean }) => {
    setCheckingUpdate(true);
    try {
      const res = await api<UpdateStatus>("/api/update/check", "POST", {});
      updatePollRef.current.invalidateInFlight();
      applyIncomingUpdateStatus(res);
      if (!opts?.silent) {
        if (res.error) {
          showMsg(res.error, "destructive");
        } else if (res.has_update && res.latest_version) {
          showMsg(`发现新版本 v${res.latest_version}`, "success");
        } else {
          showMsg(`当前已是最新版本 v${res.current_version}`, "success");
        }
      }
    } catch (e) {
      if (!opts?.silent) {
        showMsg(e instanceof Error ? e.message : "检查更新失败", "destructive");
      }
    } finally {
      setCheckingUpdate(false);
    }
  };

  const currentUpdateVer = updateInfo?.current_version || status?.version || "3.0.10";
  const availableReleases = updateInfo?.releases || [];
  const hasCurrentInReleases = useMemo(
    () => availableReleases.some((r) => r.version === currentUpdateVer),
    [availableReleases, currentUpdateVer]
  );

  const openUpdateDialog = () => {
    setSelectedUpdateVersion("");
    setUpdateDialogOpen(true);
    const nowUnix = Math.floor(Date.now() / 1000);
    const cacheStale =
      !updateInfo?.last_checked_at ||
      !updateInfo?.last_checked_unix ||
      nowUnix - updateInfo.last_checked_unix >= 60 ||
      !hasCurrentInReleases ||
      Boolean(updateInfo?.error);
    if (cacheStale && !checkingUpdate && !isUpdatePipelineActive) {
      void handleCheckUpdate({ silent: true });
    }
  };

  const handleApplyUpdate = async (targetVer?: string) => {
    setApplyingUpdate(true);
    updatePollRef.current.invalidateInFlight();
    try {
      const payload = targetVer ? { target_version: targetVer } : {};
      const res = await api<UpdateStatus>("/api/update/apply", "POST", payload);
      updatePollRef.current.invalidateInFlight();
      applyIncomingUpdateStatus(res);
    } catch (e) {
      setApplyingUpdate(false);
      showMsg(e instanceof Error ? e.message : "启动更新失败", "destructive");
    }
  };

  const behindVersionCount =
    updateInfo?.behind_count ??
    availableReleases.filter((r) => compareSemVerStrings(r.version, currentUpdateVer) > 0).length;
  const effectiveTargetVersion = useMemo(() => {
    if (
      selectedUpdateVersion &&
      (selectedUpdateVersion === currentUpdateVer ||
        availableReleases.some((r) => r.version === selectedUpdateVersion))
    ) {
      return selectedUpdateVersion;
    }
    const highestNewer = availableReleases.find(
      (r) => compareSemVerStrings(r.version, currentUpdateVer) > 0
    );
    if (highestNewer) {
      return highestNewer.version;
    }
    if (
      updateInfo?.latest_version &&
      compareSemVerStrings(updateInfo.latest_version, currentUpdateVer) > 0
    ) {
      return updateInfo.latest_version;
    }
    return currentUpdateVer;
  }, [availableReleases, currentUpdateVer, selectedUpdateVersion, updateInfo?.latest_version]);

  const selectedTargetRelease = useMemo(
    () => availableReleases.find((r) => r.version === effectiveTargetVersion) || null,
    [availableReleases, effectiveTargetVersion]
  );

  const targetVersionCompare = selectedTargetRelease
    ? compareSemVerStrings(selectedTargetRelease.version, currentUpdateVer)
    : effectiveTargetVersion !== currentUpdateVer
      ? compareSemVerStrings(effectiveTargetVersion, currentUpdateVer)
      : 0;

  const displayedDeltaReleases = useMemo(() => {
    if (availableReleases.length === 0) return [];
    if (selectedTargetRelease && targetVersionCompare > 0) {
      const span = availableReleases.filter(
        (r) =>
          compareSemVerStrings(r.version, currentUpdateVer) > 0 &&
          compareSemVerStrings(r.version, selectedTargetRelease.version) <= 0
      );
      if (span.length > 0) return span;
    }
    return selectedTargetRelease ? [selectedTargetRelease] : [];
  }, [availableReleases, currentUpdateVer, selectedTargetRelease, targetVersionCompare]);

  const handleOpenConfigDir = async () => {
    if (window.__MYHOMEIP_WIN_SHELL__ && window.chrome?.webview) {
      window.chrome.webview.postMessage(JSON.stringify({ action: "openConfigDir" }));
      return;
    }
    if (window.webkit?.messageHandlers?.nativeBridge) {
      window.webkit.messageHandlers.nativeBridge.postMessage({ action: "openConfigDir" });
      return;
    }
    try {
      const res = await api<{ opened: boolean; config_dir: string }>(
        "/api/system/open-config-dir",
        "POST",
        {}
      );
      if (!res.opened && res.config_dir) {
        await navigator.clipboard?.writeText(res.config_dir).catch(() => {});
        showMsg(`配置目录路径已复制：${res.config_dir}`, "success");
      }
    } catch (e) {
      showMsg(e instanceof Error ? e.message : "打开配置目录失败", "destructive");
    }
  };

  const handleClearSystemCache = async () => {
    setClearingCache(true);
    try {
      if (window.webkit?.messageHandlers?.nativeBridge) {
        window.webkit.messageHandlers.nativeBridge.postMessage({ action: "clearWebCache" });
      }
      const res = await api<{
        freed_bytes: number;
        freed_text: string;
        cache_bytes: number;
        cache_text: string;
      }>("/api/system/cache", "POST", {});
      setSystemCacheBytes(res.cache_bytes || 0);
      setSystemCacheText(res.cache_text || "");
      if (res.freed_bytes > 0) {
        showMsg(`已清理本地缓存，释放 ${res.freed_text}`, "success");
      } else {
        showMsg(
          isWindows
            ? "已清理运行缓存（占用中的界面缓存将在下次启动时自动清空）"
            : "本地缓存已清理干净",
          "success"
        );
      }
    } catch (e) {
      showMsg(e instanceof Error ? e.message : "清理缓存失败", "destructive");
    } finally {
      setClearingCache(false);
    }
  };

  // --- Settings Actions ---
  const bypassEntries = status?.config.bypass_entries || [
    "127.0.0.1",
    "localhost",
    "*.local",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "100.64.0.0/10",
  ];
  const bypassCustomized = Boolean(status?.config.bypass_customized);
  const bypassApps = useMemo(() => status?.config.bypass_apps || [], [status?.config.bypass_apps]);
  const autoTransitIntervalMin = status?.config.auto_transit_interval_min || 10;
  const directDNSMode: DirectDNSMode = status?.config.direct_dns_mode || "auto";
  const engineCore: EngineCore =
    status?.engine_core === "sing-box" ||
    (!status?.engine_core && status?.config.engine_core === "sing-box")
      ? "sing-box"
      : "traffic-box";

  const normalizeBypassAppKey = useCallback((rawPath: string): string => {
    const trimmed = rawPath.trim().replace(/^['"]+|['"]+$/g, "");
    if (!trimmed) return "";
    if (!/[/\\:]/.test(trimmed)) {
      const stem = trimmed.toLowerCase().replace(/\.(app|exe)$/i, "");
      return stem ? `proc:${stem}` : "";
    }
    const isWinPath = trimmed.includes("\\") || /^[a-zA-Z]:/.test(trimmed) || /\.exe$/i.test(trimmed);
    if (isWinPath) {
      return `path:${trimmed.replace(/\//g, "\\").replace(/\\+$/, "").toLowerCase()}`;
    }
    let clean = trimmed.replace(/\/+$/, "");
    const appIdx = clean.toLowerCase().indexOf(".app/");
    if (appIdx >= 0) {
      clean = clean.slice(0, appIdx + 4);
    }
    return clean ? `path:${clean.toLowerCase()}` : "";
  }, []);

  const bypassAppKeySet = useMemo(() => {
    const set = new Set<string>();
    for (const item of bypassApps) {
      const k = normalizeBypassAppKey(item.app_path);
      if (k) set.add(k);
    }
    return set;
  }, [bypassApps, normalizeBypassAppKey]);

  const availableBypassInstalledApps = useMemo(
    () => installedApps.filter((a) => !bypassAppKeySet.has(normalizeBypassAppKey(a.path))),
    [installedApps, bypassAppKeySet, normalizeBypassAppKey]
  );

  const inspectedConnBypassTarget = useMemo(() => {
    if (!inspectedConn) return null;
    const rawIcon = (inspectedConn.source_icon || "").trim();
    const rawProc = (inspectedConn.process_path || "").trim();
    const rawApp = (inspectedConn.source_app || "").trim();
    let candidatePath = "";
    if (rawIcon && /[/\\:]/.test(rawIcon)) {
      candidatePath = rawIcon;
    } else if (rawProc) {
      candidatePath = rawProc;
    } else if (rawApp && rawApp !== "本机进程" && rawApp !== "系统进程") {
      candidatePath = rawApp;
    }
    if (!candidatePath) return null;
    const key = normalizeBypassAppKey(candidatePath);
    if (!key) return null;
    const fallbackName =
      candidatePath
        .replace(/[\\/]+$/, "")
        .split(/[\\/]/)
        .pop()
        ?.replace(/\.(app|exe)$/i, "") || candidatePath;
    const displayName =
      rawApp && rawApp !== "本机进程" && rawApp !== "系统进程" ? rawApp : fallbackName;
    return {
      app_name: displayName,
      app_path: candidatePath,
      alreadyAdded: bypassAppKeySet.has(key),
    };
  }, [inspectedConn, bypassAppKeySet, normalizeBypassAppKey]);

  const inspectedConnHostBypassTarget = useMemo(() => {
    if (!inspectedConn) return null;
    const cleanCandidate = (raw?: string): string => {
      let s = (raw || "").trim().toLowerCase().replace(/\.$/, "");
      if (!s) return "";
      if (s.startsWith("[")) {
        const endIdx = s.indexOf("]");
        if (endIdx > 1) s = s.slice(1, endIdx);
      } else if (s.indexOf(":") > 0 && s.indexOf(":") === s.lastIndexOf(":")) {
        s = s.slice(0, s.indexOf(":"));
      }
      return s;
    };
    const isIgnoredAddr = (addr: string): boolean => {
      if (!addr) return true;
      if (addr === "localhost" || addr === "::1" || addr.endsWith(".local")) return true;
      if (
        addr.startsWith("127.") ||
        addr.startsWith("0.") ||
        addr.startsWith("198.18.") ||
        addr.startsWith("198.19.") ||
        addr.startsWith("fe80:")
      ) {
        return true;
      }
      return false;
    };
    const isIPv4 = (s: string) => /^\d{1,3}(\.\d{1,3}){3}$/.test(s);
    const isIP = (s: string) => isIPv4(s) || s.includes(":");

    const hostCand = cleanCandidate(inspectedConn.host);
    const ipCand = cleanCandidate(inspectedConn.dest_ip);
    let value = "";
    let kind: "domain" | "ip" = "domain";

    if (hostCand && !isIgnoredAddr(hostCand)) {
      value = hostCand;
      kind = isIP(hostCand) ? "ip" : "domain";
    } else if (ipCand && !isIgnoredAddr(ipCand)) {
      value = ipCand;
      kind = "ip";
    }
    if (!value) return null;

    const alreadyAdded = bypassEntries.some((rawEntry) => {
      const e = rawEntry.trim().toLowerCase().replace(/^\*\./, "").replace(/^\./, "").replace(/\.$/, "");
      if (!e || e.includes("/")) return false;
      if (e === value) return true;
      if (kind === "domain" && !isIP(e) && value.endsWith(`.${e}`)) {
        return true;
      }
      return false;
    });

    return { value, kind, alreadyAdded };
  }, [inspectedConn, bypassEntries]);

  const handleQuickAddBypassHost = async (target: string, kind: "domain" | "ip") => {
    const clean = target.trim();
    if (!clean) return;
    setSavingSettings(true);
    try {
      await api("/api/settings", "POST", { add_bypass: clean });
      await refreshStatus();
      showMsg(`已直连${kind === "ip" ? " IP" : "域名"}：${clean}`, "success");
    } catch (e) {
      showMsg(e instanceof Error ? e.message : "添加失败", "destructive");
    } finally {
      setSavingSettings(false);
    }
  };

  const handleAddBypassApp = async (entry?: { app_name?: string; app_path: string }) => {
    const rawPath = (entry ? entry.app_path : bypassAppInput).trim();
    if (!rawPath) {
      showMsg("请选择应用，或输入可执行文件路径与进程名", "warning");
      return;
    }
    setSavingSettings(true);
    try {
      await api("/api/settings", "POST", {
        add_bypass_app: {
          app_name: entry?.app_name?.trim() || "",
          app_path: rawPath,
        },
      });
      if (!entry) {
        setBypassAppInput("");
      }
      setBypassAppPicker("");
      await refreshStatus();
      const label =
        entry?.app_name?.trim() ||
        rawPath
          .replace(/^['"]+|['"]+$/g, "")
          .replace(/[\\/]+$/, "")
          .split(/[\\/]/)
          .pop() ||
        rawPath;
      showMsg(`已直连进程：${label}`, "success");
    } catch (e) {
      showMsg(e instanceof Error ? e.message : "添加失败", "destructive");
    } finally {
      setSavingSettings(false);
    }
  };

  const handleRemoveBypassApp = async (appPath: string, appName?: string) => {
    setSavingSettings(true);
    try {
      await api("/api/settings", "POST", { remove_bypass_app: appPath });
      await refreshStatus();
      showMsg(`已移除：${appName || appPath}`, "success");
    } catch (e) {
      showMsg(e instanceof Error ? e.message : "移除失败", "destructive");
    } finally {
      setSavingSettings(false);
    }
  };

  const handleChangeAutoTransitInterval = async (minutes: number) => {
    const val = Math.round(minutes);
    if (!Number.isFinite(val) || val < 1 || val > 240) {
      showMsg("巡检间隔需设置在 1 ~ 240 分钟之间", "warning");
      return;
    }
    if (val === autoTransitIntervalMin) {
      setCustomIntervalDraft("");
      return;
    }
    setSavingSettings(true);
    try {
      await api("/api/settings", "POST", { auto_transit_interval_min: val });
      setCustomIntervalDraft("");
      await refreshStatus();
      showMsg(`已将智能优选检测间隔设为每 ${val} 分钟`, "success");
    } catch (e) {
      showMsg(e instanceof Error ? e.message : "保存失败", "destructive");
    } finally {
      setSavingSettings(false);
    }
  };

  const handleAddBypass = async () => {
    const raw = bypassInput.trim();
    if (!raw) {
      showMsg("请输入域名、IP 或网段", "warning");
      return;
    }
    setSavingSettings(true);
    try {
      await api("/api/settings", "POST", { add_bypass: raw });
      setBypassInput("");
      await refreshStatus();
      showMsg(`已添加直连：${raw}`, "success");
    } catch (e) {
      showMsg(e instanceof Error ? e.message : "添加失败", "destructive");
    } finally {
      setSavingSettings(false);
    }
  };

  const handleRemoveBypass = async (entry: string) => {
    setSavingSettings(true);
    try {
      await api("/api/settings", "POST", { remove_bypass: entry });
      await refreshStatus();
      showMsg(`已移除：${entry}`, "success");
    } catch (e) {
      showMsg(e instanceof Error ? e.message : "移除失败", "destructive");
    } finally {
      setSavingSettings(false);
    }
  };

  const openBypassBatchEditor = () => {
    if (bypassBatchMode) {
      setBypassBatchMode(false);
      return;
    }
    setBypassBatchDraft(bypassEntries.join("\n"));
    setBypassBatchMode(true);
  };

  const handleSaveBypassBatch = async () => {
    setSavingSettings(true);
    try {
      await api("/api/settings", "POST", { bypass_text: bypassBatchDraft });
      setBypassBatchMode(false);
      await refreshStatus();
      showMsg("已保存直连列表", "success");
    } catch (e) {
      showMsg(e instanceof Error ? e.message : "保存失败", "destructive");
    } finally {
      setSavingSettings(false);
    }
  };

  const handleResetBypass = async () => {
    setSavingSettings(true);
    try {
      await api("/api/settings", "POST", { reset_bypass: true });
      setBypassBatchMode(false);
      await refreshStatus();
      showMsg("已恢复默认直连列表", "success");
    } catch (e) {
      showMsg(e instanceof Error ? e.message : "恢复默认失败", "destructive");
    } finally {
      setSavingSettings(false);
    }
  };

  const handleToggleAutoStart = async (next: boolean) => {
    setStatus((prev) => (prev ? { ...prev, auto_start: next } : prev));
    setSavingSettings(true);
    try {
      if (hasWinNativeShell) {
        sendWinShellAction({ action: "setAutoStart", enable: next });
      }
      await api("/api/settings", "POST", { auto_start: next });
      await refreshStatus();
      showMsg(
        next ? "已开启开机自动启动（登录系统时静默启动后台与托盘）" : "已关闭开机自动启动",
        "success"
      );
    } catch (e) {
      await refreshStatus();
      showMsg(e instanceof Error ? e.message : "设置开机启动失败", "destructive");
    } finally {
      setSavingSettings(false);
    }
  };

  const handleToggleSystemProxy = async (next: boolean) => {
    setSavingSettings(true);
    try {
      await api("/api/settings", "POST", { set_system_proxy: next });
      await refreshStatus();
      showMsg(next ? "已开启自动接管系统代理" : "已关闭系统代理接管", "success");
    } catch (e) {
      showMsg(e instanceof Error ? e.message : "设置失败", "destructive");
    } finally {
      setSavingSettings(false);
    }
  };

  const handleChangeEngineCore = async (core: EngineCore) => {
    if (core === engineCore) return;
    setSavingSettings(true);
    try {
      await api("/api/settings", "POST", { engine_core: core });
      await Promise.all([refreshStatus(), refreshMonitor()]);
      showMsg(`代理内核已切换为 ${core}`, "success");
    } catch (e) {
      showMsg(e instanceof Error ? e.message : "切换代理内核失败", "destructive");
    } finally {
      setSavingSettings(false);
    }
  };

  const handleChangeDirectDNSMode = async (mode: DirectDNSMode) => {
    if (mode === directDNSMode) return;
    setSavingSettings(true);
    try {
      await api("/api/settings", "POST", { direct_dns_mode: mode });
      await refreshStatus();
      const label = mode === "doh" ? "加密 DoH" : mode === "system" ? "系统 DNS" : "自动";
      showMsg(`直连 DNS 已切换为：${label}`, "success");
    } catch (e) {
      showMsg(e instanceof Error ? e.message : "设置失败", "destructive");
    } finally {
      setSavingSettings(false);
    }
  };

  const handleOptimizeAutoTransit = async (silentSwitchMsg?: boolean) => {
    if (optimizingTransit) return;
    if (clashNodes.length === 0) {
      showMsg("请先在「常规代理」导入订阅节点后再执行智能优选", "warning");
      return;
    }
    if (proxies.length === 0) {
      if (!silentSwitchMsg) {
        showMsg("请先添加至少一个家宽节点", "warning");
      }
      return;
    }
    setOptimizingTransit(true);
    try {
      const res = await api<{
        ok: boolean;
        results?: Array<{
          proxy_name: string;
          node_name: string;
          latency_ms: number;
          tested_count: number;
        }>;
      }>("/api/proxies/optimize-transit", "POST", {});
      await refreshStatus();
      const first = res.results?.[0];
      if (first) {
        showMsg(
          `智能优选完成：${first.node_name}（双跳 ${first.latency_ms} ms）`,
          "success"
        );
      } else if (!silentSwitchMsg) {
        showMsg("已完成前置优选检测", "success");
      }
    } catch (e) {
      showMsg(e instanceof Error ? e.message : "智能优选失败", "destructive");
    } finally {
      setOptimizingTransit(false);
    }
  };

  const handleSelectTransitMode = async (mode: TransitMode) => {
    if (mode === "custom") {
      setCustomTransitDraft(globalTransitURI || "");
      setCustomTransitDialogOpen(true);
      return;
    }
    if (mode === globalTransitMode) {
      if (mode === "auto") {
        void handleOptimizeAutoTransit();
      }
      return;
    }
    setSavingSettings(true);
    try {
      await api("/api/settings", "POST", {
        residential_transit_mode: mode,
        residential_transit_uri: "",
      });
      await refreshStatus();
      if (mode === "auto") {
        showMsg(`已开启智能优选前置（每 ${autoTransitIntervalMin} 分钟巡检），正在实测双跳最低延迟...`, "success");
        void handleOptimizeAutoTransit(true);
      } else {
        showMsg(
          mode === "direct" ? "家宽前置已切换为物理网卡直连" : "家宽前置已切换为跟随常规代理节点",
          "success"
        );
      }
    } catch (e) {
      showMsg(e instanceof Error ? e.message : "切换前置模式失败", "destructive");
    } finally {
      setSavingSettings(false);
    }
  };

  const handleSaveCustomTransitURI = async () => {
    const uri = customTransitDraft.trim();
    if (!uri) {
      showMsg("请输入独立前置节点 URI", "warning");
      return;
    }
    setSavingSettings(true);
    try {
      await api("/api/settings", "POST", {
        residential_transit_mode: "custom",
        residential_transit_uri: uri,
      });
      setCustomTransitDialogOpen(false);
      await refreshStatus();
      showMsg("已保存并启用独立前置节点", "success");
    } catch (e) {
      showMsg(e instanceof Error ? e.message : "保存前置节点失败", "destructive");
    } finally {
      setSavingSettings(false);
    }
  };

  const handleReloadDaemon = async () => {
    setReloadingDaemon(true);
    try {
      await api("/api/daemon/reload", "POST", {});
      await new Promise((r) => window.setTimeout(r, 1100));
      await Promise.all([refreshStatus(), refreshMonitor(), refreshUpdate()]);
      showMsg("守护服务已平滑重载", "success");
    } catch (e) {
      showMsg(e instanceof Error ? e.message : "重载守护服务失败", "destructive");
    } finally {
      setReloadingDaemon(false);
    }
  };

  const copyText = async (val: string, label: string) => {
    try {
      await navigator.clipboard.writeText(val);
      showMsg(`已复制${label}`, "success");
    } catch {
      showMsg("复制失败，请手动选中复制", "warning");
    }
  };

  const pinnedHits = stats?.pinned_hits || 0;
  const passHits = stats?.passthrough_hits || 0;
  const totalHits = pinnedHits + passHits;
  const pinnedRatio = totalHits > 0 ? Math.round((pinnedHits / totalHits) * 100) : 0;

  const healthWarnings = status?.health_warnings || [];
  const engineWarnings = healthWarnings.filter((w) => w.scope === "engine");
  const sysProxyWarnings = healthWarnings.filter((w) => w.scope === "system_proxy");
  const resWarnings = healthWarnings.filter((w) => w.scope === "residential");
  const clashWarnings = healthWarnings.filter((w) => w.scope === "clash");
  const tunWarnings = healthWarnings.filter((w) => w.scope === "tun");

  const hasEngineError = engineWarnings.length > 0;
  const hasSysProxyIssue = sysProxyWarnings.length > 0;
  const hasResError = resWarnings.length > 0;
  const hasClashError = clashWarnings.length > 0;

  // Node connectivity warnings for General Proxy ("clash") and Residential Lock ("residential")
  // live directly on their bottom-left status cards via hover tooltips rather than top notify banners.
  const bannerHealthWarnings: HealthWarning[] = (() => {
    const globalWarns = healthWarnings.filter(
      (w) => w.scope !== "residential" && w.scope !== "clash"
    );
    if (globalWarns.length > 0) {
      return globalWarns;
    }
    if (healthWarnings.length === 0 && status?.last_error) {
      return [
        {
          id: "legacy-last-error",
          level: status.singbox_running ? "warning" : "error",
          scope: "engine",
          message: status.last_error,
        },
      ];
    }
    return [];
  })();

  const getHealthActionLabel = (w: HealthWarning): string | null => {
    switch (w.action) {
      case "authorize":
        return privPending
          ? isWindows
            ? "提权中..."
            : "授权中..."
          : isWindows
            ? "启用管理员"
            : "开启授权";
      case "enable_sysproxy":
        return savingSettings ? "开启中..." : "恢复接管";
      case "switch_auto_transit":
        return savingSettings ? "切换中..." : "切换智能优选";
      case "optimize_transit":
        return optimizingTransit ? "优选检测中..." : "重新优选前置";
      case "switch_auto_clash":
        return optimizingClash ? "优选检测中..." : "切换自动优选";
      case "optimize_clash":
        return optimizingClash ? "优选检测中..." : "重新智能优选";
      case "test_proxy":
        return w.proxy_id && testingProxyId === w.proxy_id ? "测速中..." : "重新检测";
      case "open_clash":
        return activeNav === "clash" ? null : "切换节点";
      case "retry_tun":
        return togglingTun ? "开启中..." : "重试开启";
      case "reload":
        return status?.privileged || isWindows
          ? reloadingDaemon
            ? "重载中..."
            : "重新加载"
          : "刷新状态";
      default:
        return null;
    }
  };

  const handleHealthWarningAction = (w: HealthWarning) => {
    switch (w.action) {
      case "authorize":
        void handleTogglePrivilege();
        break;
      case "enable_sysproxy":
        void handleToggleSystemProxy(true);
        break;
      case "switch_auto_transit":
        void handleSelectTransitMode("auto");
        break;
      case "optimize_transit":
        void handleOptimizeAutoTransit();
        break;
      case "switch_auto_clash":
      case "optimize_clash":
        void handleOptimizeAutoClash();
        break;
      case "test_proxy":
        if (w.proxy_id) {
          void handleTestProxy(w.proxy_id);
        } else {
          setActiveNav("nodes");
        }
        break;
      case "open_clash":
        setActiveNav("clash");
        break;
      case "retry_tun":
        void handleToggleTun(true);
        break;
      case "reload":
        if (status?.privileged || isWindows) {
          void handleReloadDaemon();
        } else {
          void refreshStatus();
        }
        break;
    }
  };

  return (
    <div
      className={`flex h-screen w-screen overflow-hidden bg-background text-foreground select-none ${
        hasWinNativeShell && !winMaximized ? "border-t border-border/70" : ""
      }`}
    >
      {/* Left Sidebar */}
      <aside
        data-drag-region="true"
        className="flex w-[224px] shrink-0 flex-col border-r bg-muted/35 dark:bg-zinc-950/70"
      >
        {/* Traffic-light clearance + Brand */}
        <div
          data-drag-region="true"
          className={`flex shrink-0 items-center gap-2.5 px-4 ${
            hasMacNativeShell ? "pt-10 pb-4" : "h-12 mb-1.5"
          }`}
        >
          <div className="flex h-7 w-7 shrink-0 items-center justify-center rounded-lg bg-slate-900 text-emerald-400 shadow-sm ring-1 ring-white/10 dark:bg-emerald-500/15">
            <svg viewBox="0 0 24 24" className="h-4 w-4" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
              <path d="M12 2L4 5.5v6c0 5 3.4 9.3 8 10.5 4.6-1.2 8-5.5 8-10.5v-6L12 2z" />
              <path d="M8.5 12.5L12 9.5l3.5 3" className="text-white dark:text-emerald-300" />
            </svg>
          </div>
          <div className="flex min-w-0 items-center gap-1.5">
            <span className="text-sm font-semibold tracking-tight">MyHomeIP</span>
            {updateInfo?.has_update && updateInfo.latest_version ? (
              <button
                type="button"
                data-no-drag="true"
                onClick={openUpdateDialog}
                data-tip={`发现新版本 v${updateInfo.latest_version}`}
                data-tip-desc="点击查看更新说明并一键完成升级"
                className="inline-flex shrink-0 items-center gap-0.5 rounded bg-emerald-500/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-emerald-700 ring-1 ring-emerald-500/30 hover:bg-emerald-500/25 dark:text-emerald-400 transition-colors cursor-pointer"
              >
                <span>v{status?.version || "3.0.10"}</span>
                <ArrowUp className="h-2.5 w-2.5 stroke-[2.5]" />
              </button>
            ) : (
              <button
                type="button"
                data-no-drag="true"
                onClick={openUpdateDialog}
                data-tip="版本与更新检查"
                data-tip-desc="点击检查 GitHub Release 新版本"
                className="inline-flex shrink-0 items-center rounded bg-muted px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground hover:bg-muted/80 hover:text-foreground transition-colors cursor-pointer"
              >
                v{status?.version || "3.0.10"}
              </button>
            )}
          </div>
        </div>

        {/* Navigation */}
        <nav className="flex-1 space-y-1 px-2.5">
          <button
            type="button"
            onClick={() => setActiveNav("clash")}
            className={`flex w-full items-center justify-between rounded-lg px-3 py-2 text-xs font-medium transition-colors cursor-pointer ${
              activeNav === "clash"
                ? "bg-background text-foreground shadow-sm ring-1 ring-border"
                : "text-muted-foreground hover:bg-muted/70 hover:text-foreground"
            }`}
          >
            <span className="flex items-center gap-2.5">
              <Compass className="h-4 w-4" />
              常规代理
            </span>
            <Badge variant={activeNav === "clash" ? "secondary" : "outline"} className="px-1.5 py-0 text-[10px]">
              {clashNodes.length}
            </Badge>
          </button>

          <button
            type="button"
            onClick={() => setActiveNav("rules")}
            className={`flex w-full items-center justify-between rounded-lg px-3 py-2 text-xs font-medium transition-colors cursor-pointer ${
              activeNav === "rules"
                ? "bg-background text-foreground shadow-sm ring-1 ring-border"
                : "text-muted-foreground hover:bg-muted/70 hover:text-foreground"
            }`}
          >
            <span className="flex items-center gap-2.5">
              <ListFilter className="h-4 w-4" />
              规则
            </span>
            <Badge variant={activeNav === "rules" ? "secondary" : "outline"} className="px-1.5 py-0 text-[10px]">
              {status?.clash_total_rule_count ?? clashCustomRules.length}
            </Badge>
          </button>

          <button
            type="button"
            onClick={() => setActiveNav("series")}
            className={`flex w-full items-center justify-between rounded-lg px-3 py-2 text-xs font-medium transition-colors cursor-pointer ${
              activeNav === "series"
                ? "bg-background text-foreground shadow-sm ring-1 ring-border"
                : "text-muted-foreground hover:bg-muted/70 hover:text-foreground"
            }`}
          >
            <span className="flex items-center gap-2.5">
              <Layers className="h-4 w-4" />
              家宽模板
            </span>
            <Badge variant={activeNav === "series" ? "secondary" : "outline"} className="px-1.5 py-0 text-[10px]">
              {seriesList.length}
            </Badge>
          </button>

          <button
            type="button"
            onClick={() => setActiveNav("nodes")}
            className={`flex w-full items-center justify-between rounded-lg px-3 py-2 text-xs font-medium transition-colors cursor-pointer ${
              activeNav === "nodes"
                ? "bg-background text-foreground shadow-sm ring-1 ring-border"
                : "text-muted-foreground hover:bg-muted/70 hover:text-foreground"
            }`}
          >
            <span className="flex items-center gap-2.5">
              <Server className="h-4 w-4" />
              家宽节点
            </span>
            <Badge variant={activeNav === "nodes" ? "secondary" : "outline"} className="px-1.5 py-0 text-[10px]">
              {proxies.length}
            </Badge>
          </button>

          <button
            type="button"
            onClick={() => setActiveNav("monitor")}
            className={`flex w-full items-center justify-between rounded-lg px-3 py-2 text-xs font-medium transition-colors cursor-pointer ${
              activeNav === "monitor"
                ? "bg-background text-foreground shadow-sm ring-1 ring-border"
                : "text-muted-foreground hover:bg-muted/70 hover:text-foreground"
            }`}
          >
            <span className="flex items-center gap-2.5">
              <Activity className="h-4 w-4" />
              连接监控
            </span>
            <Badge
              variant={
                hasEngineError || hasResError
                  ? "destructive"
                  : hasSysProxyIssue || hasClashError
                    ? "warning"
                    : status?.config.enabled || clash?.enabled
                      ? "success"
                      : activeNav === "monitor"
                        ? "secondary"
                        : "outline"
              }
              className="px-1.5 py-0 text-[10px]"
            >
              {monitorData?.active_total ?? 0}
            </Badge>
          </button>

          <button
            type="button"
            onClick={() => setActiveNav("settings")}
            className={`flex w-full items-center justify-between rounded-lg px-3 py-2 text-xs font-medium transition-colors cursor-pointer ${
              activeNav === "settings"
                ? "bg-background text-foreground shadow-sm ring-1 ring-border"
                : "text-muted-foreground hover:bg-muted/70 hover:text-foreground"
            }`}
          >
            <span className="flex items-center gap-2.5">
              <Settings className="h-4 w-4" />
              设置
            </span>
          </button>
        </nav>

        {/* Bottom Control Groups: Outbound Routing vs Inbound Traffic Capture */}
        <div className="mt-auto space-y-2 p-2.5" data-no-drag="true">
          <div className="space-y-1">
            <div className="px-1 text-[10px] font-medium text-muted-foreground/85">代理分流</div>
            <Card className="shadow-none">
              <CardContent className="p-2.5 divide-y divide-border">
                {/* Outbound 1: General Proxy */}
                {(() => {
                  const clashEnabledWithNodes = Boolean(clash?.enabled && clashNodes.length > 0);
                  const clashHoverTitle = !clashEnabledWithNodes
                    ? undefined
                    : hasEngineError
                      ? "代理内核未运行"
                      : hasSysProxyIssue
                        ? "本机流量尚未接管"
                        : hasClashError
                          ? "常规代理节点连接异常"
                          : undefined;
                  const clashHoverDesc = !clashEnabledWithNodes
                    ? undefined
                    : hasEngineError
                      ? engineWarnings.map((w) => w.message).join("\n")
                      : hasSysProxyIssue
                        ? sysProxyWarnings.map((w) => w.message).join("\n")
                        : hasClashError
                          ? clashWarnings.map((w) => w.message).join("\n")
                          : undefined;
                  const clashNormalSubtitle = `${modeLabel(clashMode)} / ${clashSelectedNodeName}`;
                  return (
                    <div
                      className="space-y-0.5 pb-2"
                      data-tip={clashHoverTitle}
                      data-tip-desc={clashHoverDesc || undefined}
                      data-tip-side={clashHoverTitle ? "top" : undefined}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <div className="flex items-center gap-2 min-w-0">
                          <span
                            className={`h-2 w-2 rounded-full shrink-0 ${
                              !clashEnabledWithNodes
                                ? "bg-zinc-400/50"
                                : hasEngineError
                                  ? "bg-rose-500"
                                  : hasSysProxyIssue || hasClashError
                                    ? "bg-amber-500"
                                    : "bg-emerald-500"
                            }`}
                          />
                          <span className="text-xs font-semibold truncate">常规代理</span>
                        </div>
                        <span data-no-tip="true" className="inline-flex shrink-0">
                          <Switch
                            checked={!!clash?.enabled}
                            disabled={clashNodes.length === 0}
                            onCheckedChange={handleToggleClashEnabled}
                            aria-label="常规代理"
                          />
                        </span>
                      </div>
                      <div
                        onClick={
                          clashEnabledWithNodes && hasClashError
                            ? () => {
                                if (activeNav !== "clash") {
                                  setActiveNav("clash");
                                }
                                if (clashSelectedId === "__auto__") {
                                  void handleOptimizeAutoClash();
                                }
                              }
                            : undefined
                        }
                        data-tip={!clashHoverTitle && clashEnabledWithNodes ? clashNormalSubtitle : undefined}
                        data-tip-overflow={!clashHoverTitle && clashEnabledWithNodes ? "true" : undefined}
                        className={`pl-4 text-[10.5px] truncate ${
                          clashEnabledWithNodes && hasEngineError
                            ? "text-rose-600 dark:text-rose-400"
                            : clashEnabledWithNodes && (hasSysProxyIssue || hasClashError)
                              ? `text-amber-600 dark:text-amber-400${
                                  hasClashError
                                    ? " cursor-pointer hover:underline underline-offset-2"
                                    : ""
                                }`
                              : "text-muted-foreground"
                        }`}
                      >
                        {clashEnabledWithNodes
                          ? hasEngineError
                            ? "内核未运行"
                            : hasSysProxyIssue
                              ? "流量未接管"
                              : hasClashError
                                ? "节点连接异常"
                                : clashNormalSubtitle
                          : clashNodes.length === 0
                            ? "未导入订阅"
                            : "已关闭"}
                      </div>
                    </div>
                  );
                })()}

                {/* Outbound 2: Residential Series */}
                {(() => {
                  const resEnabled = Boolean(status?.config.enabled);
                  const resHoverTitle = !resEnabled
                    ? undefined
                    : hasEngineError
                      ? "代理内核未运行"
                      : hasResError
                        ? resWarnings.length > 1
                          ? `家宽节点连接异常（${resWarnings.length} 个节点）`
                          : "家宽节点连接异常"
                        : hasSysProxyIssue
                          ? "本机流量尚未接管"
                          : undefined;
                  const resHoverDesc = !resEnabled
                    ? undefined
                    : hasEngineError
                      ? engineWarnings.map((w) => w.message).join("\n")
                      : hasResError
                        ? resWarnings.map((w) => w.message).join("\n")
                        : hasSysProxyIssue
                          ? sysProxyWarnings.map((w) => w.message).join("\n")
                          : undefined;
                  return (
                    <div
                      className="space-y-0.5 pt-2"
                      data-tip={resHoverTitle}
                      data-tip-desc={resHoverDesc || undefined}
                      data-tip-side={resHoverTitle ? "top" : undefined}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <div className="flex items-center gap-2 min-w-0">
                          <span
                            className={`h-2 w-2 rounded-full shrink-0 ${
                              !(resEnabled && enabledSeriesCount > 0)
                                ? "bg-zinc-400/50"
                                : hasEngineError || hasResError
                                  ? "bg-rose-500"
                                  : hasSysProxyIssue
                                    ? "bg-amber-500"
                                    : "bg-emerald-500"
                            }`}
                          />
                          <span className="text-xs font-semibold truncate">家宽锁定</span>
                        </div>
                        <span data-no-tip="true" className="inline-flex shrink-0">
                          <Switch
                            checked={resEnabled}
                            onCheckedChange={handleToggleMaster}
                            aria-label="家宽锁定"
                          />
                        </span>
                      </div>
                      <div
                        onClick={
                          resEnabled && hasResError && activeNav !== "nodes"
                            ? () => setActiveNav("nodes")
                            : undefined
                        }
                        className={`pl-4 text-[10.5px] truncate ${
                          resEnabled && (hasEngineError || hasResError)
                            ? `text-rose-600 dark:text-rose-400${
                                hasResError && activeNav !== "nodes"
                                  ? " cursor-pointer hover:underline underline-offset-2"
                                  : ""
                              }`
                            : resEnabled && hasSysProxyIssue
                              ? "text-amber-600 dark:text-amber-400"
                              : "text-muted-foreground"
                        }`}
                      >
                        {resEnabled
                          ? hasEngineError
                            ? "内核未运行"
                            : hasResError
                              ? "节点连接异常"
                              : hasSysProxyIssue
                                ? "流量未接管"
                                : `${enabledSeriesCount} 个模板生效`
                          : "已关闭"}
                      </div>
                    </div>
                  );
                })()}
              </CardContent>
            </Card>
          </div>

          <div className="space-y-1">
            <div className="px-1 text-[10px] font-medium text-muted-foreground/85">流量接管</div>
            <Card className="shadow-none">
              <CardContent className="p-2.5 divide-y divide-border">
                {/* Inbound 1: OS System Proxy */}
                {(() => {
                  const sysProxyWant = clash?.set_system_proxy ?? true;
                  const sysProxyActive = Boolean(status?.system_proxy_managed);
                  const sysPort = status?.system_proxy_port || status?.config.dispatcher_port || 21900;
                  const sysHoverDesc = hasSysProxyIssue
                    ? sysProxyWarnings.map((w) => w.message).join("\n")
                    : undefined;
                  return (
                    <div
                      className="space-y-0.5 pb-2"
                      data-tip={hasSysProxyIssue ? "系统代理尚未接管" : undefined}
                      data-tip-desc={sysHoverDesc || undefined}
                      data-tip-side={hasSysProxyIssue ? "top" : undefined}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <div className="flex items-center gap-2 min-w-0">
                          <span
                            className={`h-2 w-2 rounded-full shrink-0 ${
                              sysProxyActive
                                ? "bg-emerald-500"
                                : sysProxyWant && !isWindows && !status?.privileged
                                  ? "bg-amber-500"
                                  : "bg-zinc-400/50"
                            }`}
                          />
                          <span className="text-xs font-semibold truncate">系统代理</span>
                        </div>
                        <span data-no-tip="true" className="inline-flex shrink-0">
                          <Switch
                            checked={sysProxyWant}
                            disabled={savingSettings}
                            onCheckedChange={handleToggleSystemProxy}
                            aria-label="系统代理"
                          />
                        </span>
                      </div>
                      <div className="pl-4 font-mono text-[10.5px] truncate text-muted-foreground">
                        {!sysProxyWant
                          ? "已关闭"
                          : sysProxyActive
                            ? `127.0.0.1:${sysPort}`
                            : !isWindows && !status?.privileged
                              ? "需系统授权"
                              : !(clash?.enabled && clashNodes.length > 0)
                                ? "待开启常规代理"
                                : "未生效"}
                      </div>
                    </div>
                  );
                })()}

                {/* Inbound 2: TUN Virtual Adapter */}
                {(() => {
                  const hasTunWarn = tunWarnings.length > 0;
                  const tunChecked = Boolean(
                    status?.privileged && status?.config.tun_enabled && !hasTunWarn
                  );
                  const tunHoverDesc = hasTunWarn
                    ? tunWarnings.map((w) => w.message).join("\n")
                    : undefined;
                  return (
                    <div
                      className="space-y-0.5 pt-2"
                      data-tip={hasTunWarn ? "TUN 虚拟网卡启动失败" : undefined}
                      data-tip-desc={tunHoverDesc || undefined}
                      data-tip-side={hasTunWarn ? "top" : undefined}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <div className="flex items-center gap-2 min-w-0">
                          <span
                            className={`h-2 w-2 rounded-full shrink-0 ${
                              togglingTun
                                ? "bg-emerald-500 animate-pulse"
                                : !tunChecked
                                  ? hasTunWarn
                                    ? "bg-rose-500"
                                    : "bg-zinc-400/50"
                                  : hasEngineError
                                    ? "bg-rose-500"
                                    : status?.tun_active
                                      ? "bg-emerald-500"
                                      : "bg-zinc-400/50"
                            }`}
                          />
                          <span className="text-xs font-semibold truncate">TUN 网卡</span>
                        </div>
                        <span data-no-tip="true" className="inline-flex shrink-0">
                          <Switch
                            checked={tunChecked}
                            disabled={privPending || togglingTun}
                            onCheckedChange={handleToggleTun}
                            aria-label="TUN 网卡"
                          />
                        </span>
                      </div>
                      <div
                        className={`pl-4 text-[10.5px] truncate ${
                          togglingTun
                            ? "text-muted-foreground"
                            : !tunChecked && hasTunWarn
                              ? "text-rose-600 dark:text-rose-400"
                              : tunChecked && hasEngineError
                                ? "text-rose-600 dark:text-rose-400"
                                : "text-muted-foreground"
                        }`}
                      >
                        {togglingTun
                          ? status?.config.tun_enabled
                            ? "关闭中..."
                            : "启动中..."
                          : !status?.privileged
                            ? isWindows
                              ? "需管理员权限"
                              : "需系统授权"
                            : !tunChecked
                              ? hasTunWarn
                                ? "启动失败"
                                : "已关闭"
                              : hasEngineError
                                ? "内核未运行"
                                : status?.tun_active
                                  ? "全局已接管"
                                  : "待开启代理"}
                      </div>
                    </div>
                  );
                })()}
              </CardContent>
            </Card>
          </div>

          <div className="flex items-center gap-1.5">
            <Button
              size="sm"
              variant={status?.privileged ? "outline" : "default"}
              disabled={privPending}
              onClick={handleTogglePrivilege}
              className="flex-1 justify-center"
            >
              {privPending ? (
                <Loader2 className="h-3 w-3 animate-spin" />
              ) : status?.privileged ? (
                <ShieldCheck className="h-3 w-3 text-emerald-600 dark:text-emerald-400" />
              ) : (
                <ShieldAlert className="h-3 w-3" />
              )}
              {privPending
                ? isWindows
                  ? "提权中..."
                  : "授权中..."
                : status?.privileged
                  ? isWindows
                    ? "管理员模式"
                    : "已授权"
                  : isWindows
                    ? "启用管理员"
                    : "开启授权"}
            </Button>
            <Button
              size="icon"
              variant="outline"
              onClick={toggleTheme}
              data-tip={dark ? "浅色主题" : "深色主题"}
            >
              {dark ? <Sun className="h-3.5 w-3.5" /> : <Moon className="h-3.5 w-3.5" />}
            </Button>
          </div>
        </div>
      </aside>

      {/* Right Main Workspace */}
      <main className="flex min-w-0 flex-1 flex-col overflow-hidden">
        {/* Top Workspace Header */}
        <header
          data-drag-region="true"
          className={`flex shrink-0 items-center justify-between gap-3 border-b px-6 ${
            hasWinNativeShell ? "h-12" : "h-14 pt-1"
          }`}
        >
          <div className="flex min-w-0 items-center gap-3">
            {activeNav === "clash" && (
              <h1 className="text-sm font-semibold tracking-tight">常规代理</h1>
            )}
            {activeNav === "rules" && (
              <>
                <h1 className="text-sm font-semibold tracking-tight">规则</h1>
                <Badge variant="secondary" className="px-1.5 py-0 font-mono text-[10.5px] text-muted-foreground">
                  {mergedRules.length} 条
                </Badge>
                {clashSubs.length > 1 && activeSubObj && (
                  <Badge
                    variant="outline"
                    className="text-[10.5px] font-normal text-muted-foreground"
                  >
                    {activeSubObj.name}
                  </Badge>
                )}
              </>
            )}
            {activeNav === "series" && (
              <h1 className="text-sm font-semibold tracking-tight">家宽模板</h1>
            )}
            {activeNav === "nodes" && (
              <>
                <h1 className="text-sm font-semibold tracking-tight">家宽节点</h1>
                {globalTransitMode === "custom" ? (
                  <button
                    type="button"
                    onClick={() => {
                      setCustomTransitDraft(globalTransitURI || "");
                      setCustomTransitDialogOpen(true);
                    }}
                    className="inline-flex max-w-[280px] items-center gap-1.5 rounded-full border bg-background px-2.5 py-0.5 text-[10.5px] text-muted-foreground hover:bg-muted hover:text-foreground transition-colors cursor-pointer"
                  >
                    <span className="h-1.5 w-1.5 shrink-0 rounded-full bg-sky-500" />
                    <span className="truncate">独立前置: {globalTransitLabel || "已配置"}</span>
                    <Pencil className="h-2.5 w-2.5 shrink-0 opacity-70" />
                  </button>
                ) : globalTransitMode === "auto" ? (
                  <button
                    type="button"
                    disabled={optimizingTransit}
                    onClick={() => void handleOptimizeAutoTransit()}
                    data-tip="立即重新优选"
                    className="inline-flex max-w-[300px] items-center gap-1.5 rounded-full border border-emerald-500/35 bg-emerald-500/[0.06] px-2.5 py-0.5 text-[10.5px] text-emerald-700 hover:bg-emerald-500/12 dark:text-emerald-400 transition-colors cursor-pointer disabled:opacity-70"
                  >
                    <span className="h-1.5 w-1.5 shrink-0 rounded-full bg-emerald-500" />
                    <span className="truncate">
                      {optimizingTransit
                        ? "优选测速中..."
                        : primaryAutoTransitProxy?.auto_transit_node_name
                          ? `优选前置: ${primaryAutoTransitProxy.auto_transit_node_name}${
                              primaryAutoTransitProxy.auto_transit_latency_ms
                                ? ` (${primaryAutoTransitProxy.auto_transit_latency_ms}ms)`
                                : ""
                            }`
                          : clashNodes.length > 0
                            ? `智能前置: ${activeClashDisplay}`
                            : "智能前置: 待导入订阅"}
                    </span>
                    <RefreshCw
                      className={`h-2.5 w-2.5 shrink-0 opacity-75 ${optimizingTransit ? "animate-spin" : ""}`}
                    />
                  </button>
                ) : (
                  <Badge
                    variant="outline"
                    className="max-w-[280px] gap-1.5 truncate font-normal text-[10.5px] text-muted-foreground"
                  >
                    <span
                      className={`h-1.5 w-1.5 shrink-0 rounded-full ${
                        globalTransitMode === "clash" && clashNodes.length > 0
                          ? "bg-emerald-500"
                          : "bg-zinc-400"
                      }`}
                    />
                    <span className="truncate">
                      {globalTransitMode === "direct"
                        ? `前置: 网卡直连 (${env?.physical_interface || (isWindows ? "Ethernet" : "en0")})`
                        : clashNodes.length > 0
                          ? `前置: ${activeClashDisplay}`
                          : "前置: 直连"}
                    </span>
                  </Badge>
                )}
              </>
            )}
            {activeNav === "monitor" && <h1 className="text-sm font-semibold tracking-tight">连接监控</h1>}
            {activeNav === "settings" && <h1 className="text-sm font-semibold tracking-tight">设置</h1>}
          </div>

          <div
            data-no-drag="true"
            className="flex shrink-0 items-center gap-2"
          >
            {(activeNav === "clash" || activeNav === "rules") && (
              <div className="flex items-center gap-1.5">
                <span className="text-[11px] font-medium text-muted-foreground select-none">
                  模式
                </span>
                <div className="flex items-center rounded-lg bg-muted p-0.5">
                  {(
                    [
                      ["rule", "规则"],
                      ["global", "全局"],
                      ["direct", "直连"],
                    ] as [ClashMode, string][]
                  ).map(([val, label]) => (
                    <button
                      key={val}
                      type="button"
                      onClick={() => handleChangeClashMode(val)}
                      className={`rounded-md px-2.5 py-1 text-[11px] font-medium transition-colors cursor-pointer ${
                        clashMode === val
                          ? "bg-background text-foreground shadow-sm"
                          : "text-muted-foreground hover:text-foreground"
                      }`}
                    >
                      {label}
                    </button>
                  ))}
                </div>
              </div>
            )}

            {activeNav === "clash" && (
              <>
                {clashNodes.length > 0 && (
                  <Button
                    size="sm"
                    variant="outline"
                    disabled={testingClashAll}
                    className="tabular-nums"
                    onClick={() => handleTestClashNodes()}
                  >
                    {testingClashAll ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Gauge className="h-3.5 w-3.5" />}
                    {testingClashAll ? `测速中 ${testedClashCount}/${clashNodes.length}` : "测速"}
                  </Button>
                )}

                <Button size="sm" onClick={() => setSubDialogOpen(true)}>
                  <Plus className="h-3.5 w-3.5" />
                  订阅
                </Button>
              </>
            )}

            {activeNav === "rules" && (
              <>
                <Button size="sm" variant="outline" onClick={() => openRuleEditorDialog("cn")}>
                  <Pencil className="h-3.5 w-3.5" />
                  大陆域名 ({cnDomains.length})
                </Button>
                <Button size="sm" onClick={() => openRuleEditorDialog("visual")}>
                  <Pencil className="h-3.5 w-3.5" />
                  编辑规则
                </Button>
              </>
            )}

            {activeNav === "series" && (
              <Button size="sm" onClick={() => openNewSeriesDialog()}>
                <Plus className="h-3.5 w-3.5" />
                新建模板
              </Button>
            )}
            {activeNav === "nodes" && (
              <>
                <div className="flex items-center gap-1.5">
                  <span className="text-[11px] font-medium text-muted-foreground select-none">
                    前置
                  </span>
                  <div className="flex items-center rounded-lg bg-muted p-0.5">
                    {(
                      [
                        ["auto", "智能优选"],
                        ["clash", "跟随代理"],
                        ["direct", "网卡直连"],
                        ["custom", "独立前置"],
                      ] as [TransitMode, string][]
                    ).map(([mode, label]) => (
                      <button
                        key={mode}
                        type="button"
                        disabled={savingSettings}
                        onClick={() => handleSelectTransitMode(mode)}
                        className={`rounded-md px-2.5 py-1 text-[11px] font-medium transition-colors cursor-pointer ${
                          globalTransitMode === mode
                            ? "bg-background text-foreground shadow-sm"
                            : "text-muted-foreground hover:text-foreground"
                        }`}
                      >
                        {label}
                      </button>
                    ))}
                  </div>
                </div>

                <Button size="sm" onClick={() => setNodeDialogOpen(true)}>
                  <Plus className="h-3.5 w-3.5" />
                  添加节点
                </Button>
              </>
            )}
            {activeNav === "monitor" && (
              <Button
                size="sm"
                variant="outline"
                disabled={clearingStats}
                onClick={handleClearStats}
              >
                <Trash2 className="h-3.5 w-3.5" />
                清空
              </Button>
            )}
            {activeNav === "settings" && (status?.privileged || isWindows) && (
              <Button
                size="sm"
                variant="outline"
                disabled={reloadingDaemon}
                onClick={handleReloadDaemon}
              >
                <RefreshCw className={`h-3.5 w-3.5 ${reloadingDaemon ? "animate-spin" : ""}`} />
                重载服务
              </Button>
            )}

            {hasWinNativeShell && (
              <div className="-mr-3 ml-1 flex items-center gap-0.5 border-l border-border/70 pl-2">
                <button
                  type="button"
                  onClick={() => sendWinShellAction({ action: "minimize" })}
                  aria-label="最小化"
                  className="inline-flex h-7 w-8 items-center justify-center rounded-md text-muted-foreground hover:bg-muted hover:text-foreground transition-colors cursor-pointer"
                >
                  <svg viewBox="0 0 10 10" className="h-2.5 w-2.5">
                    <path d="M1 5h8" stroke="currentColor" strokeWidth="1.2" strokeLinecap="round" />
                  </svg>
                </button>
                <button
                  type="button"
                  onClick={() => sendWinShellAction({ action: "toggleMaximize" })}
                  aria-label={winMaximized ? "还原窗口" : "最大化"}
                  className="inline-flex h-7 w-8 items-center justify-center rounded-md text-muted-foreground hover:bg-muted hover:text-foreground transition-colors cursor-pointer"
                >
                  {winMaximized ? (
                    <svg viewBox="0 0 10 10" className="h-2.5 w-2.5">
                      <path
                        d="M3 3V1.8c0-.44.36-.8.8-.8h4.4c.44 0 .8.36.8.8v4.4c0 .44-.36.8-.8.8H7"
                        fill="none"
                        stroke="currentColor"
                        strokeWidth="1.15"
                      />
                      <rect
                        x="1"
                        y="3"
                        width="6"
                        height="6"
                        rx="0.9"
                        fill="none"
                        stroke="currentColor"
                        strokeWidth="1.15"
                      />
                    </svg>
                  ) : (
                    <svg viewBox="0 0 10 10" className="h-2.5 w-2.5">
                      <rect
                        x="1.5"
                        y="1.5"
                        width="7"
                        height="7"
                        rx="1"
                        fill="none"
                        stroke="currentColor"
                        strokeWidth="1.2"
                      />
                    </svg>
                  )}
                </button>
                <button
                  type="button"
                  onClick={() => sendWinShellAction({ action: "close" })}
                  aria-label="隐藏到系统托盘"
                  className="inline-flex h-7 w-8 items-center justify-center rounded-md text-muted-foreground hover:bg-[#e81123] hover:text-white transition-colors cursor-pointer"
                >
                  <svg viewBox="0 0 10 10" className="h-2.5 w-2.5">
                    <path
                      d="M1.5 1.5l7 7M8.5 1.5l-7 7"
                      stroke="currentColor"
                      strokeWidth="1.25"
                      strokeLinecap="round"
                    />
                  </svg>
                </button>
              </div>
            )}
          </div>
        </header>

        {/* Restrained Single-Layer Native Health & Shell Notification Strips */}
        {statusErr && (
          <div className="flex shrink-0 items-center justify-between gap-3 border-b border-rose-500/20 bg-rose-500/[0.06] px-6 py-1.5 text-xs text-rose-700 dark:text-rose-400">
            <div className="flex min-w-0 items-center gap-2">
              <span className="h-1.5 w-1.5 shrink-0 rounded-full bg-rose-500" />
              <span className="truncate">服务连接异常: {statusErr}</span>
            </div>
            <button
              type="button"
              onClick={() => void refreshStatus()}
              className="shrink-0 font-medium underline underline-offset-2 hover:opacity-80 transition-opacity cursor-pointer"
            >
              重试连接
            </button>
          </div>
        )}
        {!statusErr &&
          bannerHealthWarnings.map((warn) => {
            const isErr = warn.level === "error";
            const actionLabel = getHealthActionLabel(warn);
            return (
              <div
                key={warn.id}
                className={`flex shrink-0 items-center justify-between gap-3 border-b px-6 py-1.5 text-xs ${
                  isErr
                    ? "border-rose-500/20 bg-rose-500/[0.06] text-rose-700 dark:text-rose-400"
                    : "border-amber-500/20 bg-amber-500/[0.06] text-amber-700 dark:text-amber-400"
                }`}
              >
                <div className="flex min-w-0 items-center gap-2">
                  <span
                    className={`h-1.5 w-1.5 shrink-0 rounded-full ${
                      isErr ? "bg-rose-500" : "bg-amber-500"
                    }`}
                  />
                  <span className="leading-snug">{warn.message}</span>
                </div>
                {actionLabel && (
                  <button
                    type="button"
                    disabled={privPending || savingSettings || optimizingTransit || reloadingDaemon}
                    onClick={() => handleHealthWarningAction(warn)}
                    className="shrink-0 font-medium underline underline-offset-2 hover:opacity-80 transition-opacity cursor-pointer disabled:opacity-50"
                  >
                    {actionLabel}
                  </button>
                )}
              </div>
            );
          })}
        {env?.shell_proxy_warning && (
          <div className="flex shrink-0 items-center justify-between gap-3 border-b border-amber-500/20 bg-amber-500/[0.04] px-6 py-1.5 text-xs text-amber-700 dark:text-amber-400">
            <div className="flex min-w-0 items-center gap-2">
              <span className="h-1.5 w-1.5 shrink-0 rounded-full bg-amber-500" />
              <span className="leading-snug">{env.shell_proxy_warning}</span>
            </div>
            <button
              type="button"
              onClick={handleCleanShellProxy}
              className="shrink-0 font-medium underline underline-offset-2 hover:opacity-80 transition-opacity cursor-pointer"
            >
              清理
            </button>
          </div>
        )}

        {/* Active View Content */}
        <div className="flex-1 overflow-y-auto px-6 py-4">
          {/* VIEW 1: CLASH PROXY */}
          {activeNav === "clash" && (
            <div className="space-y-4">
              {/* Subscriptions Strip */}
              {(clashSubs.length > 0 || clashNodes.length > 1) && (
                <div className="flex flex-wrap items-center gap-2">
                  {clashSubs.map((sub) => {
                    const isRefreshing = refreshingSubId === sub.id;
                    const isSwitching = switchingSubId === sub.id;
                    const isActive = sub.id === activeSubId;
                    const isMulti = clashSubs.length > 1;
                    return (
                      <div
                        key={sub.id}
                        role={isMulti && !isActive ? "button" : undefined}
                        tabIndex={isMulti && !isActive ? 0 : undefined}
                        onClick={() => {
                          if (!isActive) {
                            void handleSwitchSubscription(sub);
                          }
                        }}
                        onKeyDown={(e) => {
                          if (!isActive && (e.key === "Enter" || e.key === " ")) {
                            e.preventDefault();
                            void handleSwitchSubscription(sub);
                          }
                        }}
                        data-tip={
                          isMulti
                            ? isActive
                              ? `当前生效订阅：${sub.name}`
                              : `点击切换至「${sub.name}」`
                            : undefined
                        }
                        data-tip-desc={
                          isMulti
                            ? isActive
                              ? `共 ${sub.node_count} 个节点${sub.updated_at ? `，上次同步 ${sub.updated_at}` : ""}`
                              : `独立加载该订阅的 ${sub.node_count} 个节点与分流规则`
                            : undefined
                        }
                        className={`flex items-center gap-2 rounded-lg border px-3 py-1.5 text-xs transition-all select-none ${
                          isActive
                            ? isMulti
                              ? "border-emerald-500/60 bg-emerald-500/[0.05] text-foreground ring-1 ring-emerald-500/25 shadow-sm"
                              : "bg-card text-foreground shadow-sm"
                            : "bg-card/65 text-muted-foreground opacity-85 hover:bg-card hover:text-foreground hover:opacity-100 hover:border-foreground/25 cursor-pointer"
                        }`}
                      >
                        {(isMulti || isSwitching) && (
                          isSwitching ? (
                            <Loader2 className="h-3 w-3 shrink-0 animate-spin text-emerald-500" />
                          ) : (
                            <span
                              className={`h-1.5 w-1.5 shrink-0 rounded-full ${
                                isActive ? "bg-emerald-500" : "bg-zinc-400/50"
                              }`}
                            />
                          )
                        )}
                        <span className="font-medium">{sub.name}</span>
                        <Badge
                          variant={isActive ? "secondary" : "outline"}
                          className="px-1.5 py-0 text-[10px]"
                        >
                          {sub.node_count} 节点
                        </Badge>
                        {sub.remaining_text ? (
                          <span
                            className="text-[11px] text-muted-foreground cursor-help"
                            data-tip="订阅套餐余量"
                            data-tip-desc={
                              sub.expire_text
                                ? `到期 ${sub.expire_text} / 上次同步 ${sub.updated_at}`
                                : `上次同步 ${sub.updated_at}`
                            }
                          >
                            余 {sub.remaining_text}
                          </span>
                        ) : isActive && status?.clash_local_used_text ? (
                          <span className="text-[11px] text-muted-foreground">
                            已用 {status.clash_local_used_text}
                          </span>
                        ) : null}
                        {sub.url && (
                          <button
                            type="button"
                            disabled={isRefreshing}
                            onClick={(e) => {
                              e.stopPropagation();
                              void handleRefreshSubscription(sub.id);
                            }}
                            className="rounded p-1 text-muted-foreground hover:bg-muted hover:text-foreground cursor-pointer disabled:opacity-40"
                            data-tip="立即同步订阅"
                            data-tip-desc={sub.updated_at ? `上次同步时间：${sub.updated_at}` : undefined}
                          >
                            <RefreshCw className={`h-3 w-3 ${isRefreshing ? "animate-spin" : ""}`} />
                          </button>
                        )}
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            void handleDeleteSubscription(sub.id);
                          }}
                          className="rounded p-1 text-muted-foreground hover:bg-destructive/10 hover:text-destructive cursor-pointer"
                          data-tip="删除此订阅"
                        >
                          <Trash2 className="h-3 w-3" />
                        </button>
                      </div>
                    );
                  })}

                  {clashNodes.length > 1 && (
                    <div className="ml-auto flex flex-wrap items-center gap-2">
                      {availableClashRegions.length > 2 && (
                        <div className="flex flex-wrap items-center rounded-lg bg-muted p-0.5">
                          {availableClashRegions.map(({ key, label }) => (
                            <button
                              key={key}
                              type="button"
                              onClick={() => setClashRegion(key)}
                              className={`rounded-md px-2 py-0.5 text-[11px] font-medium transition-colors cursor-pointer ${
                                activeClashRegion === key
                                  ? "bg-background text-foreground shadow-sm"
                                  : "text-muted-foreground hover:text-foreground"
                              }`}
                            >
                              {label}
                            </button>
                          ))}
                        </div>
                      )}
                      <div className="relative w-40">
                        <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-muted-foreground" />
                        <Input
                          value={clashQuery}
                          onChange={(e) => setClashQuery(e.target.value)}
                          placeholder="筛选..."
                          className="h-7 pl-8 text-[11px]"
                        />
                      </div>
                    </div>
                  )}
                </div>
              )}

              {/* Empty Import Card or Node Grid */}
              {clashNodes.length === 0 ? (
                <Card className="border-dashed">
                  <CardContent className="flex flex-col items-center justify-center py-14 px-6 gap-4 text-center">
                    <Compass className="h-9 w-9 text-muted-foreground/45" />
                    <div className="text-sm font-medium">导入订阅或节点</div>
                    <div className="flex w-full max-w-md items-center gap-2">
                      <Input
                        value={quickImportInput}
                        onChange={(e) => setQuickImportInput(e.target.value)}
                        placeholder="粘贴订阅链接或 vless:// / hy2:// / vmess:// 节点"
                        className="font-mono text-xs"
                      />
                      <Button
                        disabled={importingSub || !quickImportInput.trim()}
                        onClick={() => handleImportSubscription({ url: quickImportInput.trim() })}
                      >
                        {importingSub && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                        导入
                      </Button>
                    </div>
                    {status?.local_clash_available && (
                      <Button
                        size="sm"
                        variant="outline"
                        disabled={importingSub}
                        onClick={() => handleImportSubscription({ import_local: true })}
                      >
                        <Download className="h-3.5 w-3.5" />
                        从本机 Clash 一键导入
                      </Button>
                    )}
                  </CardContent>
                </Card>
              ) : (
                <div className="grid grid-cols-2 lg:grid-cols-3 min-[1440px]:grid-cols-4 gap-2.5">
                  {/* Auto Select Card */}
                  {!clashQuery.trim() && activeClashRegion === "all" && (
                    <button
                      type="button"
                      onClick={() => void handleSelectClashNode("__auto__")}
                      disabled={optimizingClash}
                      data-tip={
                        clashSelectedId === "__auto__"
                          ? "点击立即重新执行双栈 HTTPS 探活优选"
                          : "切换为双栈 HTTPS 真实探活 + 故障自动切换"
                      }
                      className={`group flex flex-col justify-between rounded-xl border p-3 text-left transition-all cursor-pointer ${
                        clashSelectedId === "__auto__"
                          ? "border-emerald-500 bg-emerald-500/5 ring-1 ring-emerald-500/30"
                          : "bg-card hover:border-foreground/25 hover:bg-muted/30"
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2 w-full">
                        <div className="flex items-center gap-1.5 min-w-0">
                          {optimizingClash ? (
                            <Loader2 className="h-3.5 w-3.5 shrink-0 animate-spin text-emerald-500" />
                          ) : (
                            <Zap
                              className={`h-3.5 w-3.5 shrink-0 ${
                                clashSelectedId === "__auto__" ? "text-emerald-500" : "text-muted-foreground"
                              }`}
                            />
                          )}
                          <span className="text-xs font-semibold truncate">
                            {optimizingClash
                              ? "自动 / 优选探活中..."
                              : status?.clash_active_node
                                ? `自动 / ${status.clash_active_node}`
                                : "自动选择"}
                          </span>
                        </div>
                        {activeAutoLatencyMs > 0 && (
                          <span className="font-mono text-[11px] font-medium text-emerald-600 dark:text-emerald-400 shrink-0">
                            {activeAutoLatencyMs} ms
                          </span>
                        )}
                      </div>
                      <div className="mt-2.5 flex items-center justify-between gap-1.5 text-[10.5px] text-muted-foreground">
                        <Badge variant="outline" className="px-1.5 py-0 text-[10px]">
                          智能探活
                        </Badge>
                        <span className="truncate">
                          {status?.clash_quarantined_count
                            ? `已隔离 ${status.clash_quarantined_count} 异常 / ${clashNodes.length} 节点`
                            : `${clashNodes.length} 节点`}
                        </span>
                      </div>
                    </button>
                  )}

                  {/* Individual Proxy Node Cards */}
                  {filteredClashNodes.map((n) => {
                    const selected = clashSelectedId === n.id;
                    const testingThis = testingClashNodeId === n.id;
                    const lat = n.latency_ms || 0;
                    const latColor =
                      lat > 0
                        ? lat < 260
                          ? "text-emerald-600 dark:text-emerald-400"
                          : "text-amber-600 dark:text-amber-400"
                        : lat < 0
                          ? "text-muted-foreground/60"
                          : "text-muted-foreground";

                    return (
                      <div
                        key={n.id}
                        role="button"
                        tabIndex={0}
                        onClick={() => handleSelectClashNode(n.id)}
                        onKeyDown={(e) => {
                          if (e.key === "Enter" || e.key === " ") {
                            e.preventDefault();
                            void handleSelectClashNode(n.id);
                          }
                        }}
                        className={`flex flex-col justify-between rounded-xl border p-3 text-left transition-all cursor-pointer ${
                          selected
                            ? "border-emerald-500 bg-emerald-500/5 ring-1 ring-emerald-500/30"
                            : "bg-card hover:border-foreground/25 hover:bg-muted/30"
                        }`}
                      >
                        <div className="flex items-center justify-between gap-2 w-full">
                          <div className="flex items-center gap-1.5 min-w-0">
                            <span
                              className={`h-1.5 w-1.5 rounded-full shrink-0 ${
                                selected ? "bg-emerald-500" : "bg-transparent"
                              }`}
                            />
                            <span className="text-xs font-medium truncate" data-tip={n.name} data-tip-overflow="true">
                              {n.name}
                            </span>
                          </div>
                          {testingClashAll && lat === 0 && !testingThis ? null : (
                            <button
                              type="button"
                              onClick={(e) => {
                                e.stopPropagation();
                                void handleTestClashNodes(n.id);
                              }}
                              className={`shrink-0 rounded px-1.5 py-0.5 font-mono text-[10.5px] tabular-nums hover:bg-muted cursor-pointer ${latColor}`}
                              data-tip="单独测试该节点延迟"
                            >
                              {testingThis ? (
                                <Loader2 className="h-3 w-3 animate-spin" />
                              ) : lat > 0 ? (
                                `${lat} ms`
                              ) : lat < 0 ? (
                                "超时"
                              ) : (
                                "测速"
                              )}
                            </button>
                          )}
                        </div>

                        <div className="mt-2.5 flex items-center justify-between gap-2 text-[10.5px] text-muted-foreground">
                          <Badge variant="secondary" className="px-1.5 py-0 text-[10px]">
                            {protocolBadgeLabel(n.protocol)}
                          </Badge>
                          <span className="font-mono truncate">
                            {n.server}:{n.port}
                          </span>
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          )}

          {/* VIEW 1B: CLASH RULES */}
          {activeNav === "rules" && (
            <div className="space-y-3.5">
              {clashMode !== "rule" && (
                <Alert variant="warning">
                  <span>当前为「{modeLabel(clashMode)}」模式，规则列表未启用</span>
                  <Button
                    size="sm"
                    variant="outline"
                    className="h-6 px-2.5 shrink-0"
                    onClick={() => handleChangeClashMode("rule")}
                  >
                    切换规则模式
                  </Button>
                </Alert>
              )}

              {/* Route & DNS Hit Simulator */}
              <Card>
                <CardContent className="p-3 space-y-2.5">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-xs font-semibold shrink-0">分流命中测试</span>
                    <div className="min-w-[200px] flex-1">
                      <Input
                        value={simTargetInput}
                        onChange={(e) => setSimTargetInput(e.target.value)}
                        onKeyDown={(e) => {
                          if (e.key === "Enter") {
                            e.preventDefault();
                            void handleRunRouteSimulate();
                          }
                        }}
                        placeholder="输入域名、URL 或 IP 查看完整分流链路（如 claude.ai、douyin.com、8.8.8.8）"
                        className="h-8 font-mono text-xs"
                      />
                    </div>
                    <Select value={simAppPath} onValueChange={setSimAppPath}>
                      <SelectTrigger className="h-8 w-[176px] text-xs shrink-0">
                        <SelectValue placeholder="客户端范围" />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="__any__" className="text-xs">
                          任意客户端 / 浏览器
                        </SelectItem>
                        {bypassApps.map((ba) => (
                          <SelectItem key={`bp:${ba.app_path}`} value={ba.app_path} className="text-xs">
                            {ba.app_name} (强制直连)
                          </SelectItem>
                        ))}
                        {installedApps
                          .filter((a) => !bypassAppKeySet.has(normalizeBypassAppKey(a.path)))
                          .map((a) => (
                            <SelectItem key={a.path} value={a.path} className="text-xs">
                              {a.name}
                            </SelectItem>
                          ))}
                      </SelectContent>
                    </Select>
                    <Button
                      type="button"
                      size="sm"
                      disabled={simRunning || !simTargetInput.trim()}
                      onClick={() => void handleRunRouteSimulate()}
                      className="h-8 shrink-0"
                    >
                      {simRunning ? (
                        <Loader2 className="h-3.5 w-3.5 animate-spin" />
                      ) : (
                        <Compass className="h-3.5 w-3.5" />
                      )}
                      测试走向
                    </Button>
                  </div>

                  {simResult && (
                    <div className="rounded-lg border bg-muted/25 px-3 py-2 text-[11px] space-y-1.5">
                      <div className="flex items-center justify-between gap-2">
                        <div className="flex flex-wrap items-center gap-1.5 min-w-0">
                          <Badge
                            variant={
                              simResult.category === "residential"
                                ? "success"
                                : simResult.category === "reject"
                                  ? "destructive"
                                  : simResult.category === "proxy"
                                    ? "default"
                                    : "secondary"
                            }
                            className="px-1.5 py-0 text-[10px]"
                          >
                            {simResult.category === "residential"
                              ? "家宽出口"
                              : simResult.category === "direct"
                                ? "物理直连"
                                : simResult.category === "vpn"
                                  ? "企业 VPN"
                                  : simResult.category === "reject"
                                    ? "防泄漏阻断"
                                    : "常规代理"}
                          </Badge>
                          <span className="font-medium text-foreground">{simResult.matched_stage}</span>
                          <code className="rounded bg-background px-1.5 py-0.5 font-mono text-[10.5px] text-muted-foreground border">
                            {simResult.matched_rule}
                          </code>
                        </div>
                        <button
                          type="button"
                          onClick={() => setSimResult(null)}
                          className="rounded p-0.5 text-muted-foreground hover:bg-muted hover:text-foreground cursor-pointer shrink-0"
                          aria-label="关闭测试结果"
                        >
                          <X className="h-3.5 w-3.5" />
                        </button>
                      </div>

                      <div className="flex flex-wrap items-center gap-1 font-mono text-[10.5px] text-foreground">
                        {simResult.chain.map((hop, idx) => (
                          <span key={`${hop}-${idx}`} className="inline-flex items-center gap-1">
                            {idx > 0 && <ArrowRight className="h-3 w-3 text-muted-foreground" />}
                            <span className="rounded border bg-background px-1.5 py-0.5">{hop}</span>
                          </span>
                        ))}
                      </div>

                      <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-[10.5px] text-muted-foreground">
                        <span>DNS 路径：{simResult.dns_path}</span>
                        {simResult.resolved_ips && simResult.resolved_ips.length > 0 && (
                          <span className="font-mono">
                            解析 IP：{simResult.resolved_ips.slice(0, 3).join(", ")}
                          </span>
                        )}
                        {simResult.fail_policy && <span>容灾保护：{simResult.fail_policy}</span>}
                      </div>
                    </div>
                  )}
                </CardContent>
              </Card>

              {/* Toolbar */}
              <div className="flex flex-wrap items-center justify-between gap-2.5">
                <div className="relative min-w-[220px] flex-1 max-w-sm">
                  <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-muted-foreground" />
                  <Input
                    value={rulesQuery}
                    onChange={(e) => setRulesQuery(e.target.value)}
                    placeholder="搜索规则内容、类型或策略..."
                    className="h-8 pl-8 pr-7 text-xs"
                  />
                  {rulesQuery && (
                    <button
                      type="button"
                      onClick={() => setRulesQuery("")}
                      className="absolute right-2 top-2 rounded text-muted-foreground hover:text-foreground cursor-pointer"
                      aria-label="清空搜索"
                    >
                      <X className="h-3.5 w-3.5" />
                    </button>
                  )}
                </div>

                <div className="flex items-center gap-0.5 rounded-lg bg-muted p-0.5">
                  {(
                    [
                      ["all", "全部"],
                      ["custom", `自定义 (${clashCustomRules.length})`],
                      ["DIRECT", "DIRECT"],
                      ["PROXY", "PROXY"],
                      ["REJECT", "REJECT"],
                    ] as [MergedRuleFilter, string][]
                  ).map(([val, label]) => (
                    <button
                      key={val}
                      type="button"
                      onClick={() => setRulesFilter(val)}
                      className={`rounded-md px-2.5 py-1 text-[11px] font-medium transition-colors cursor-pointer ${
                        rulesFilter === val
                          ? "bg-background text-foreground shadow-sm"
                          : "text-muted-foreground hover:text-foreground"
                      }`}
                    >
                      {label}
                    </button>
                  ))}
                </div>
              </div>

              {/* Merged Rules Table */}
              <Card>
                <CardContent className="p-0">
                  <div className="overflow-x-auto">
                    <table className="w-full table-fixed text-left text-xs">
                      <thead className="bg-muted/60 text-[11px] text-muted-foreground">
                        <tr className="border-b">
                          <th className="w-12 px-3 py-2 font-medium">#</th>
                          <th className="w-[128px] px-2.5 py-2 font-medium">类型</th>
                          <th className="px-2.5 py-2 font-medium">内容</th>
                          <th className="w-[88px] px-2.5 py-2 font-medium">策略</th>
                          <th className="w-[92px] px-3 py-2 text-right font-medium">来源</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y">
                        {visibleMergedRules.length === 0 ? (
                          <tr>
                            <td colSpan={5} className="py-12 text-center text-xs text-muted-foreground">
                              {mergedRules.length === 0 ? "暂无规则" : "未找到匹配的规则"}
                            </td>
                          </tr>
                        ) : (
                          visibleMergedRules.map(({ rule: r, index }) => {
                            const upperTarget = r.target.toUpperCase();
                            return (
                              <tr key={`${r.source}-${r.custom_id || index}-${r.payload}`} className="transition-colors hover:bg-muted/30">
                                <td className="w-12 px-3 py-2 font-mono text-muted-foreground whitespace-nowrap">
                                  {index}
                                </td>
                                <td className="px-2.5 py-2 whitespace-nowrap">
                                  <Badge variant="outline" className="px-1.5 py-0 font-mono text-[10.5px]">
                                    {r.type}
                                  </Badge>
                                </td>
                                <td
                                  className="px-2.5 py-2 font-mono text-xs select-text truncate"
                                  data-tip={r.payload}
                                  data-tip-overflow="true"
                                >
                                  {r.payload}
                                </td>
                                <td className="px-2.5 py-2 whitespace-nowrap">
                                  {upperTarget === "DIRECT" ? (
                                    <Badge variant="success" className="px-1.5 py-0 font-mono text-[10.5px]">
                                      DIRECT
                                    </Badge>
                                  ) : upperTarget === "REJECT" ? (
                                    <Badge variant="destructive" className="px-1.5 py-0 font-mono text-[10.5px]">
                                      REJECT
                                    </Badge>
                                  ) : (
                                    <Badge
                                      variant="secondary"
                                      className="border-sky-500/20 bg-sky-500/12 px-1.5 py-0 font-mono text-[10.5px] text-sky-700 dark:text-sky-400"
                                    >
                                      {r.target}
                                    </Badge>
                                  )}
                                </td>
                                <td className="px-3 py-2 text-right whitespace-nowrap">
                                  {r.source === "prepend" || r.source === "append" ? (
                                    <div className="inline-flex items-center justify-end gap-1.5">
                                      <Badge variant="outline" className="px-1.5 py-0 text-[10px]">
                                        {r.source === "append" ? "后置" : "前置"}
                                      </Badge>
                                      {r.custom_id && (
                                        <button
                                          type="button"
                                          onClick={() => handleDeleteClashRule(r.custom_id!)}
                                          className="rounded p-1 text-muted-foreground hover:bg-destructive/10 hover:text-destructive cursor-pointer"
                                          data-tip="删除此自定义规则"
                                        >
                                          <Trash2 className="h-3 w-3" />
                                        </button>
                                      )}
                                    </div>
                                  ) : r.source === "subscription" ? (
                                    <span className="text-[11px] text-muted-foreground">订阅</span>
                                  ) : r.custom_id === "__cn_domains__" ? (
                                    <div className="inline-flex items-center justify-end gap-1.5">
                                      <span className="text-[11px] text-muted-foreground">
                                        {cnDomainsCustomized ? "自定义兜底" : "兜底"}
                                      </span>
                                      <button
                                        type="button"
                                        onClick={() => openRuleEditorDialog("cn")}
                                        className="rounded p-1 text-muted-foreground hover:bg-muted hover:text-foreground cursor-pointer"
                                        data-tip="编辑大陆直连域名池"
                                      >
                                        <Pencil className="h-3 w-3" />
                                      </button>
                                    </div>
                                  ) : (
                                    <span className="text-[11px] text-muted-foreground">兜底</span>
                                  )}
                                </td>
                              </tr>
                            );
                          })
                        )}
                      </tbody>
                    </table>
                  </div>

                  {filteredMergedRules.length > displayLimit && (
                    <div className="border-t bg-muted/15 p-2 text-center">
                      <Button
                        type="button"
                        size="sm"
                        variant="ghost"
                        className="h-7 text-xs text-muted-foreground hover:text-foreground"
                        onClick={() => setDisplayLimit((prev) => prev + 250)}
                      >
                        显示更多 (剩余 {filteredMergedRules.length - displayLimit} 条)
                      </Button>
                    </div>
                  )}
                </CardContent>
              </Card>
            </div>
          )}

          {/* VIEW 2: SERIES */}
          {activeNav === "series" && (
            <div className="space-y-4">
              {/* Quick Preset Bar */}
              <div className="flex flex-wrap items-center gap-1.5 rounded-xl border bg-muted/25 px-3.5 py-2.5">
                <span className="flex items-center gap-1.5 text-[11px] font-medium text-muted-foreground mr-1">
                  <Sparkles className="h-3.5 w-3.5" />
                  预设:
                </span>
                {SERIES_PRESETS.map((preset) => {
                  const existing = existingSeriesByPresetKey.get(preset.key);
                  return (
                    <Button
                      key={preset.key}
                      size="sm"
                      variant={existing ? "outline" : "secondary"}
                      data-tip={existing ? `编辑「${existing.name}」` : undefined}
                      className={
                        existing
                          ? "h-6 border-emerald-500/35 bg-emerald-500/10 px-2.5 text-[11px] text-emerald-700 hover:bg-emerald-500/20 dark:text-emerald-300"
                          : "h-6 px-2.5 text-[11px]"
                      }
                      onClick={() =>
                        existing ? openEditSeriesDialog(existing) : openNewSeriesDialog(preset)
                      }
                    >
                      {existing ? (
                        <Check className="h-3 w-3" />
                      ) : (
                        <Plus className="h-3 w-3" />
                      )}
                      {preset.label}
                    </Button>
                  );
                })}
                {outdatedSeriesEntries.length > 0 && (
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    disabled={syncingAllPresets || syncingSeriesId !== null}
                    onClick={handleSyncAllSeriesPresets}
                    data-tip="同步补齐内置预设新增域名"
                    data-tip-desc={outdatedSeriesEntries
                      .map((it) => `${it.series.name} (+${it.missing.length})`)
                      .join(" / ")}
                    className="ml-auto h-6 border-amber-500/40 bg-amber-500/10 px-2.5 text-[11px] text-amber-700 hover:bg-amber-500/20 dark:text-amber-300"
                  >
                    {syncingAllPresets ? (
                      <Loader2 className="h-3 w-3 animate-spin" />
                    ) : (
                      <RefreshCw className="h-3 w-3" />
                    )}
                    一键补齐预设 ({outdatedSeriesEntries.length} 个模板)
                  </Button>
                )}
              </div>

              {seriesList.length === 0 ? (
                <Card className="border-dashed">
                  <CardContent className="flex flex-col items-center justify-center py-14 text-center gap-2.5">
                    <Layers className="h-9 w-9 text-muted-foreground/45" />
                    <div className="text-sm font-medium">暂无家宽模板</div>
                  </CardContent>
                </Card>
              ) : (
                <div className="grid grid-cols-1 min-[1180px]:grid-cols-2 items-start gap-3">
                  {seriesList.map((s) => {
                    const hits = stats?.rule_hits?.[s.id] || 0;
                    const apps = s.apps || [];
                    const domains = s.domains || [];
                    const isExpanded = !!expandedSeries[s.id];
                    const defaultDomainLimit = 8;
                    const visibleDomains = isExpanded ? domains : domains.slice(0, defaultDomainLimit);
                    const hiddenCount = domains.length - visibleDomains.length;
                    const missingPreset = findMissingPresetDomains(s);
                    const isSyncingThis = syncingSeriesId === s.id || syncingAllPresets;
                    const cardAppAnalysis = analyzeSeriesApps(
                      resolveSeriesPreset(s.name, domains),
                      apps,
                      installedApps
                    );
                    const unlinkedRecommended = cardAppAnalysis.recommended.filter((r) => !r.linked);

                    return (
                      <Card key={s.id} className={!s.enabled ? "opacity-65" : undefined}>
                        <CardContent className="p-3.5 space-y-2.5">
                          <div className="flex items-center justify-between gap-2">
                            <div className="flex min-w-0 items-center gap-1.5">
                              <h3
                                className="truncate text-sm font-semibold tracking-tight"
                                data-tip={s.name}
                                data-tip-overflow="true"
                              >
                                {s.name}
                              </h3>
                              <Badge variant="outline" className="shrink-0 px-1.5 py-0 text-[10.5px]">
                                {apps.length} 应用 / {domains.length} 域名
                              </Badge>
                              {hits > 0 && (
                                <Badge variant="success" className="shrink-0 px-1.5 py-0 text-[10.5px]">
                                  命中 {hits}
                                </Badge>
                              )}
                              {missingPreset && (
                                <button
                                  type="button"
                                  disabled={isSyncingThis}
                                  onClick={() => handleSyncSeriesPreset(s, missingPreset.missing)}
                                  data-tip={`追加 ${missingPreset.missing.length} 个预设新增域名`}
                                  data-tip-desc={missingPreset.missing.join(", ")}
                                  className="inline-flex shrink-0 items-center gap-1 rounded-md border border-amber-500/40 bg-amber-500/10 px-1.5 py-0.5 text-[10.5px] font-medium text-amber-700 hover:bg-amber-500/20 dark:text-amber-300 transition-colors cursor-pointer disabled:opacity-50"
                                >
                                  {isSyncingThis ? (
                                    <Loader2 className="h-2.5 w-2.5 animate-spin" />
                                  ) : (
                                    <Plus className="h-2.5 w-2.5" />
                                  )}
                                  补齐 {missingPreset.missing.length} 域名
                                </button>
                              )}
                            </div>

                            <div className="flex shrink-0 items-center gap-1">
                              <Switch
                                checked={s.enabled}
                                onCheckedChange={(v) => handleToggleSeries(s, v)}
                                aria-label={`启用模板 ${s.name}`}
                              />
                              <Button
                                size="icon"
                                variant="ghost"
                                className="h-7 w-7"
                                onClick={() => openEditSeriesDialog(s)}
                                data-tip="编辑模板规则"
                              >
                                <Pencil className="h-3.5 w-3.5" />
                              </Button>
                              <Button
                                size="icon"
                                variant="ghost"
                                className="h-7 w-7 text-destructive hover:text-destructive"
                                onClick={() => handleDeleteSeries(s.id)}
                                data-tip="删除此模板"
                              >
                                <Trash2 className="h-3.5 w-3.5" />
                              </Button>
                            </div>
                          </div>

                          <div className="grid gap-2 border-t pt-2.5">
                            <div className="flex items-center gap-2.5">
                              <span className="w-14 shrink-0 text-[11px] font-medium text-muted-foreground">
                                出口节点
                              </span>
                              <div className="flex min-w-0 flex-1 flex-wrap items-center gap-1.5">
                                <Select value={s.proxy_id} onValueChange={(v) => handleChangeSeriesProxy(s, v)}>
                                  <SelectTrigger className="h-7 w-full max-w-[260px] text-[11px]">
                                    <SelectValue placeholder="选择住宅出口" />
                                  </SelectTrigger>
                                  <SelectContent>
                                    {proxies.map((p) => (
                                      <SelectItem key={p.id} value={p.id}>
                                        {proxyOptionLabel(p)}
                                      </SelectItem>
                                    ))}
                                  </SelectContent>
                                </Select>
                                {s.backup_proxy_id && s.backup_proxy_id !== s.proxy_id && (() => {
                                  const bp = proxies.find((x) => x.id === s.backup_proxy_id);
                                  return bp ? (
                                    <Badge
                                      variant="outline"
                                      className="h-6 px-1.5 text-[10px] font-normal text-muted-foreground"
                                      data-tip={`主节点不可达时自动切至备用家宽：${bp.name}`}
                                    >
                                      备: {bp.name}
                                    </Badge>
                                  ) : null;
                                })()}
                                <Badge
                                  variant="secondary"
                                  className="h-6 px-1.5 text-[10px] font-normal text-muted-foreground"
                                  data-tip={
                                    s.fail_mode === "fallback_proxy"
                                      ? "家宽节点全部不可达时允许回退常规代理"
                                      : "严格防泄漏熔断：家宽不可达时直接阻断，绝不退回公用代理或本地直连"
                                  }
                                >
                                  {s.fail_mode === "fallback_proxy" ? "故障回退常规" : "防泄漏熔断"}
                                </Badge>
                              </div>
                            </div>

                            <div className="flex items-start gap-2.5">
                              <span className="w-14 shrink-0 pt-1 text-[11px] font-medium text-muted-foreground">
                                关联应用
                              </span>
                              <div className="flex min-w-0 flex-1 flex-wrap items-center gap-1.5">
                                {apps.map((a) => (
                                  <div
                                    key={a.app_path}
                                    className="group inline-flex max-w-full items-center gap-1.5 rounded-md border border-emerald-500/30 bg-emerald-500/5 px-2 py-0.5 text-[11px]"
                                    data-tip={`${a.app_name} (已关联)`}
                                    data-tip-desc={a.app_path}
                                  >
                                    <AppIconBadge path={a.app_path} size="xs" />
                                    <span className="truncate font-medium text-foreground">{a.app_name}</span>
                                    <span className="shrink-0 rounded bg-emerald-500/15 px-1 py-0 text-[9.5px] font-medium text-emerald-700 dark:text-emerald-400">
                                      已关联
                                    </span>
                                    <button
                                      type="button"
                                      onClick={() =>
                                        void browseAppNative({
                                          preferredName: a.app_name,
                                          replacePath: a.app_path,
                                          directSeries: s,
                                        })
                                      }
                                      data-tip="更换安装路径"
                                      className="rounded p-0.5 text-muted-foreground/75 hover:bg-muted hover:text-foreground transition-colors cursor-pointer shrink-0"
                                      aria-label={`更换 ${a.app_name} 路径`}
                                    >
                                      <FolderOpen className="h-3 w-3" />
                                    </button>
                                    <button
                                      type="button"
                                      onClick={() =>
                                        void handleQuickUnlinkSeriesApp(s, a.app_path, a.app_name)
                                      }
                                      data-tip="取消关联此应用"
                                      className="rounded p-0.5 text-muted-foreground/75 hover:bg-destructive/15 hover:text-destructive transition-colors cursor-pointer shrink-0"
                                      aria-label={`取消关联 ${a.app_name}`}
                                    >
                                      <X className="h-3 w-3" />
                                    </button>
                                  </div>
                                ))}

                                {unlinkedRecommended.map(({ spec, detected }) =>
                                  detected ? (
                                    <div
                                      key={spec.key}
                                      className="inline-flex max-w-full items-center gap-1.5 rounded-md border border-dashed border-amber-500/45 bg-amber-500/5 px-2 py-0.5 text-[11px]"
                                      data-tip={`已自动识别本机 ${spec.name} (${spec.desc})`}
                                      data-tip-desc={`识别路径: ${detected.path}`}
                                    >
                                      <AppIconBadge path={detected.path} size="xs" />
                                      <span className="truncate font-medium text-foreground/90">{spec.name}</span>
                                      <span className="shrink-0 rounded bg-amber-500/15 px-1 py-0 text-[9.5px] font-medium text-amber-700 dark:text-amber-300">
                                        已识别路径
                                      </span>
                                      <button
                                        type="button"
                                        onClick={() =>
                                          void handleQuickLinkSeriesApp(s, {
                                            app_name: spec.name,
                                            app_path: detected.path,
                                          })
                                        }
                                        className="inline-flex shrink-0 items-center gap-0.5 rounded bg-primary/10 px-1.5 py-0.5 text-[10px] font-medium text-primary hover:bg-primary/20 transition-colors cursor-pointer"
                                      >
                                        <Plus className="h-2.5 w-2.5" />
                                        一键关联
                                      </button>
                                      <button
                                        type="button"
                                        onClick={() =>
                                          void browseAppNative({
                                            preferredName: spec.name,
                                            directSeries: s,
                                          })
                                        }
                                        data-tip="更换为其他路径"
                                        className="rounded p-0.5 text-muted-foreground/75 hover:bg-muted hover:text-foreground transition-colors cursor-pointer shrink-0"
                                        aria-label={`选择 ${spec.name} 安装路径`}
                                      >
                                        <FolderOpen className="h-3 w-3" />
                                      </button>
                                    </div>
                                  ) : (
                                    <div
                                      key={spec.key}
                                      className="inline-flex max-w-full items-center gap-1 rounded-md border border-dashed border-border/70 bg-muted/15 px-2 py-0.5 text-[11px] opacity-80 hover:opacity-100 transition-opacity"
                                      data-tip={`${spec.name} (${spec.desc})`}
                                    >
                                      <AppWindow className="h-3 w-3 shrink-0 text-muted-foreground/60" />
                                      <span className="truncate text-muted-foreground">{spec.name}</span>
                                      <span className="shrink-0 rounded bg-muted px-1 py-0 text-[9.5px] text-muted-foreground/85">
                                        未安装
                                      </span>
                                      <button
                                        type="button"
                                        onClick={() =>
                                          void browseAppNative({
                                            preferredName: spec.name,
                                            directSeries: s,
                                          })
                                        }
                                        data-tip="指定路径"
                                        className="rounded p-0.5 text-muted-foreground/65 hover:bg-muted hover:text-foreground transition-colors cursor-pointer shrink-0"
                                        aria-label={`指定 ${spec.name} 路径`}
                                      >
                                        <FolderOpen className="h-3 w-3" />
                                      </button>
                                    </div>
                                  )
                                )}

                                <button
                                  type="button"
                                  onClick={() => void browseAppNative({ directSeries: s })}
                                  className="inline-flex items-center gap-1 rounded-md border border-dashed px-2 py-0.5 text-[10.5px] text-muted-foreground hover:border-foreground/30 hover:text-foreground transition-colors cursor-pointer"
                                >
                                  <Plus className="h-3 w-3" />
                                  其他应用
                                </button>
                              </div>
                            </div>

                            <div className="flex items-start gap-2.5">
                              <span className="w-14 shrink-0 pt-0.5 text-[11px] font-medium text-muted-foreground">
                                域名集合
                              </span>
                              <div className="flex min-w-0 flex-wrap items-center gap-1.5">
                                {domains.length === 0 ? (
                                  <span className="text-[11px] text-muted-foreground">-</span>
                                ) : (
                                  <>
                                    {visibleDomains.map((d) => (
                                      <Badge key={d} variant="secondary" className="font-mono text-[10.5px]">
                                        {d}
                                      </Badge>
                                    ))}
                                    {domains.length > defaultDomainLimit && (
                                      <Button
                                        size="sm"
                                        variant="ghost"
                                        className="h-5 px-2 text-[11px]"
                                        onClick={() =>
                                          setExpandedSeries((prev) => ({ ...prev, [s.id]: !prev[s.id] }))
                                        }
                                      >
                                        {isExpanded ? (
                                          <>
                                            <ChevronUp className="h-3 w-3" />
                                            收起
                                          </>
                                        ) : (
                                          <>
                                            <ChevronDown className="h-3 w-3" />
                                            +{hiddenCount}
                                          </>
                                        )}
                                      </Button>
                                    )}
                                  </>
                                )}
                              </div>
                            </div>
                          </div>
                        </CardContent>
                      </Card>
                    );
                  })}
                </div>
              )}
            </div>
          )}

          {/* VIEW 3: RESIDENTIAL NODES */}
          {activeNav === "nodes" && (
            <div className={proxies.length === 0 ? "space-y-3" : "grid grid-cols-1 min-[1180px]:grid-cols-2 items-start gap-3"}>
              {proxies.length === 0 ? (
                <Card className="border-dashed">
                  <CardContent className="flex flex-col items-center justify-center py-14 text-center gap-2.5">
                    <Server className="h-9 w-9 text-muted-foreground/45" />
                    <div className="text-sm font-medium">暂无家宽节点</div>
                  </CardContent>
                </Card>
              ) : (
                proxies.map((p) => {
                  const isTesting = testingProxyId === p.id;
                  const isAuditing = auditingProxyId === p.id;
                  const boundSeriesCount = seriesList.filter(
                    (s) => s.proxy_id === p.id || s.backup_proxy_id === p.id
                  ).length;
                  const hostPort = `${p.server}:${p.port}`;
                  const countryFlag = countryCodeToFlag(p.last_country);
                  const countryZh = countryCodeToZhName(p.last_country);
                  const rawColo = (p.last_colo || "").trim().toUpperCase();
                  const coloCity = coloCodeToZhCity(rawColo);
                  const fullRegionTooltip = formatCountryAndColoText(p.last_country, p.last_colo);
                  const purityLabel =
                    p.last_purity_grade === "clean"
                      ? p.last_ip_type === "cellular"
                        ? "原生蜂窝"
                        : "原生家宽"
                      : p.last_purity_grade === "risk"
                        ? "机房风险"
                        : p.last_purity_grade === "normal"
                          ? "常规商宽"
                          : "";
                  const purityTipDesc = [
                    p.last_purity_summary,
                    [p.last_asn, p.last_isp].filter(Boolean).join(" "),
                    p.last_audited_at ? `体检时间 ${p.last_audited_at}` : "",
                  ]
                    .filter(Boolean)
                    .join(" / ");

                  return (
                    <Card key={p.id}>
                      <CardContent className="p-3.5 space-y-3">
                        <div className="flex items-center justify-between gap-2.5">
                          <div className="flex items-center gap-2.5 min-w-0">
                            <div
                              className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border bg-muted/40"
                              data-tip={fullRegionTooltip || undefined}
                            >
                              {countryFlag ? (
                                <span className="text-xl leading-none select-none">{countryFlag}</span>
                              ) : (
                                <span className="font-mono text-xs font-bold text-muted-foreground">
                                  {p.last_country || "--"}
                                </span>
                              )}
                            </div>
                            <div className="min-w-0 space-y-0.5">
                              <div className="flex items-center gap-1.5 min-w-0">
                                <span className="truncate text-sm font-semibold">{p.name}</span>
                                <Badge variant="secondary" className="shrink-0 text-[10.5px]">
                                  {(p.protocol || "socks5").toUpperCase()}
                                </Badge>
                                {boundSeriesCount > 0 && (
                                  <Badge variant="outline" className="shrink-0 text-[10.5px]">
                                    {boundSeriesCount} 模板
                                  </Badge>
                                )}
                                {purityLabel && (
                                  <Badge
                                    variant={
                                      p.last_purity_grade === "clean"
                                        ? "success"
                                        : p.last_purity_grade === "risk"
                                          ? "destructive"
                                          : "outline"
                                    }
                                    className="shrink-0 text-[10.5px] cursor-help"
                                    data-tip="IP 纯净度与原生属性体检"
                                    data-tip-desc={purityTipDesc || undefined}
                                  >
                                    {purityLabel}
                                  </Badge>
                                )}
                              </div>
                              {p.name !== hostPort ? (
                                <div className="truncate font-mono text-[11px] text-muted-foreground">
                                  {hostPort}
                                  {effectiveTransitMode(p) === "auto" && p.auto_transit_node_name
                                    ? ` / 前置: ${p.auto_transit_node_name}`
                                    : ""}
                                </div>
                              ) : effectiveTransitMode(p) === "auto" && p.auto_transit_node_name ? (
                                <div
                                  className="truncate text-[11px] text-muted-foreground"
                                  data-tip={`优选前置：${p.auto_transit_node_name}`}
                                  data-tip-overflow="true"
                                >
                                  {p.last_checked_at ? `测速 ${p.last_checked_at} / ` : ""}前置: {p.auto_transit_node_name}
                                </div>
                              ) : p.last_checked_at ? (
                                <div className="text-[11px] text-muted-foreground">
                                  最近测速 {p.last_checked_at}
                                </div>
                              ) : null}
                            </div>
                          </div>

                          <div className="flex items-center gap-1.5 shrink-0">
                            <Button
                              size="sm"
                              variant="outline"
                              disabled={isTesting || isAuditing}
                              onClick={() => handleTestProxy(p.id)}
                            >
                              {isTesting ? <Loader2 className="h-3 w-3 animate-spin" /> : <Gauge className="h-3 w-3" />}
                              {isTesting ? "测速中..." : "测速"}
                            </Button>
                            <Button
                              size="sm"
                              variant="outline"
                              disabled={isAuditing || isTesting}
                              data-tip="检测 ASN 运营商类型（真住宅 ISP / 机房托管）与远端 DNS 出口一致性"
                              onClick={() => void handleAuditProxy(p.id)}
                            >
                              {isAuditing ? (
                                <Loader2 className="h-3 w-3 animate-spin" />
                              ) : (
                                <ShieldCheck className="h-3 w-3" />
                              )}
                              {isAuditing ? "体检中..." : "体检"}
                            </Button>
                            <Button
                              size="sm"
                              variant="destructive"
                              onClick={() => handleDeleteProxy(p.id)}
                            >
                              删除
                            </Button>
                          </div>
                        </div>

                        <div className="grid grid-cols-[1.08fr_1.48fr_0.64fr_1fr] gap-2 rounded-lg border bg-muted/25 px-3 py-2 text-[10.5px]">
                          <div className="min-w-0">
                            <div className="text-muted-foreground">出口 IP</div>
                            <div
                              className="mt-0.5 truncate font-mono font-medium"
                              data-tip={p.last_error || p.last_exit_ip || undefined}
                              data-tip-overflow="true"
                            >
                              {p.last_error ? (
                                <span className="inline-flex items-center gap-1 text-rose-600 dark:text-rose-400">
                                  <ShieldAlert className="h-3 w-3 shrink-0" />
                                  <span className="truncate">
                                    {p.last_exit_ip ? `${p.last_exit_ip} (异常)` : "不可达"}
                                  </span>
                                </span>
                              ) : p.last_exit_ip ? (
                                <span className="inline-flex items-center gap-1 text-emerald-600 dark:text-emerald-400">
                                  <CheckCircle2 className="h-3 w-3 shrink-0" />
                                  <span className="truncate">{p.last_exit_ip}</span>
                                </span>
                              ) : (
                                "-"
                              )}
                            </div>
                          </div>
                          <div className="min-w-0">
                            <div className="text-muted-foreground">区域</div>
                            <div
                              className="mt-0.5 truncate font-medium"
                              data-tip={fullRegionTooltip || undefined}
                              data-tip-overflow="true"
                            >
                              {p.last_country ? (
                                rawColo ? (
                                  coloCity ? (
                                    coloCity === countryZh ? (
                                      <span>
                                        {countryZh}{" "}
                                        <span className="font-mono text-muted-foreground">({rawColo})</span>
                                      </span>
                                    ) : (
                                      <span>
                                        {countryZh} / {coloCity}{" "}
                                        <span className="font-mono text-muted-foreground">({rawColo})</span>
                                      </span>
                                    )
                                  ) : (
                                    <span>
                                      {countryZh}{" "}
                                      <span className="font-mono text-muted-foreground">/ {rawColo}</span>
                                    </span>
                                  )
                                ) : (
                                  <span>
                                    {countryZh}{" "}
                                    <span className="font-mono text-muted-foreground">
                                      ({p.last_country.toUpperCase()})
                                    </span>
                                  </span>
                                )
                              ) : (
                                <span className="font-mono">-</span>
                              )}
                            </div>
                          </div>
                          <div className="min-w-0">
                            <div className="text-muted-foreground">延迟</div>
                            <div className="mt-0.5 font-mono font-medium">
                              {p.last_latency_ms ? `${p.last_latency_ms} ms` : "-"}
                            </div>
                          </div>
                          <div className="min-w-0">
                            <div className="text-muted-foreground">本地端口</div>
                            <div className="mt-0.5 truncate font-mono font-medium">127.0.0.1:{p.local_port}</div>
                          </div>
                        </div>

                        {(p.last_asn || p.last_isp || p.last_purity_summary) && (
                          <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border bg-background/60 px-2.5 py-1.5 text-[10.5px] text-muted-foreground">
                            <span className="truncate font-mono">
                              {[p.last_asn, p.last_isp].filter(Boolean).join(" / ") || "已完成出口体检"}
                            </span>
                            {p.last_purity_summary && (
                              <span className="truncate">{p.last_purity_summary}</span>
                            )}
                          </div>
                        )}

                        {p.last_error && (
                          <div className="text-xs text-rose-600 dark:text-rose-400 leading-relaxed">{p.last_error}</div>
                        )}
                      </CardContent>
                    </Card>
                  );
                })
              )}
            </div>
          )}

          {/* VIEW 4: MONITOR */}
          {activeNav === "monitor" && (
            <div className="space-y-2.5">
              {/* Top Row: Live Speed Waveform + Categorized Traffic Usage */}
              <div className="grid grid-cols-12 gap-2.5">
                <Card className="col-span-12 xl:col-span-5 min-w-0">
                  <CardContent className="p-3 space-y-2">
                    {(() => {
                      const scopeDownBps =
                        chartScope === "residential"
                          ? monitorData?.res_down_bps
                          : chartScope === "proxy"
                            ? monitorData?.proxy_down_bps
                            : chartScope === "direct"
                              ? monitorData?.direct_down_bps
                              : monitorData?.down_bps;
                      const scopeUpBps =
                        chartScope === "residential"
                          ? monitorData?.res_up_bps
                          : chartScope === "proxy"
                            ? monitorData?.proxy_up_bps
                            : chartScope === "direct"
                              ? monitorData?.direct_up_bps
                              : monitorData?.up_bps;
                      const scopeTotalBytes =
                        chartScope === "residential"
                          ? (monitorData?.res_down_bytes || 0) + (monitorData?.res_up_bytes || 0)
                          : chartScope === "proxy"
                            ? (monitorData?.proxy_down_bytes || 0) + (monitorData?.proxy_up_bytes || 0)
                            : chartScope === "direct"
                              ? (monitorData?.direct_down_bytes || 0) + (monitorData?.direct_up_bytes || 0)
                              : (monitorData?.total_down_bytes || 0) + (monitorData?.total_up_bytes || 0);
                      return (
                        <>
                          <div className="flex items-center justify-between gap-2 min-w-0">
                            <span className="whitespace-nowrap truncate text-[11px] font-medium text-muted-foreground">
                              实时速率{" "}
                              <span className="font-mono text-[10px]">({formatBytes(scopeTotalBytes)})</span>
                            </span>
                            <div className="inline-flex shrink-0 items-center rounded-md bg-muted p-0.5">
                              {(
                                [
                                  ["all", "总流量"],
                                  ["residential", "家宽"],
                                  ["proxy", "常规"],
                                  ["direct", "直连"],
                                ] as [ChartScope, string][]
                              ).map(([val, label]) => (
                                <button
                                  key={val}
                                  type="button"
                                  onClick={() => setChartScope(val)}
                                  className={`rounded px-1.5 py-0.5 text-[10px] font-medium transition-colors cursor-pointer ${
                                    chartScope === val
                                      ? "bg-background text-foreground shadow-sm"
                                      : "text-muted-foreground hover:text-foreground"
                                  }`}
                                >
                                  {label}
                                </button>
                              ))}
                            </div>
                          </div>

                          <div className="flex items-baseline justify-between gap-3">
                            <div className="flex items-baseline gap-1.5">
                              <ArrowDown className="h-3.5 w-3.5 text-emerald-500 shrink-0 self-center" />
                              <span className="text-lg font-bold font-mono tabular-nums text-emerald-600 dark:text-emerald-400">
                                {formatSpeed(scopeDownBps)}
                              </span>
                            </div>
                            <div className="flex items-baseline gap-1.5">
                              <ArrowUp className="h-3 w-3 text-sky-500 shrink-0 self-center" />
                              <span className="text-sm font-semibold font-mono tabular-nums text-sky-600 dark:text-sky-400">
                                {formatSpeed(scopeUpBps)}
                              </span>
                            </div>
                          </div>

                          <SpeedSparkline
                            history={monitorData?.history || []}
                            scope={chartScope}
                          />
                        </>
                      );
                    })()}
                  </CardContent>
                </Card>

                <div className="col-span-12 xl:col-span-7 grid grid-cols-3 gap-2.5">
                  {/* Card A: Residential Usage */}
                  <Card className="min-w-0">
                    <CardContent className="p-3 flex h-full min-w-0 flex-col justify-between">
                      <div>
                        <div className="flex items-center justify-between gap-1.5 min-w-0">
                          <span className="whitespace-nowrap text-[11px] text-muted-foreground">家宽用量</span>
                          <Badge variant="success" className="px-1.5 py-0 font-mono text-[10px]">
                            {monitorData?.active_residential || 0} 活跃
                          </Badge>
                        </div>
                        <div className="mt-1 whitespace-nowrap text-lg font-bold font-mono tabular-nums text-emerald-600 dark:text-emerald-400">
                          {formatBytes((monitorData?.res_down_bytes || 0) + (monitorData?.res_up_bytes || 0))}
                        </div>
                      </div>
                      <div className="mt-1.5 space-y-0.5 min-w-0 text-[10.5px] text-muted-foreground font-mono tabular-nums">
                        <div
                          className="whitespace-nowrap truncate"
                          data-tip={`↓ ${formatBytes(monitorData?.res_down_bytes)} / ↑ ${formatBytes(monitorData?.res_up_bytes)}`}
                          data-tip-overflow="true"
                        >
                          ↓ {formatBytes(monitorData?.res_down_bytes)} / ↑ {formatBytes(monitorData?.res_up_bytes)}
                        </div>
                        <div
                          className="whitespace-nowrap truncate"
                          data-tip={`命中 ${pinnedHits} 次 (${pinnedRatio}%)`}
                          data-tip-overflow="true"
                        >
                          命中 {pinnedHits} 次 ({pinnedRatio}%)
                        </div>
                      </div>
                    </CardContent>
                  </Card>

                  {/* Card B: General Clash Usage */}
                  <Card className="min-w-0">
                    <CardContent className="p-3 flex h-full min-w-0 flex-col justify-between">
                      <div>
                        <div className="flex items-center justify-between gap-1.5 min-w-0">
                          <span className="whitespace-nowrap text-[11px] text-muted-foreground">常规用量</span>
                          <Badge
                            variant="outline"
                            className="border-sky-500/30 bg-sky-500/10 px-1.5 py-0 font-mono text-[10px] text-sky-600 dark:text-sky-400"
                          >
                            {monitorData?.active_proxy || 0} 活跃
                          </Badge>
                        </div>
                        <div className="mt-1 whitespace-nowrap text-lg font-bold font-mono tabular-nums text-sky-600 dark:text-sky-400">
                          {formatBytes((monitorData?.proxy_down_bytes || 0) + (monitorData?.proxy_up_bytes || 0))}
                        </div>
                      </div>
                      <div className="mt-1.5 space-y-0.5 min-w-0 text-[10.5px] text-muted-foreground">
                        <div
                          className="whitespace-nowrap truncate font-mono tabular-nums"
                          data-tip={`↓ ${formatBytes(monitorData?.proxy_down_bytes)} / ↑ ${formatBytes(monitorData?.proxy_up_bytes)}`}
                          data-tip-overflow="true"
                        >
                          ↓ {formatBytes(monitorData?.proxy_down_bytes)} / ↑ {formatBytes(monitorData?.proxy_up_bytes)}
                        </div>
                        <div
                          className="truncate"
                          data-tip={clash?.enabled ? clashSelectedNodeName : undefined}
                          data-tip-overflow="true"
                        >
                          {clash?.enabled ? clashSelectedNodeName : "常规代理未开启"}
                        </div>
                      </div>
                    </CardContent>
                  </Card>

                  {/* Card C: Direct Usage & System Engine */}
                  <Card className="min-w-0">
                    <CardContent className="p-3 flex h-full min-w-0 flex-col justify-between">
                      <div>
                        <div className="flex items-center justify-between gap-1.5 min-w-0">
                          <span className="whitespace-nowrap text-[11px] text-muted-foreground">直连用量</span>
                          <Badge variant="outline" className="px-1.5 py-0 font-mono text-[10px]">
                            {monitorData?.active_direct || 0} 活跃
                          </Badge>
                        </div>
                        <div className="mt-1 whitespace-nowrap text-lg font-bold font-mono tabular-nums">
                          {formatBytes((monitorData?.direct_down_bytes || 0) + (monitorData?.direct_up_bytes || 0))}
                        </div>
                      </div>
                      <div className="mt-1.5 space-y-0.5 min-w-0 text-[10.5px] text-muted-foreground font-mono">
                        <div
                          className={`whitespace-nowrap truncate ${
                            !status?.system_proxy_managed &&
                            !status?.tun_active &&
                            (status?.config.enabled || clash?.enabled)
                              ? "font-medium text-amber-600 dark:text-amber-400"
                              : ""
                          }`}
                        >
                          {status?.tun_active && status?.system_proxy_managed
                            ? `TUN + 系统代理 :${status.system_proxy_port}`
                            : status?.tun_active
                              ? "TUN 已接管"
                              : status?.system_proxy_managed
                                ? `系统代理 :${status.system_proxy_port}`
                                : "流量未接管"}
                        </div>
                        {(() => {
                          const envLine = `${env?.physical_interface || (isWindows ? "Ethernet" : "en0")}${
                            status?.tun_active ? " / TUN" : ""
                          }${monitorData?.memory_bytes ? ` / 内存 ${formatBytes(monitorData.memory_bytes)}` : ""}`;
                          return (
                            <div
                              className="whitespace-nowrap truncate"
                              data-tip={envLine}
                              data-tip-overflow="true"
                            >
                              {envLine}
                            </div>
                          );
                        })()}
                      </div>
                    </CardContent>
                  </Card>
                </div>
              </div>

              {/* Middle Row: Per-Series Residential Traffic & Hit Breakdown (only enabled & active series) */}
              {activeMonitorSeriesList.length > 0 && (
                <Card>
                  <CardContent className="p-3 space-y-2">
                    <div className="flex items-center justify-between">
                      <span className="text-xs font-semibold">家宽模板用量与命中明细</span>
                      <span className="font-mono text-[11px] text-muted-foreground">
                        总活跃 {monitorData?.active_residential || 0} 连接
                      </span>
                    </div>
                    <div className="space-y-2">
                      {(() => {
                        const resTotal = (monitorData?.res_down_bytes || 0) + (monitorData?.res_up_bytes || 0);
                        return activeMonitorSeriesList.map((s) => {
                          const hits = stats?.rule_hits?.[s.id] || 0;
                          const su = monitorData?.series_usage?.[s.id];
                          const sBytes = (su?.download_bytes || 0) + (su?.upload_bytes || 0);
                          const sDownBps = su?.down_bps || 0;
                          const sUpBps = su?.up_bps || 0;
                          const pct =
                            resTotal > 0
                              ? Math.min(100, Math.round((sBytes / resTotal) * 100))
                              : pinnedHits > 0
                                ? Math.min(100, Math.round((hits / pinnedHits) * 100))
                                : 0;
                          const target = proxies.find((p) => p.id === s.proxy_id);
                          return (
                            <div key={s.id} className="space-y-1">
                              <div className="flex items-center justify-between gap-2 text-[11px]">
                                <div className="flex items-center gap-2 min-w-0">
                                  <span className="font-medium truncate">{s.name}</span>
                                  {su && su.active_count > 0 && (
                                    <Badge variant="success" className="px-1.5 py-0 font-mono text-[9.5px]">
                                      {su.active_count} 活跃
                                    </Badge>
                                  )}
                                  {sDownBps > 0 && (
                                    <span className="font-mono text-[10.5px] text-emerald-600 dark:text-emerald-400 tabular-nums">
                                      ↓ {formatSpeed(sDownBps)}
                                    </span>
                                  )}
                                  {sUpBps > 0 && (
                                    <span className="font-mono text-[10.5px] text-sky-600 dark:text-sky-400 tabular-nums">
                                      ↑ {formatSpeed(sUpBps)}
                                    </span>
                                  )}
                                </div>
                                <span
                                  className="font-mono text-muted-foreground tabular-nums shrink-0 cursor-help"
                                  data-tip={target?.last_error ? `连接异常：${target.last_error}` : "模板累计上下行明细"}
                                  data-tip-desc={`下载 ${formatBytes(su?.download_bytes)} / 上传 ${formatBytes(su?.upload_bytes)}`}
                                >
                                  <span className="font-semibold text-foreground">{formatBytes(sBytes)}</span>
                                  {" / "}命中 {hits} →{" "}
                                  {target?.last_country && countryCodeToFlag(target.last_country)
                                    ? `${countryCodeToFlag(target.last_country)} `
                                    : ""}
                                  {target?.last_exit_ip || target?.name || "-"}
                                  {target?.last_error ? (
                                    <span className="ml-1 text-rose-600 dark:text-rose-400">(异常)</span>
                                  ) : null}
                                </span>
                              </div>
                              <div className="h-1.5 w-full overflow-hidden rounded-full bg-muted">
                                <div
                                  className={`h-full rounded-full transition-all ${
                                    target?.last_error
                                      ? "bg-rose-500/85"
                                      : hasSysProxyIssue
                                        ? "bg-amber-500/80"
                                        : "bg-emerald-500"
                                  }`}
                                  style={{ width: `${pct}%` }}
                                />
                              </div>
                            </div>
                          );
                        });
                      })()}
                    </div>
                  </CardContent>
                </Card>
              )}

              {/* Bottom Row: Live Active Connections vs History Log */}
              <Card>
                <CardContent className="p-0">
                  <div className="flex flex-wrap items-center gap-1.5 border-b px-3 py-2">
                    <div className="flex flex-wrap items-center gap-1.5">
                      {/* Mode Switcher: Live vs History */}
                      <div className="inline-flex h-7 shrink-0 items-center gap-0.5 rounded-lg bg-muted p-0.5">
                        <button
                          type="button"
                          onClick={() => setMonitorTab("live")}
                          className={`inline-flex h-6 items-center rounded-md px-2 text-[11px] font-medium transition-colors cursor-pointer tabular-nums ${
                            monitorTab === "live"
                              ? "bg-background text-foreground shadow-sm"
                              : "text-muted-foreground hover:text-foreground"
                          }`}
                        >
                          实时连接 ({monitorData?.active_total || 0})
                        </button>
                        <button
                          type="button"
                          onClick={() => setMonitorTab("history")}
                          className={`inline-flex h-6 items-center rounded-md px-2 text-[11px] font-medium transition-colors cursor-pointer ${
                            monitorTab === "history"
                              ? "bg-background text-foreground shadow-sm"
                              : "text-muted-foreground hover:text-foreground"
                          }`}
                        >
                          历史记录
                        </button>
                      </div>

                      {/* Category Filter */}
                      <div className="inline-flex h-7 shrink-0 items-center gap-0.5 rounded-lg bg-muted p-0.5">
                        {(
                          [
                            ["all", "全部"],
                            ["residential", "家宽"],
                            ["proxy", "常规"],
                            ["direct", "直连"],
                          ] as [MonitorCategory, string][]
                        ).map(([val, label]) => (
                          <button
                            key={val}
                            type="button"
                            onClick={() => setMonitorCategory(val)}
                            className={`inline-flex h-6 items-center rounded-md px-2 text-[11px] font-medium transition-colors cursor-pointer ${
                              monitorCategory === val
                                ? "bg-background text-foreground shadow-sm"
                                : "text-muted-foreground hover:text-foreground"
                            }`}
                          >
                            {label}
                          </button>
                        ))}
                      </div>

                      {monitorTab === "history" && monitorCategory === "residential" && (
                        <div className="inline-flex h-7 shrink-0 items-center gap-0.5 rounded-lg border bg-background p-0.5">
                          {(
                            [
                              ["all", "全部"],
                              ["domain", "域名"],
                              ["app", "应用"],
                              ["tun", "TUN"],
                            ] as [MonitorFilter, string][]
                          ).map(([val, label]) => (
                            <button
                              key={val}
                              type="button"
                              onClick={() => setMonitorFilter(val)}
                              className={`inline-flex h-6 items-center rounded-md px-2 text-[11px] font-medium transition-colors cursor-pointer ${
                                monitorFilter === val
                                  ? "bg-muted text-foreground"
                                  : "text-muted-foreground hover:text-foreground"
                              }`}
                            >
                              {label}
                            </button>
                          ))}
                        </div>
                      )}
                    </div>

                    <div className="ml-auto flex min-w-[230px] flex-1 items-center justify-end gap-1.5">
                      {monitorTab === "live" && (
                        <div className="inline-flex h-7 shrink-0 items-center gap-0.5 rounded-lg bg-muted p-0.5">
                          {(
                            [
                              ["speed", "按速率"],
                              ["traffic", "按流量"],
                              ["recent", "按最新"],
                            ] as [LiveSortBy, string][]
                          ).map(([val, label]) => (
                            <button
                              key={val}
                              type="button"
                              onClick={() => setLiveSortBy(val)}
                              className={`inline-flex h-6 items-center rounded-md px-2 text-[11px] font-medium transition-colors cursor-pointer ${
                                liveSortBy === val
                                  ? "bg-background text-foreground shadow-sm"
                                  : "text-muted-foreground hover:text-foreground"
                              }`}
                            >
                              {label}
                            </button>
                          ))}
                        </div>
                      )}

                      <div className="relative min-w-[116px] flex-1 max-w-[200px]">
                        <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted-foreground" />
                        <Input
                          value={monitorQuery}
                          onChange={(e) => setMonitorQuery(e.target.value)}
                          placeholder="搜索进程、域名、IP..."
                          className="h-7 pl-7 pr-6 text-[11px]"
                        />
                        {monitorQuery && (
                          <button
                            type="button"
                            onClick={() => setMonitorQuery("")}
                            aria-label="清空搜索"
                            className="absolute right-1.5 top-1/2 -translate-y-1/2 rounded p-0.5 text-muted-foreground hover:text-foreground cursor-pointer"
                          >
                            <X className="h-3 w-3" />
                          </button>
                        )}
                      </div>
                    </div>
                  </div>

                  {monitorTab === "live" ? (
                    <div className="max-h-[400px] overflow-auto [scrollbar-gutter:stable]">
                      <table className="w-full min-w-[560px] table-fixed text-left text-[11px]">
                        <colgroup>
                          <col style={{ width: "calc((100% - 228px) * 0.21)" }} />
                          <col style={{ width: "calc((100% - 228px) * 0.33)" }} />
                          <col style={{ width: "calc((100% - 228px) * 0.25)" }} />
                          <col style={{ width: "calc((100% - 228px) * 0.21)" }} />
                          <col className="w-[98px]" />
                          <col className="w-[68px]" />
                          <col className="w-[62px]" />
                        </colgroup>
                        <thead className="sticky top-0 bg-muted/60 text-muted-foreground backdrop-blur">
                          <tr className="border-b">
                            <th className="px-3 py-2 font-medium">进程</th>
                            <th className="px-2 py-2 font-medium">目标</th>
                            <th className="px-2 py-2 font-medium">归属 / 规则</th>
                            <th className="px-2 py-2 font-medium">出口</th>
                            <th className="px-2 py-2 font-medium text-right">速率</th>
                            <th className="px-2 py-2 font-medium text-right">流量</th>
                            <th className="px-3 py-2 font-medium text-right">时长</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y">
                          {filteredLiveConnections.length === 0 ? (
                            <tr>
                              <td colSpan={7} className="py-10 text-center text-xs text-muted-foreground">
                                暂无活跃连接
                              </td>
                            </tr>
                          ) : (
                            filteredLiveConnections.map((c) => {
                              const totalConnBytes = c.download_bytes + c.upload_bytes;
                              return (
                                <tr
                                  key={c.id}
                                  onClick={() => openConnDetail(c)}
                                  className="group hover:bg-muted/40 transition-colors cursor-pointer"
                                >
                                  <td className="px-3 py-2">
                                    <div className="flex min-w-0 items-center gap-1.5">
                                      <AppIconBadge path={c.source_icon} size="xs" />
                                      <span
                                        className="truncate font-medium"
                                        data-tip={`${c.source_app || "系统进程"}${c.pid && c.pid > 0 ? ` (PID ${c.pid})` : ""}`}
                                        data-tip-overflow="true"
                                      >
                                        {c.source_app || "系统进程"}
                                      </span>
                                      {c.pid && c.pid > 0 ? (
                                        <span className="shrink-0 font-mono text-[10px] text-muted-foreground">:{c.pid}</span>
                                      ) : null}
                                    </div>
                                  </td>
                                  <td className="px-2 py-2">
                                    <div className="flex min-w-0 items-center gap-1.5">
                                      <Badge variant="outline" className="px-1 py-0 font-mono text-[9.5px] uppercase shrink-0">
                                        {c.network}
                                      </Badge>
                                      <span
                                        className="truncate font-mono select-text"
                                        data-tip={
                                          c.dest_port && !c.target.includes(":")
                                            ? `${c.target}:${c.dest_port}`
                                            : c.target
                                        }
                                        data-tip-overflow="true"
                                      >
                                        {c.target}
                                        {c.dest_port && !c.target.includes(":") ? `:${c.dest_port}` : ""}
                                      </span>
                                    </div>
                                  </td>
                                  <td className="px-2 py-2">
                                    <div className="flex min-w-0 items-center gap-1.5">
                                      {c.category === "proxy" ? (
                                        <Badge
                                          variant="outline"
                                          className="shrink-0 border-sky-500/30 bg-sky-500/10 px-1.5 py-0 text-[10px] text-sky-600 dark:text-sky-400"
                                        >
                                          常规
                                        </Badge>
                                      ) : c.category === "direct" ? (
                                        <Badge variant="outline" className="shrink-0 px-1.5 py-0 text-[10px] text-muted-foreground">
                                          直连
                                        </Badge>
                                      ) : c.match_type === "domain" ? (
                                        <Badge variant="success" className="shrink-0 px-1.5 py-0 text-[10px]">
                                          家宽/域名
                                        </Badge>
                                      ) : c.match_type === "tun" ? (
                                        <Badge variant="warning" className="shrink-0 px-1.5 py-0 text-[10px]">
                                          家宽/TUN
                                        </Badge>
                                      ) : (
                                        <Badge variant="success" className="shrink-0 px-1.5 py-0 text-[10px]">
                                          家宽/应用
                                        </Badge>
                                      )}
                                      <span
                                        className="truncate font-medium"
                                        data-tip={c.series_name}
                                        data-tip-overflow="true"
                                      >
                                        {c.series_name}
                                      </span>
                                    </div>
                                  </td>
                                  <td
                                    className={`truncate px-2 py-2 font-mono whitespace-nowrap ${
                                      c.category === "residential"
                                        ? "text-emerald-600 dark:text-emerald-400"
                                        : c.category === "proxy"
                                          ? "text-sky-600 dark:text-sky-400"
                                          : "text-muted-foreground"
                                    }`}
                                    data-tip={c.exit_name}
                                    data-tip-overflow="true"
                                  >
                                    {c.exit_name}
                                  </td>
                                  <td className="overflow-hidden px-2 py-2 text-right font-mono tabular-nums whitespace-nowrap">
                                    {c.down_bps > 0 && c.up_bps > 0 ? (
                                      <div className="flex flex-col items-end leading-[1.2] text-[10px]">
                                        <span className="text-emerald-600 dark:text-emerald-400">
                                          ↓ {formatSpeed(c.down_bps)}
                                        </span>
                                        <span className="text-sky-600 dark:text-sky-400">
                                          ↑ {formatSpeed(c.up_bps)}
                                        </span>
                                      </div>
                                    ) : c.down_bps > 0 ? (
                                      <span className="text-emerald-600 dark:text-emerald-400">
                                        ↓ {formatSpeed(c.down_bps)}
                                      </span>
                                    ) : c.up_bps > 0 ? (
                                      <span className="text-sky-600 dark:text-sky-400">
                                        ↑ {formatSpeed(c.up_bps)}
                                      </span>
                                    ) : (
                                      <span className="text-muted-foreground/50">-</span>
                                    )}
                                  </td>
                                  <td
                                    className="px-2 py-2 text-right font-mono tabular-nums whitespace-nowrap cursor-help"
                                    data-tip={`下载 ${formatBytes(c.download_bytes)} / 上传 ${formatBytes(c.upload_bytes)}`}
                                  >
                                    {formatBytes(totalConnBytes)}
                                  </td>
                                  <td className="px-3 py-2 text-right font-mono tabular-nums whitespace-nowrap text-muted-foreground">
                                    <div className="inline-flex items-center justify-end gap-1">
                                      <span>{formatDuration(c.duration_sec)}</span>
                                      <button
                                        type="button"
                                        disabled={closingConnId === c.id}
                                        onClick={(e) => {
                                          e.stopPropagation();
                                          void handleCloseConnection(c.id);
                                        }}
                                        className="rounded p-0.5 opacity-0 group-hover:opacity-100 text-muted-foreground hover:bg-destructive/15 hover:text-destructive transition-opacity cursor-pointer"
                                        data-tip="强制断开此连接"
                                      >
                                        <X className="h-3 w-3" />
                                      </button>
                                    </div>
                                  </td>
                                </tr>
                              );
                            })
                          )}
                        </tbody>
                      </table>
                    </div>
                  ) : (
                    <div className="max-h-[400px] overflow-auto [scrollbar-gutter:stable]">
                      <table className="w-full min-w-[560px] table-fixed text-left text-[11px]">
                        <colgroup>
                          <col className="w-[82px]" />
                          <col style={{ width: "calc((100% - 178px) * 0.22)" }} />
                          <col className="w-[96px]" />
                          <col style={{ width: "calc((100% - 178px) * 0.23)" }} />
                          <col style={{ width: "calc((100% - 178px) * 0.31)" }} />
                          <col style={{ width: "calc((100% - 178px) * 0.24)" }} />
                        </colgroup>
                        <thead className="sticky top-0 bg-muted/60 text-muted-foreground backdrop-blur">
                          <tr className="border-b">
                            <th className="px-3.5 py-2 font-medium">时间</th>
                            <th className="px-3 py-2 font-medium">进程</th>
                            <th className="px-3 py-2 font-medium">类型</th>
                            <th className="px-3 py-2 font-medium">归属 / 规则</th>
                            <th className="px-3 py-2 font-medium">目标</th>
                            <th className="px-3.5 py-2 font-medium text-right">出口</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y">
                          {filteredEvents.length === 0 ? (
                            <tr>
                              <td colSpan={6} className="py-10 text-center text-xs text-muted-foreground">
                                暂无记录
                              </td>
                            </tr>
                          ) : (
                            filteredEvents.map((ev, idx) => {
                              const cat =
                                ev.category ||
                                (ev.match_type === "proxy" || ev.match_type === "direct"
                                  ? ev.match_type
                                  : "residential");
                              return (
                                <tr key={`${ev.seq || 0}-${ev.time}-${ev.target}-${idx}`} className="hover:bg-muted/30">
                                  <td className="px-3.5 py-2 font-mono text-muted-foreground whitespace-nowrap">
                                    {ev.time}
                                  </td>
                                  <td className="px-3 py-2">
                                    <div className="flex min-w-0 items-center gap-1.5">
                                      <AppIconBadge path={ev.source_icon} size="xs" />
                                      <span
                                        className="truncate font-medium"
                                        data-tip={ev.source_app || undefined}
                                        data-tip-overflow="true"
                                      >
                                        {ev.source_app || "-"}
                                      </span>
                                      {ev.pid > 0 && (
                                        <span className="shrink-0 font-mono text-[10px] text-muted-foreground">:{ev.pid}</span>
                                      )}
                                    </div>
                                  </td>
                                  <td className="px-3 py-2 whitespace-nowrap">
                                    {cat === "proxy" ? (
                                      <Badge
                                        variant="outline"
                                        className="border-sky-500/30 bg-sky-500/10 px-1.5 py-0 text-[10px] text-sky-600 dark:text-sky-400"
                                      >
                                        常规
                                      </Badge>
                                    ) : cat === "direct" ? (
                                      <Badge variant="outline" className="px-1.5 py-0 text-[10px] text-muted-foreground">
                                        直连
                                      </Badge>
                                    ) : ev.match_type === "domain" ? (
                                      <Badge variant="success" className="px-1.5 py-0 text-[10px]">
                                        家宽/域名
                                      </Badge>
                                    ) : ev.match_type === "tun" ? (
                                      <Badge variant="warning" className="px-1.5 py-0 text-[10px]">
                                        家宽/TUN
                                      </Badge>
                                    ) : (
                                      <Badge variant="success" className="px-1.5 py-0 text-[10px]">
                                        家宽/应用
                                      </Badge>
                                    )}
                                  </td>
                                  <td
                                    className="truncate px-3 py-2 font-medium"
                                    data-tip={ev.series_name}
                                    data-tip-overflow="true"
                                  >
                                    {ev.series_name}
                                  </td>
                                  <td
                                    className="truncate px-3 py-2 font-mono select-text"
                                    data-tip={ev.target}
                                    data-tip-overflow="true"
                                  >
                                    {ev.target}
                                  </td>
                                  <td
                                    className={`truncate px-3.5 py-2 text-right font-mono whitespace-nowrap ${
                                      cat === "residential"
                                        ? "text-emerald-600 dark:text-emerald-400"
                                        : cat === "proxy"
                                          ? "text-sky-600 dark:text-sky-400"
                                          : "text-muted-foreground"
                                    }`}
                                    data-tip={ev.proxy_name}
                                    data-tip-overflow="true"
                                  >
                                    {ev.proxy_name}
                                  </td>
                                </tr>
                              );
                            })
                          )}
                        </tbody>
                      </table>
                    </div>
                  )}
                </CardContent>
              </Card>
            </div>
          )}

          {/* VIEW 5: SETTINGS */}
          {activeNav === "settings" && (
            <div className="space-y-3.5">
              {/* Card 1: Direct Domains & IPs */}
              <Card>
                <CardContent className="p-4 space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <h3 className="text-xs font-semibold">直连域名 / IP</h3>
                      <Badge variant="secondary" className="px-1.5 py-0 font-mono text-[10px]">
                        {bypassEntries.length} 项
                      </Badge>
                      {bypassCustomized && (
                        <Badge variant="outline" className="px-1.5 py-0 text-[10px]">
                          已自定义
                        </Badge>
                      )}
                    </div>

                    <div className="flex items-center gap-1.5 shrink-0">
                      <Button
                        type="button"
                        size="sm"
                        variant="outline"
                        disabled={savingSettings}
                        onClick={openBypassBatchEditor}
                      >
                        <Pencil className="h-3 w-3" />
                        {bypassBatchMode ? "标签视图" : "批量编辑"}
                      </Button>
                      {bypassCustomized && (
                        <Button
                          type="button"
                          size="sm"
                          variant="ghost"
                          disabled={savingSettings}
                          onClick={handleResetBypass}
                        >
                          恢复默认
                        </Button>
                      )}
                    </div>
                  </div>

                  {bypassBatchMode ? (
                    <div className="space-y-2.5 pt-1">
                      <Textarea
                        rows={7}
                        value={bypassBatchDraft}
                        onChange={(e) => setBypassBatchDraft(e.target.value)}
                        placeholder={"127.0.0.1\nlocalhost\n*.local\n10.0.0.0/8\nexample.com"}
                        className="font-mono text-xs leading-relaxed"
                      />
                      <div className="flex items-center justify-end gap-2">
                        <Button
                          type="button"
                          size="sm"
                          variant="outline"
                          disabled={savingSettings}
                          onClick={() => setBypassBatchMode(false)}
                        >
                          取消
                        </Button>
                        <Button
                          type="button"
                          size="sm"
                          disabled={savingSettings}
                          onClick={handleSaveBypassBatch}
                        >
                          {savingSettings && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                          保存
                        </Button>
                      </div>
                    </div>
                  ) : (
                    <div className="space-y-2.5 pt-0.5">
                      <div className="flex items-center gap-2 max-w-xl">
                        <Input
                          value={bypassInput}
                          onChange={(e) => setBypassInput(e.target.value)}
                          onKeyDown={(e) => {
                            if (e.key === "Enter") {
                              e.preventDefault();
                              void handleAddBypass();
                            }
                          }}
                          placeholder="域名、IP 或 CIDR（如 example.com, 10.20.0.0/16）"
                          className="h-8 font-mono text-xs"
                        />
                        <Button
                          type="button"
                          size="sm"
                          disabled={savingSettings || !bypassInput.trim()}
                          onClick={handleAddBypass}
                          className="shrink-0"
                        >
                          <Plus className="h-3.5 w-3.5" />
                          添加
                        </Button>
                      </div>

                      <div className="flex flex-wrap items-center gap-1.5 rounded-lg border bg-muted/20 p-2.5">
                        {bypassEntries.length === 0 ? (
                          <span className="text-[11px] text-muted-foreground">暂无记录</span>
                        ) : (
                          bypassEntries.map((entry) => {
                            const isDomainEntry =
                              entry !== "localhost" &&
                              entry !== "*.local" &&
                              !entry.includes("/") &&
                              !/^\d+\.\d+\.\d+\.\d+$/.test(entry);
                            return (
                              <span
                                key={entry}
                                className={`inline-flex items-center gap-1 rounded-md border px-2 py-0.5 font-mono text-[11px] ${
                                  isDomainEntry
                                    ? "border-emerald-500/35 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400"
                                    : "bg-background text-foreground"
                                }`}
                              >
                                <span className="select-text">{entry}</span>
                                <button
                                  type="button"
                                  disabled={savingSettings}
                                  onClick={() => handleRemoveBypass(entry)}
                                  data-tip={`移除 ${entry}`}
                                  className="rounded p-0.5 opacity-65 hover:bg-destructive/15 hover:text-destructive hover:opacity-100 transition-colors cursor-pointer"
                                >
                                  <X className="h-2.5 w-2.5" />
                                </button>
                              </span>
                            );
                          })
                        )}
                      </div>
                    </div>
                  )}
                </CardContent>
              </Card>

              {/* Card 2: Direct Apps & Processes */}
              <Card>
                <CardContent className="p-4 space-y-3">
                  <div className="flex flex-wrap items-center gap-2">
                    <h3 className="text-xs font-semibold">直连应用 / 进程</h3>
                    <Badge variant="secondary" className="px-1.5 py-0 font-mono text-[10px]">
                      {bypassApps.length} 项
                    </Badge>
                  </div>

                  <div className="flex flex-wrap items-center gap-2">
                    {availableBypassInstalledApps.length > 0 && (
                      <Select
                        value={bypassAppPicker}
                        disabled={savingSettings}
                        onValueChange={(val) => {
                          setBypassAppPicker("");
                          const matched = installedApps.find((a) => a.path === val);
                          if (matched) {
                            void handleAddBypassApp({ app_name: matched.name, app_path: matched.path });
                          }
                        }}
                      >
                        <SelectTrigger className="h-8 w-[184px] text-xs">
                          <SelectValue placeholder="选择应用..." />
                        </SelectTrigger>
                        <SelectContent>
                          {availableBypassInstalledApps.map((app) => (
                            <SelectItem key={app.path} value={app.path} className="text-xs">
                              <span className="inline-flex items-center gap-2">
                                <AppIconBadge path={app.path} size="xs" />
                                <span className="truncate max-w-[140px]">{app.name}</span>
                              </span>
                            </SelectItem>
                          ))}
                        </SelectContent>
                      </Select>
                    )}

                    <Button
                      type="button"
                      size="sm"
                      variant="outline"
                      disabled={savingSettings}
                      onClick={() => void browseAppNative({ forBypassApps: true })}
                      className="h-8 shrink-0 text-xs"
                    >
                      <FolderOpen className="h-3.5 w-3.5" />
                      浏览...
                    </Button>

                    <div className="flex min-w-[240px] flex-1 items-center gap-2 max-w-xl">
                      <Input
                        ref={bypassAppInputRef}
                        value={bypassAppInput}
                        onChange={(e) => setBypassAppInput(e.target.value)}
                        onKeyDown={(e) => {
                          if (e.key === "Enter") {
                            e.preventDefault();
                            void handleAddBypassApp();
                          }
                        }}
                        placeholder={
                          isWindows
                            ? "进程名或路径（如 game.exe, D:\\Games\\App）"
                            : "进程名或路径（如 curl, /Applications/App.app）"
                        }
                        className="h-8 font-mono text-xs"
                      />
                      <Button
                        type="button"
                        size="sm"
                        disabled={savingSettings || !bypassAppInput.trim()}
                        onClick={() => void handleAddBypassApp()}
                        className="h-8 shrink-0"
                      >
                        <Plus className="h-3.5 w-3.5" />
                        添加
                      </Button>
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center gap-1.5 rounded-lg border bg-muted/20 p-2.5">
                    {bypassApps.length === 0 ? (
                      <span className="text-[11px] text-muted-foreground">暂无记录</span>
                    ) : (
                      bypassApps.map((item) => {
                        const isBareProc = !/[/\\:]/.test(item.app_path);
                        const showPathSub =
                          item.app_path.toLowerCase() !== item.app_name.toLowerCase();
                        return (
                          <span
                            key={item.app_path}
                            className="inline-flex max-w-full items-center gap-1.5 rounded-md border bg-background px-2 py-1 text-[11px]"
                          >
                            <AppIconBadge path={isBareProc ? undefined : item.app_path} size="xs" />
                            <span className="font-medium text-foreground shrink-0">
                              {item.app_name}
                            </span>
                            {showPathSub && (
                              <span
                                className="max-w-[260px] truncate font-mono text-[10.5px] text-muted-foreground select-text"
                                data-tip={item.app_path}
                                data-tip-overflow="true"
                              >
                                {item.app_path}
                              </span>
                            )}
                            <button
                              type="button"
                              disabled={savingSettings}
                              onClick={() => void handleRemoveBypassApp(item.app_path, item.app_name)}
                              data-tip={`移除 ${item.app_name}`}
                              className="rounded p-0.5 opacity-65 hover:bg-destructive/15 hover:text-destructive hover:opacity-100 transition-colors cursor-pointer"
                            >
                              <X className="h-2.5 w-2.5" />
                            </button>
                          </span>
                        );
                      })
                    )}
                  </div>
                </CardContent>
              </Card>

              {/* Card 3: Auto-Optimize Residential Transit Interval */}
              <Card>
                <CardContent className="p-4">
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <div className="flex flex-wrap items-center gap-2">
                      <h3 className="text-xs font-semibold">前置优选间隔</h3>
                      {globalTransitMode === "auto" ? (
                        <Badge variant="success" className="px-1.5 py-0 font-mono text-[10px]">
                          每 {autoTransitIntervalMin} 分钟
                        </Badge>
                      ) : (
                        <Badge variant="outline" className="px-1.5 py-0 text-[10px] text-muted-foreground">
                          {globalTransitMode === "direct" ? "网卡直连" : globalTransitMode === "custom" ? "独立前置" : "跟随代理"}
                        </Badge>
                      )}
                    </div>

                    <div className="flex flex-wrap items-center gap-2 shrink-0">
                      <div className="flex items-center rounded-lg bg-muted p-0.5">
                        {[3, 5, 10, 15, 30, 60].map((m) => (
                          <button
                            key={m}
                            type="button"
                            disabled={savingSettings}
                            onClick={() => void handleChangeAutoTransitInterval(m)}
                            className={`rounded-md px-2.5 py-1 font-mono text-[11px] font-medium transition-colors cursor-pointer disabled:opacity-60 ${
                              autoTransitIntervalMin === m
                                ? "bg-background text-foreground shadow-sm"
                                : "text-muted-foreground hover:text-foreground"
                            }`}
                          >
                            {m} 分钟
                          </button>
                        ))}
                      </div>

                      <form
                        onSubmit={(e) => {
                          e.preventDefault();
                          const parsed = Number.parseInt(customIntervalDraft.trim(), 10);
                          void handleChangeAutoTransitInterval(parsed);
                        }}
                        className="flex items-center gap-1"
                      >
                        <Input
                          type="number"
                          min={1}
                          max={240}
                          value={customIntervalDraft}
                          onChange={(e) => setCustomIntervalDraft(e.target.value)}
                          placeholder={
                            [3, 5, 10, 15, 30, 60].includes(autoTransitIntervalMin)
                              ? "自定义"
                              : `${autoTransitIntervalMin}`
                          }
                          data-tip="1 ~ 240 分钟"
                          className="h-7 w-[72px] px-2 font-mono text-[11px]"
                        />
                        {customIntervalDraft.trim() !== "" && (
                          <Button
                            type="submit"
                            size="sm"
                            variant="outline"
                            disabled={savingSettings}
                            className="h-7 px-2 text-[11px]"
                          >
                            应用
                          </Button>
                        )}
                      </form>
                    </div>
                  </div>
                </CardContent>
              </Card>

              {/* Bottom 2-Column Settings Grid */}
              <div className="grid grid-cols-1 min-[1180px]:grid-cols-2 items-start gap-3.5">
                {/* Card 4: Traffic Capture & Local Ports */}
                <Card>
                  <CardContent className="p-4 space-y-3">
                    <h3 className="text-xs font-semibold">流量入口与端口</h3>

                    <div className="divide-y rounded-lg border bg-muted/20 text-[11px]">
                      <div className="flex items-center justify-between gap-2 px-3 py-2">
                        <span className="text-muted-foreground">系统代理</span>
                        <Switch
                          checked={clash?.set_system_proxy ?? true}
                          disabled={savingSettings}
                          onCheckedChange={handleToggleSystemProxy}
                          aria-label="系统代理"
                        />
                      </div>

                      {(() => {
                        const hasTunWarn = healthWarnings.some((w) => w.scope === "tun");
                        const tunChecked = Boolean(
                          status?.privileged && status?.config.tun_enabled && !hasTunWarn
                        );
                        return (
                          <div className="flex items-center justify-between gap-2 px-3 py-2">
                            <span className="text-muted-foreground">TUN 虚拟网卡</span>
                            <Switch
                              checked={tunChecked}
                              disabled={privPending || togglingTun}
                              onCheckedChange={handleToggleTun}
                              aria-label="TUN 虚拟网卡"
                            />
                          </div>
                        );
                      })()}

                      <div className="flex items-center justify-between gap-2 px-3 py-2">
                        <span className="text-muted-foreground">分流总端口</span>
                        <div className="flex items-center gap-1.5">
                          <code className="font-mono font-medium select-text">
                            127.0.0.1:{status?.config.dispatcher_port || 21900}
                          </code>
                          <button
                            type="button"
                            onClick={() => {
                              const p = status?.config.dispatcher_port || 21900;
                              copyText(
                                isWindows
                                  ? `$env:HTTPS_PROXY="http://127.0.0.1:${p}"; $env:HTTP_PROXY="http://127.0.0.1:${p}"; $env:ALL_PROXY="socks5://127.0.0.1:${p}"`
                                  : `export https_proxy=http://127.0.0.1:${p} http_proxy=http://127.0.0.1:${p} all_proxy=socks5://127.0.0.1:${p}`,
                                "终端代理命令"
                              );
                            }}
                            data-tip="复制终端代理环境变量"
                            className="rounded p-1 text-muted-foreground hover:bg-muted hover:text-foreground cursor-pointer"
                          >
                            <Copy className="h-3 w-3" />
                          </button>
                        </div>
                      </div>

                      <div className="flex items-center justify-between gap-2 px-3 py-2">
                        <span className="text-muted-foreground">常规代理端口</span>
                        <div className="flex items-center gap-1.5">
                          <code className="font-mono font-medium select-text">
                            127.0.0.1:{clash?.listen_port || 21901}
                          </code>
                          <button
                            type="button"
                            onClick={() =>
                              copyText(
                                `http://127.0.0.1:${clash?.listen_port || 21901}`,
                                "常规代理地址"
                              )
                            }
                            data-tip="复制地址"
                            className="rounded p-1 text-muted-foreground hover:bg-muted hover:text-foreground cursor-pointer"
                          >
                            <Copy className="h-3 w-3" />
                          </button>
                        </div>
                      </div>

                      <div className="flex items-center justify-between gap-2 px-3 py-2">
                        <div className="flex items-center gap-2 min-w-0">
                          <span className="text-muted-foreground">代理内核</span>
                          {status?.singbox_running && status.engine_memory_text && (
                            <Badge
                              variant="secondary"
                              data-tip="当前生效代理内核进程实时物理内存占用"
                              className="px-1.5 py-0 font-normal text-[10px] text-muted-foreground cursor-help"
                            >
                              <span>内存占用</span>
                              <span className="ml-1 font-mono font-medium text-foreground/85">
                                {status.engine_memory_text}
                              </span>
                            </Badge>
                          )}
                        </div>
                        <div className="flex items-center rounded-md bg-muted p-0.5 shrink-0">
                          {(
                            [
                              [
                                "traffic-box",
                                status?.traffic_box_available !== false,
                                status?.traffic_box_version ||
                                  (engineCore === "traffic-box" ? status?.engine_version : ""),
                              ],
                              [
                                "sing-box",
                                status?.sing_box_available !== false,
                                status?.sing_box_version ||
                                  (engineCore === "sing-box" ? status?.engine_version : ""),
                              ],
                            ] as [EngineCore, boolean, string | undefined][]
                          ).map(([core, avail, ver]) => (
                            <button
                              key={core}
                              type="button"
                              disabled={savingSettings || (!avail && engineCore !== core)}
                              onClick={() => void handleChangeEngineCore(core)}
                              className={`inline-flex items-baseline gap-1 rounded px-2 py-0.5 font-mono text-[10.5px] font-medium transition-colors cursor-pointer disabled:opacity-45 disabled:cursor-not-allowed ${
                                engineCore === core
                                  ? "bg-background text-foreground shadow-sm"
                                  : "text-muted-foreground hover:text-foreground"
                              }`}
                            >
                              <span>{core}</span>
                              {ver && (
                                <span className="text-[9.5px] font-normal opacity-65">
                                  v{ver}
                                </span>
                              )}
                            </button>
                          ))}
                        </div>
                      </div>

                      <div className="flex items-center justify-between gap-2 px-3 py-2">
                        <span
                          className="text-muted-foreground"
                          data-tip={
                            status?.effective_direct_dns
                              ? `当前生效: ${status.effective_direct_dns}`
                              : undefined
                          }
                        >
                          直连 DNS
                        </span>
                        <div className="flex items-center rounded-md bg-muted p-0.5">
                          {(
                            [
                              ["auto", "自动"],
                              ["doh", "加密 DoH"],
                              ["system", "系统 DNS"],
                            ] as [DirectDNSMode, string][]
                          ).map(([mode, label]) => (
                            <button
                              key={mode}
                              type="button"
                              disabled={savingSettings}
                              onClick={() => void handleChangeDirectDNSMode(mode)}
                              className={`rounded px-2 py-0.5 text-[10.5px] font-medium transition-colors cursor-pointer disabled:opacity-60 ${
                                directDNSMode === mode
                                  ? "bg-background text-foreground shadow-sm"
                                  : "text-muted-foreground hover:text-foreground"
                              }`}
                            >
                              {label}
                            </button>
                          ))}
                        </div>
                      </div>

                      <div className="flex items-center justify-between gap-2 px-3 py-2">
                        <span className="text-muted-foreground">物理网卡</span>
                        <span className="font-mono font-medium">
                          {env?.physical_interface || (isWindows ? "Ethernet" : "en0")}
                          {env?.physical_ipv4 ? ` (${env.physical_ipv4})` : ""}
                        </span>
                      </div>

                      <div className="flex items-center justify-between gap-2 px-3 py-2">
                        <span className="text-muted-foreground">VPN 隧道</span>
                        {env?.vpn_tunnels && env.vpn_tunnels.length > 0 ? (
                          <span
                            className="text-right font-mono text-emerald-600 dark:text-emerald-400 cursor-help"
                            data-tip={env.vpn_tunnels
                              .map((vt) => `${vt.interface}: ${vt.routes.length} 条路由`)
                              .join(" / ")}
                          >
                            {env.vpn_tunnels
                              .map((vt) => {
                                const head = vt.owner_name ? `${vt.interface} / ${vt.owner_name}` : vt.interface;
                                return `${head} (${vt.routes.length} 条路由)`;
                              })
                              .join("，")}
                          </span>
                        ) : (
                          <span className="text-muted-foreground">未检测到</span>
                        )}
                      </div>
                    </div>
                  </CardContent>
                </Card>

                {/* Card 5: General & Version Update */}
                <Card>
                  <CardContent className="p-4 space-y-3">
                    <h3 className="text-xs font-semibold">通用</h3>

                    <div className="divide-y rounded-lg border bg-muted/20 text-[11px]">
                      <div className="flex items-center justify-between gap-2 px-3 py-2">
                        <span className="text-muted-foreground">开机自启</span>
                        <Switch
                          checked={Boolean(status?.auto_start)}
                          disabled={savingSettings}
                          onCheckedChange={handleToggleAutoStart}
                          aria-label="开机自启"
                        />
                      </div>

                      <div className="flex items-center justify-between gap-2 px-3 py-2">
                        <span className="text-muted-foreground">界面主题</span>
                        <div className="flex items-center rounded-md bg-muted p-0.5">
                          <button
                            type="button"
                            onClick={() => dark && toggleTheme()}
                            className={`inline-flex items-center gap-1 rounded px-2 py-0.5 text-[10.5px] font-medium cursor-pointer ${
                              !dark ? "bg-background text-foreground shadow-sm" : "text-muted-foreground"
                            }`}
                          >
                            <Sun className="h-3 w-3" />
                            浅色
                          </button>
                          <button
                            type="button"
                            onClick={() => !dark && toggleTheme()}
                            className={`inline-flex items-center gap-1 rounded px-2 py-0.5 text-[10.5px] font-medium cursor-pointer ${
                              dark ? "bg-background text-foreground shadow-sm" : "text-muted-foreground"
                            }`}
                          >
                            <Moon className="h-3 w-3" />
                            深色
                          </button>
                        </div>
                      </div>

                      <div className="flex items-center justify-between gap-2 px-3 py-2">
                        <span className="text-muted-foreground">运行权限</span>
                        {status?.privileged ? (
                          <Badge variant="success" className="px-1.5 py-0 text-[10px]">
                            {isWindows ? "管理员" : "已授权 (root)"}
                          </Badge>
                        ) : (
                          <Badge variant="warning" className="px-1.5 py-0 text-[10px]">
                            普通用户
                          </Badge>
                        )}
                      </div>

                      {!isWindows && (
                        <div className="flex items-center justify-between gap-2 px-3 py-2">
                          <span className="text-muted-foreground">Shell 代理环境</span>
                          <Button
                            type="button"
                            size="sm"
                            variant="outline"
                            className="h-6 px-2 text-[10.5px]"
                            onClick={handleCleanShellProxy}
                          >
                            清理残留
                          </Button>
                        </div>
                      )}

                      <div className="flex items-center justify-between gap-2 px-3 py-2">
                        <div className="flex items-center gap-2 min-w-0">
                          <span className="text-muted-foreground">数据与缓存</span>
                          {systemCacheBytes > 0 && systemCacheText && (
                            <span className="font-mono text-[10.5px] text-muted-foreground">
                              {systemCacheText}
                            </span>
                          )}
                        </div>
                        <div className="flex items-center gap-1.5 shrink-0">
                          <Button
                            type="button"
                            size="sm"
                            variant="outline"
                            className="h-6 px-2 text-[10.5px]"
                            onClick={handleOpenConfigDir}
                          >
                            打开目录
                          </Button>
                          <Button
                            type="button"
                            size="sm"
                            variant="outline"
                            className="h-6 px-2 text-[10.5px]"
                            disabled={clearingCache}
                            onClick={handleClearSystemCache}
                          >
                            {clearingCache ? "清理中..." : "清理缓存"}
                          </Button>
                        </div>
                      </div>

                      <div className="flex items-center justify-between gap-2 px-3 py-2">
                        <div className="flex items-center gap-2">
                          <span className="text-muted-foreground">当前版本</span>
                          <code className="font-mono font-semibold">v{status?.version || "3.0.10"}</code>
                          {updateInfo?.has_update && updateInfo.latest_version && (
                            <Badge variant="success" className="px-1.5 py-0 font-mono text-[10px]">
                              可升级 v{updateInfo.latest_version}
                            </Badge>
                          )}
                        </div>
                        <Button
                          type="button"
                          size="sm"
                          variant="outline"
                          className="h-6 px-2.5 text-[10.5px]"
                          onClick={openUpdateDialog}
                        >
                          检查更新
                        </Button>
                      </div>
                    </div>
                  </CardContent>
                </Card>
              </div>
            </div>
          )}
        </div>
      </main>

      {/* Add Subscription Dialog */}
      <Dialog open={subDialogOpen} onOpenChange={setSubDialogOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>添加订阅</DialogTitle>
          </DialogHeader>

          <div className="min-h-0 min-w-0 flex-1 overflow-y-auto overflow-x-hidden pr-0.5 space-y-3">
            {status?.local_clash_available && (
              <Button
                type="button"
                variant="outline"
                className="w-full justify-center"
                disabled={importingSub}
                onClick={() => handleImportSubscription({ import_local: true })}
              >
                <Download className="h-3.5 w-3.5" />
                从本机 Clash 配置直接导入
              </Button>
            )}

            <div className="space-y-1.5">
              <Label htmlFor="sub-name">名称（可选）</Label>
              <Input
                id="sub-name"
                value={subNameInput}
                onChange={(e) => setSubNameInput(e.target.value)}
                placeholder="机场名称"
              />
            </div>

            <div className="space-y-1.5">
              <Label htmlFor="sub-url">订阅链接</Label>
              <Input
                id="sub-url"
                value={subUrlInput}
                onChange={(e) => setSubUrlInput(e.target.value)}
                placeholder="https://..."
                className="font-mono text-xs"
              />
            </div>

            <div className="space-y-1.5">
              <Label htmlFor="sub-content">或粘贴配置 / 节点链接</Label>
              <Textarea
                id="sub-content"
                value={subContentInput}
                onChange={(e) => setSubContentInput(e.target.value)}
                rows={4}
                className="font-mono text-[11px]"
                placeholder="Clash YAML、Base64 订阅内容或 vless:// / hy2:// / vmess:// 链接"
              />
            </div>
          </div>

          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => setSubDialogOpen(false)}>
              取消
            </Button>
            <Button
              type="button"
              disabled={importingSub || (!subUrlInput.trim() && !subContentInput.trim())}
              onClick={() =>
                handleImportSubscription({
                  name: subNameInput.trim(),
                  url: subUrlInput.trim(),
                  content: subContentInput.trim(),
                })
              }
            >
              {importingSub && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
              导入
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Series Create/Edit Dialog */}
      <Dialog open={seriesDialogOpen} onOpenChange={setSeriesDialogOpen}>
        <DialogContent className="max-w-xl">
          <DialogHeader>
            <DialogTitle>{seriesEditId ? "编辑模板" : "新建模板"}</DialogTitle>
          </DialogHeader>

          <div className="min-h-0 min-w-0 flex-1 overflow-y-auto overflow-x-hidden pr-0.5 space-y-3">
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="text-[11px] text-muted-foreground">预设:</span>
              {SERIES_PRESETS.map((preset) => {
                const existing = existingSeriesByPresetKey.get(preset.key);
                const isOwnedByOther = Boolean(existing && existing.id !== seriesEditId);
                const isCurrent = Boolean(existing && existing.id === seriesEditId);
                return (
                  <Button
                    key={preset.key}
                    type="button"
                    size="sm"
                    variant={isCurrent ? "outline" : "secondary"}
                    disabled={Boolean(seriesEditId && isOwnedByOther)}
                    data-tip={
                      isOwnedByOther && existing
                        ? `已存在「${existing.name}」`
                        : undefined
                    }
                    className={
                      isCurrent
                        ? "h-6 border-emerald-500/35 bg-emerald-500/10 px-2 text-[11px] text-emerald-700 hover:bg-emerald-500/20 dark:text-emerald-300"
                        : "h-6 px-2 text-[11px]"
                    }
                    onClick={() => applyPresetToDialog(preset)}
                  >
                    {existing && <Check className="h-3 w-3" />}
                    {preset.label}
                  </Button>
                );
              })}
            </div>

            <div className="grid grid-cols-2 gap-2.5">
              <div className="min-w-0 space-y-1.5">
                <Label htmlFor="series-name">名称</Label>
                <Input
                  id="series-name"
                  value={seriesName}
                  onChange={(e) => setSeriesName(e.target.value)}
                  placeholder="Google / Gemini 模板"
                />
              </div>
              <div className="min-w-0 space-y-1.5">
                <Label>主家宽出口</Label>
                <Select
                  value={seriesProxyId}
                  onValueChange={(val) => {
                    setSeriesProxyId(val);
                    if (seriesBackupProxyId === val) {
                      setSeriesBackupProxyId("__none__");
                    }
                  }}
                >
                  <SelectTrigger className="min-w-0">
                    <SelectValue placeholder="选择家宽节点" />
                  </SelectTrigger>
                  <SelectContent>
                    {proxies.map((p) => (
                      <SelectItem key={p.id} value={p.id}>
                        {proxyOptionLabel(p)}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
            </div>

            <div className="grid grid-cols-2 gap-2.5">
              <div className="min-w-0 space-y-1.5">
                <Label>备用家宽出口（故障自动切备）</Label>
                <Select value={seriesBackupProxyId} onValueChange={setSeriesBackupProxyId}>
                  <SelectTrigger className="min-w-0">
                    <SelectValue placeholder="不设主备（仅单节点）" />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="__none__">不设备用节点</SelectItem>
                    {proxies
                      .filter((p) => p.id !== seriesProxyId)
                      .map((p) => (
                        <SelectItem key={p.id} value={p.id}>
                          {proxyOptionLabel(p)}
                        </SelectItem>
                      ))}
                  </SelectContent>
                </Select>
              </div>
              <div className="min-w-0 space-y-1.5">
                <Label>故障防泄漏策略</Label>
                <Select
                  value={seriesFailMode}
                  onValueChange={(val) =>
                    setSeriesFailMode(val === "fallback_proxy" ? "fallback_proxy" : "strict")
                  }
                >
                  <SelectTrigger className="min-w-0">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="strict">严格防泄漏熔断（不可达时阻断）</SelectItem>
                    <SelectItem value="fallback_proxy">主备均故障时回退常规代理</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            </div>

            <div className="min-w-0 space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <Label>关联应用</Label>
                  <Badge variant="secondary" className="px-1.5 py-0 text-[10px]">
                    已关联 {seriesApps.length}
                  </Badge>
                </div>
                <div className="flex items-center gap-1">
                  <Button
                    type="button"
                    size="sm"
                    variant="ghost"
                    className="h-6 px-2 text-[11px] text-muted-foreground"
                    disabled={scanningApps}
                    onClick={() => void refreshInstalledApps(false)}
                  >
                    <RefreshCw className={`h-3 w-3 ${scanningApps ? "animate-spin" : ""}`} />
                    刷新扫描
                  </Button>
                  <Button
                    type="button"
                    size="sm"
                    variant="ghost"
                    className="h-6 px-2 text-[11px] text-muted-foreground"
                    onClick={() => setManualPathOpen((prev) => !prev)}
                  >
                    <Pencil className="h-3 w-3" />
                    {manualPathOpen ? "收起手动填路径" : "手动填路径"}
                  </Button>
                </div>
              </div>

              {/* Recommended Apps Checklist for Matched Series Preset */}
              {dialogSeriesAnalysis.recommended.length > 0 && (
                <div className="rounded-lg border bg-muted/15 overflow-hidden">
                  <div className="flex items-center justify-between gap-2 border-b bg-muted/35 px-2.5 py-1.5 text-[10.5px] font-medium text-muted-foreground">
                    <span>推荐应用</span>
                    <div className="flex items-center gap-2 shrink-0">
                      {dialogSeriesAnalysis.recommended.some((r) => !r.linked && r.detected) && (
                        <button
                          type="button"
                          onClick={() => {
                            const candidates = dialogSeriesAnalysis.recommended.filter(
                              (r) => !r.linked && r.detected
                            );
                            const toAdd: SeriesApp[] = [];
                            let skippedMsg = "";
                            for (const r of candidates) {
                              const owner = findOwnerSeriesForApp(
                                seriesList,
                                r.detected!.path,
                                seriesEditId
                              );
                              if (owner) {
                                skippedMsg = `应用「${r.spec.name}」已关联在模板「${owner.name}」中，已跳过`;
                                continue;
                              }
                              toAdd.push({
                                app_name: r.spec.name,
                                app_path: r.detected!.path,
                              });
                            }
                            if (skippedMsg) {
                              showMsg(skippedMsg, "warning");
                            }
                            if (toAdd.length > 0) {
                              setSeriesApps((prev) => {
                                const next = [...prev];
                                for (const item of toAdd) {
                                  if (
                                    !next.some(
                                      (x) =>
                                        normalizeAppPathKey(x.app_path) ===
                                        normalizeAppPathKey(item.app_path)
                                    )
                                  ) {
                                    next.push(item);
                                  }
                                }
                                return next;
                              });
                            }
                          }}
                          className="rounded bg-primary/10 px-1.5 py-0.5 text-[10px] font-medium text-primary hover:bg-primary/20 transition-colors cursor-pointer"
                        >
                          全部关联
                        </button>
                      )}
                      <span>
                        {dialogSeriesAnalysis.recommended.filter((r) => Boolean(r.linked)).length} /{" "}
                        {dialogSeriesAnalysis.recommended.length}
                      </span>
                    </div>
                  </div>
                  <div className="divide-y">
                    {dialogSeriesAnalysis.recommended.map(({ spec, linked, detected }) => (
                      <div
                        key={spec.key}
                        className="flex min-w-0 items-center justify-between gap-2.5 px-2.5 py-2"
                      >
                        <div className="flex min-w-0 flex-1 items-center gap-2.5">
                          {linked ? (
                            <AppIconBadge path={linked.app_path} size="sm" />
                          ) : detected ? (
                            <AppIconBadge path={detected.path} size="sm" />
                          ) : (
                            <div className="flex h-6 w-6 shrink-0 items-center justify-center rounded-md border bg-muted/40 text-muted-foreground">
                              <AppWindow className="h-3.5 w-3.5" />
                            </div>
                          )}

                          <div className="min-w-0 flex-1">
                            <div className="flex flex-wrap items-center gap-1.5">
                              <span className="text-xs font-medium text-foreground">{spec.name}</span>
                              <span className="text-[10.5px] text-muted-foreground">({spec.desc})</span>
                              {linked ? (
                                <Badge variant="success" className="px-1.5 py-0 text-[10px]">
                                  已关联
                                </Badge>
                              ) : detected ? (
                                <Badge variant="warning" className="px-1.5 py-0 text-[10px]">
                                  已识别
                                </Badge>
                              ) : (
                                <Badge variant="outline" className="px-1.5 py-0 text-[10px] text-muted-foreground">
                                  未检测到
                                </Badge>
                              )}
                            </div>
                            {(linked?.app_path || detected?.path) && (
                              <div
                                className="mt-0.5 truncate font-mono text-[10.5px] text-muted-foreground"
                                data-tip={linked?.app_path || detected?.path || ""}
                                data-tip-overflow="true"
                              >
                                {linked ? linked.app_path : detected?.path}
                              </div>
                            )}
                          </div>
                        </div>

                        <div className="flex shrink-0 items-center gap-1.5">
                          {linked ? (
                            <>
                              <Button
                                type="button"
                                size="sm"
                                variant="outline"
                                className="h-7 px-2 text-[11px]"
                                onClick={() =>
                                  void browseAppNative({
                                    preferredName: spec.name,
                                    replacePath: linked.app_path,
                                  })
                                }
                              >
                                <FolderOpen className="h-3 w-3" />
                                更换路径
                              </Button>
                              <Button
                                type="button"
                                size="sm"
                                variant="ghost"
                                className="h-7 px-2 text-[11px] text-muted-foreground hover:text-destructive"
                                onClick={() =>
                                  setSeriesApps((prev) =>
                                    prev.filter(
                                      (x) =>
                                        x.app_path.toLowerCase() !== linked.app_path.toLowerCase()
                                    )
                                  )
                                }
                              >
                                取消关联
                              </Button>
                            </>
                          ) : detected ? (
                            <>
                              <Button
                                type="button"
                                size="sm"
                                className="h-7 px-2.5 text-[11px]"
                                onClick={() => {
                                  const owner = findOwnerSeriesForApp(
                                    seriesList,
                                    detected.path,
                                    seriesEditId
                                  );
                                  if (owner) {
                                    showMsg(
                                      `应用「${spec.name}」已关联在模板「${owner.name}」中，请勿重复绑定`,
                                      "warning"
                                    );
                                    return;
                                  }
                                  setSeriesApps((prev) =>
                                    prev.some(
                                      (x) =>
                                        normalizeAppPathKey(x.app_path) ===
                                        normalizeAppPathKey(detected.path)
                                    )
                                      ? prev
                                      : [...prev, { app_name: spec.name, app_path: detected.path }]
                                  );
                                }}
                              >
                                <Plus className="h-3 w-3" />
                                一键关联
                              </Button>
                              <Button
                                type="button"
                                size="sm"
                                variant="outline"
                                className="h-7 px-2 text-[11px]"
                                data-tip="手动指定其他安装目录中的可执行文件"
                                onClick={() => void browseAppNative({ preferredName: spec.name })}
                              >
                                <FolderOpen className="h-3 w-3" />
                                重选路径
                              </Button>
                            </>
                          ) : (
                            <Button
                              type="button"
                              size="sm"
                              variant="ghost"
                              className="h-7 px-2 text-[11px] text-muted-foreground"
                              onClick={() => void browseAppNative({ preferredName: spec.name })}
                            >
                              <FolderOpen className="h-3 w-3" />
                              手动指定...
                            </Button>
                          )}
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {/* Additional Custom Linked Apps */}
              {dialogSeriesAnalysis.customLinked.length > 0 && (
                <div className="rounded-lg border bg-muted/15 overflow-hidden">
                  <div className="border-b bg-muted/35 px-2.5 py-1.5 text-[10.5px] font-medium text-muted-foreground">
                    {dialogSeriesAnalysis.recommended.length > 0 ? "其他已关联自定义应用" : "已关联应用"}
                  </div>
                  <div className="divide-y">
                    {dialogSeriesAnalysis.customLinked.map((a) => (
                      <div
                        key={a.app_path}
                        className="flex min-w-0 items-center justify-between gap-2.5 px-2.5 py-2"
                      >
                        <div className="flex min-w-0 flex-1 items-center gap-2.5">
                          <AppIconBadge path={a.app_path} size="sm" />
                          <div className="min-w-0 flex-1">
                            <div className="flex items-center gap-1.5">
                              <span className="truncate text-xs font-medium text-foreground">
                                {a.app_name}
                              </span>
                              <Badge variant="success" className="shrink-0 px-1.5 py-0 text-[10px]">
                                已关联
                              </Badge>
                            </div>
                            <div
                              className="mt-0.5 truncate font-mono text-[10.5px] text-muted-foreground"
                              data-tip={a.app_path}
                              data-tip-overflow="true"
                            >
                              {a.app_path}
                            </div>
                          </div>
                        </div>
                        <div className="flex shrink-0 items-center gap-1.5">
                          <Button
                            type="button"
                            size="sm"
                            variant="outline"
                            className="h-7 px-2 text-[11px]"
                            onClick={() =>
                              void browseAppNative({
                                preferredName: a.app_name,
                                replacePath: a.app_path,
                              })
                            }
                          >
                            <FolderOpen className="h-3 w-3" />
                            更换路径
                          </Button>
                          <Button
                            type="button"
                            size="sm"
                            variant="ghost"
                            className="h-7 px-2 text-[11px] text-muted-foreground hover:text-destructive"
                            onClick={() =>
                              setSeriesApps((prev) =>
                                prev.filter(
                                  (x) => x.app_path.toLowerCase() !== a.app_path.toLowerCase()
                                )
                              )
                            }
                          >
                            取消关联
                          </Button>
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {/* Manual Path Entry Box (Collapsible) */}
              {manualPathOpen && (
                <div className="rounded-lg border bg-muted/20 p-2.5">
                  <div className="flex min-w-0 flex-wrap items-center gap-1.5">
                    <Input
                      value={manualAppName}
                      onChange={(e) => setManualAppName(e.target.value)}
                      placeholder="名称（可选）"
                      className="h-8 w-32 shrink-0 text-xs"
                    />
                    <Input
                      value={manualAppPath}
                      onChange={(e) => setManualAppPath(e.target.value)}
                      onKeyDown={(e) => {
                        if (e.key === "Enter") {
                          e.preventDefault();
                          addManualPathToSeriesDraft();
                        }
                      }}
                      placeholder={
                        isWindows
                          ? "D:\\Programs\\App\\App.exe"
                          : "/Applications/App.app"
                      }
                      className="h-8 min-w-[200px] flex-1 font-mono text-xs"
                    />
                    <Button
                      type="button"
                      size="sm"
                      className="h-8 shrink-0"
                      onClick={addManualPathToSeriesDraft}
                    >
                      关联
                    </Button>
                  </div>
                </div>
              )}

              {/* Pick Other Discovered App or Browse File System */}
              <div className="flex min-w-0 items-center gap-1.5">
                <Select value={seriesAppPicker} onValueChange={setSeriesAppPicker}>
                  <SelectTrigger className="min-w-0 flex-1">
                    <SelectValue placeholder="选择本机应用..." />
                  </SelectTrigger>
                  <SelectContent>
                    {installedApps.map((a) => (
                      <SelectItem key={a.path} value={a.path}>
                        {a.name} ({a.path})
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
                <Button type="button" size="sm" variant="outline" className="shrink-0" onClick={addAppToSeriesDraft}>
                  <Plus className="h-3.5 w-3.5" />
                  关联
                </Button>
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  className="shrink-0"
                  onClick={() => void browseAppNative()}
                >
                  <FolderOpen className="h-3.5 w-3.5" />
                  浏览...
                </Button>
              </div>
            </div>

            <div className="min-w-0 space-y-1.5">
              <div className="flex items-center justify-between">
                <Label htmlFor="series-domains">域名集合</Label>
                <span className="text-[11px] text-muted-foreground">
                  {parsedSeriesDomains.length} 条
                </span>
              </div>
              <Textarea
                id="series-domains"
                value={seriesDomainsText}
                onChange={(e) => setSeriesDomainsText(e.target.value)}
                rows={4}
                className="font-mono text-[11px] leading-relaxed"
                placeholder={"google.com\n*.googleapis.com\nfull:accounts.google.com\nkeyword:gemini"}
              />
            </div>
          </div>

          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => setSeriesDialogOpen(false)}>
              取消
            </Button>
            <Button type="button" disabled={savingSeries} onClick={handleSaveSeries}>
              {savingSeries && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
              保存
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Add Residential Node Dialog */}
      <Dialog open={nodeDialogOpen} onOpenChange={setNodeDialogOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>添加家宽节点</DialogTitle>
          </DialogHeader>

          <div className="min-h-0 min-w-0 flex-1 overflow-y-auto overflow-x-hidden pr-0.5 space-y-3">
            <div className="grid grid-cols-3 gap-2.5">
              <div className="col-span-2 space-y-1.5">
                <Label htmlFor="node-name">备注名称（可选）</Label>
                <Input
                  id="node-name"
                  value={proxyName}
                  onChange={(e) => setProxyName(e.target.value)}
                  placeholder="美国住宅 01"
                />
              </div>
              <div className="space-y-1.5">
                <Label>协议</Label>
                <Select value={proto} onValueChange={setProto}>
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="socks5">SOCKS5</SelectItem>
                    <SelectItem value="http">HTTP</SelectItem>
                    <SelectItem value="https">HTTPS</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            </div>

            <div className="space-y-1.5">
              <Label htmlFor="node-quick">代理地址与凭据</Label>
              <Input
                id="node-quick"
                value={quickInput}
                onChange={(e) => setQuickInput(e.target.value)}
                placeholder="host:port:user:pass 或 socks5://user:pass@host:port"
                className="font-mono"
              />
            </div>
          </div>

          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => setNodeDialogOpen(false)}>
              取消
            </Button>
            <Button type="button" disabled={savingProxy} onClick={handleSaveProxy}>
              {savingProxy && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
              {savingProxy ? "保存测速中..." : "保存并测速"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Edit Clash Rules Dialog (Standard Clash Client Style) */}
      <Dialog open={ruleEditorOpen} onOpenChange={setRuleEditorOpen}>
        <DialogContent className="max-w-2xl">
          <DialogHeader>
            <div className="flex items-center justify-between pr-6">
              <DialogTitle>编辑规则</DialogTitle>
              <div className="flex items-center rounded-lg bg-muted p-0.5">
                <button
                  type="button"
                  onClick={() => handleSwitchRuleEditorTab("visual")}
                  className={`rounded-md px-2.5 py-1 text-[11px] font-medium transition-colors cursor-pointer ${
                    ruleEditorTab === "visual"
                      ? "bg-background text-foreground shadow-sm"
                      : "text-muted-foreground hover:text-foreground"
                  }`}
                >
                  可视化编辑
                </button>
                <button
                  type="button"
                  onClick={() => handleSwitchRuleEditorTab("yaml")}
                  className={`rounded-md px-2.5 py-1 text-[11px] font-medium transition-colors cursor-pointer ${
                    ruleEditorTab === "yaml"
                      ? "bg-background text-foreground shadow-sm"
                      : "text-muted-foreground hover:text-foreground"
                  }`}
                >
                  YAML / 文本
                </button>
                <button
                  type="button"
                  onClick={() => handleSwitchRuleEditorTab("cn")}
                  className={`rounded-md px-2.5 py-1 text-[11px] font-medium transition-colors cursor-pointer ${
                    ruleEditorTab === "cn"
                      ? "bg-background text-foreground shadow-sm"
                      : "text-muted-foreground hover:text-foreground"
                  }`}
                >
                  大陆域名兜底 ({cnDomains.length})
                </button>
              </div>
            </div>
          </DialogHeader>

          {ruleEditorTab === "visual" ? (
            <>
              <div className="min-h-0 min-w-0 flex-1 overflow-y-auto overflow-x-hidden pr-0.5 space-y-3">
                <form onSubmit={handleCreateClashRule} className="flex flex-wrap items-center gap-1.5">
                  <Select
                    value={newRulePosition}
                    onValueChange={(v) => setNewRulePosition(v as ClashRulePosition)}
                  >
                    <SelectTrigger className="h-8 w-[122px] text-xs shrink-0">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="prepend">前置 Prepend</SelectItem>
                      <SelectItem value="append">后置 Append</SelectItem>
                    </SelectContent>
                  </Select>

                  <Select
                    value={newRuleType}
                    onValueChange={(v) => setNewRuleType(v as ClashRuleType)}
                  >
                    <SelectTrigger className="h-8 w-[148px] font-mono text-xs shrink-0">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {CLASH_RULE_TYPES.map((rt) => (
                        <SelectItem key={rt} value={rt} className="font-mono text-xs">
                          {rt}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>

                  <Input
                    value={newRuleValue}
                    onChange={(e) => setNewRuleValue(e.target.value)}
                    placeholder={rulePlaceholder(newRuleType)}
                    className="h-8 min-w-[160px] flex-1 font-mono text-xs"
                  />

                  <Select
                    value={newRuleAction}
                    onValueChange={(v) => setNewRuleAction(v as ClashRuleAction)}
                  >
                    <SelectTrigger className="h-8 w-[96px] font-mono text-xs shrink-0">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="direct" className="font-mono text-xs">DIRECT</SelectItem>
                      <SelectItem value="proxy" className="font-mono text-xs">PROXY</SelectItem>
                      <SelectItem value="reject" className="font-mono text-xs">REJECT</SelectItem>
                    </SelectContent>
                  </Select>

                  <Button type="submit" size="sm" className="h-8 shrink-0" disabled={savingClashRule}>
                    {savingClashRule ? (
                      <Loader2 className="h-3.5 w-3.5 animate-spin" />
                    ) : (
                      <Plus className="h-3.5 w-3.5" />
                    )}
                    添加
                  </Button>
                </form>

                <div className="max-h-[340px] overflow-y-auto rounded-lg border">
                  <table className="w-full table-fixed text-left text-xs">
                    <thead className="sticky top-0 bg-muted/60 text-[11px] text-muted-foreground backdrop-blur">
                      <tr className="border-b">
                        <th className="w-[60px] px-2.5 py-2 font-medium">位置</th>
                        <th className="w-[128px] px-2 py-2 font-medium">类型</th>
                        <th className="px-2.5 py-2 font-medium">内容</th>
                        <th className="w-[106px] px-2 py-2 font-medium">策略</th>
                        <th className="w-[136px] px-2.5 py-2 text-right font-medium">操作</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y">
                      {clashCustomRules.length === 0 ? (
                        <tr>
                          <td colSpan={5} className="py-10 text-center text-xs text-muted-foreground">
                            暂无自定义规则
                          </td>
                        </tr>
                      ) : (
                        clashCustomRules.map((r, idx) => {
                          const pos: ClashRulePosition = r.position === "append" ? "append" : "prepend";
                          const dotClass =
                            r.action === "direct"
                              ? "bg-emerald-500"
                              : r.action === "reject"
                                ? "bg-rose-500"
                                : "bg-sky-500";
                          return (
                            <tr
                              key={r.id}
                              className={`transition-colors hover:bg-muted/30 ${!r.enabled ? "opacity-55" : ""}`}
                            >
                              <td className="px-2.5 py-2 whitespace-nowrap">
                                <button
                                  type="button"
                                  onClick={() =>
                                    handleUpdateClashRulePosition(
                                      r.id,
                                      pos === "append" ? "prepend" : "append"
                                    )
                                  }
                                  data-tip="切换规则优先级"
                                  data-tip-desc="前置：优先于订阅规则匹配；后置：排在订阅规则之后兜底"
                                  className="cursor-pointer"
                                >
                                  <Badge variant="outline" className="px-1.5 py-0 text-[10px] hover:bg-muted">
                                    {pos === "append" ? "后置" : "前置"}
                                  </Badge>
                                </button>
                              </td>
                              <td className="px-2 py-2 whitespace-nowrap">
                                <Badge variant="outline" className="px-1.5 py-0 font-mono text-[10px]">
                                  {r.type}
                                </Badge>
                              </td>
                              <td
                                className="px-2.5 py-2 font-mono text-xs select-text truncate"
                                data-tip={r.value}
                                data-tip-overflow="true"
                              >
                                {r.value}
                              </td>
                              <td className="px-2 py-2 whitespace-nowrap">
                                <Select
                                  value={r.action}
                                  onValueChange={(v) => handleUpdateClashRuleAction(r.id, v as ClashRuleAction)}
                                >
                                  <SelectTrigger className="h-7 w-[98px] font-mono text-[11px]">
                                    <span className="inline-flex items-center gap-1.5">
                                      <span className={`h-1.5 w-1.5 rounded-full shrink-0 ${dotClass}`} />
                                      <SelectValue />
                                    </span>
                                  </SelectTrigger>
                                  <SelectContent>
                                    <SelectItem value="direct" className="font-mono text-xs">DIRECT</SelectItem>
                                    <SelectItem value="proxy" className="font-mono text-xs">PROXY</SelectItem>
                                    <SelectItem value="reject" className="font-mono text-xs">REJECT</SelectItem>
                                  </SelectContent>
                                </Select>
                              </td>
                              <td className="px-2.5 py-2 whitespace-nowrap">
                                <div className="flex items-center justify-end gap-1">
                                  {clashCustomRules.length > 1 && (
                                    <>
                                      <button
                                        type="button"
                                        disabled={idx <= 0}
                                        onClick={() => handleMoveClashRule(r.id, -1)}
                                        className="rounded p-1 text-muted-foreground hover:bg-muted hover:text-foreground disabled:opacity-30 cursor-pointer"
                                        data-tip="上移优先级"
                                      >
                                        <ChevronUp className="h-3.5 w-3.5" />
                                      </button>
                                      <button
                                        type="button"
                                        disabled={idx >= clashCustomRules.length - 1}
                                        onClick={() => handleMoveClashRule(r.id, 1)}
                                        className="rounded p-1 text-muted-foreground hover:bg-muted hover:text-foreground disabled:opacity-30 cursor-pointer"
                                        data-tip="下移优先级"
                                      >
                                        <ChevronDown className="h-3.5 w-3.5" />
                                      </button>
                                    </>
                                  )}
                                  <Switch
                                    checked={r.enabled}
                                    onCheckedChange={(checked) => handleToggleClashRule(r.id, checked)}
                                    aria-label={`启用规则 ${r.value}`}
                                  />
                                  <button
                                    type="button"
                                    onClick={() => handleDeleteClashRule(r.id)}
                                    className="rounded p-1 text-muted-foreground hover:bg-destructive/10 hover:text-destructive cursor-pointer"
                                    data-tip="删除规则"
                                  >
                                    <Trash2 className="h-3.5 w-3.5" />
                                  </button>
                                </div>
                              </td>
                            </tr>
                          );
                        })
                      )}
                    </tbody>
                  </table>
                </div>
              </div>

              <DialogFooter>
                <Button type="button" variant="outline" onClick={() => setRuleEditorOpen(false)}>
                  关闭
                </Button>
              </DialogFooter>
            </>
          ) : ruleEditorTab === "yaml" ? (
            <>
              <div className="min-h-0 min-w-0 flex-1 overflow-y-auto overflow-x-hidden pr-0.5">
                <Textarea
                  rows={13}
                  value={ruleBatchDraft}
                  onChange={(e) => setRuleBatchDraft(e.target.value)}
                  placeholder={"prepend-rules:\nDOMAIN-SUFFIX,example.com,DIRECT\n\nappend-rules:\nDOMAIN-KEYWORD,ads,REJECT"}
                  className="font-mono text-xs leading-relaxed"
                />
              </div>

              <DialogFooter>
                <Button type="button" variant="outline" onClick={() => setRuleEditorOpen(false)}>
                  取消
                </Button>
                <Button type="button" disabled={savingRuleBatch} onClick={handleSaveBatchRules}>
                  {savingRuleBatch && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                  保存
                </Button>
              </DialogFooter>
            </>
          ) : (
            <>
              <div className="min-h-0 min-w-0 flex-1 overflow-y-auto overflow-x-hidden pr-0.5 space-y-2">
                <div className="flex items-center justify-between text-[11px]">
                  <span className="text-muted-foreground">
                    {cnDomainsCustomized ? "已自定义" : "默认内置"}
                  </span>
                  <span className="font-mono text-muted-foreground">
                    {parsedCNDomainsDraft.length} 条
                  </span>
                </div>
                <Textarea
                  rows={13}
                  value={cnDomainsDraft}
                  onChange={(e) => setCnDomainsDraft(e.target.value)}
                  placeholder={"cn\nfeishu.cn\nqq.com\ntaobao.com"}
                  className="font-mono text-xs leading-relaxed"
                />
              </div>

              <DialogFooter className="sm:justify-between">
                <Button
                  type="button"
                  variant="ghost"
                  disabled={savingCNDomains}
                  onClick={handleResetCNDomains}
                >
                  恢复默认
                </Button>
                <div className="flex items-center gap-2">
                  <Button type="button" variant="outline" onClick={() => setRuleEditorOpen(false)}>
                    取消
                  </Button>
                  <Button type="button" disabled={savingCNDomains} onClick={handleSaveCNDomains}>
                    {savingCNDomains && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                    保存
                  </Button>
                </div>
              </DialogFooter>
            </>
          )}
        </DialogContent>
      </Dialog>

      {/* Live Connection Detail Inspector Dialog */}
      <Dialog open={!!inspectedConn} onOpenChange={(open) => !open && closeConnDetail()}>
        <DialogContent className="max-w-xl select-text">
          {inspectedConn && (
            <>
              <DialogHeader>
                <div className="flex items-center justify-between gap-2 pr-6">
                  <DialogTitle className="flex items-center gap-2 text-sm">
                    <AppIconBadge path={inspectedConn.source_icon} size="sm" />
                    <span>{inspectedConn.source_app || "系统进程"}</span>
                    {inspectedConn.pid ? (
                      <span className="font-mono text-xs font-normal text-muted-foreground">
                        PID {inspectedConn.pid}
                      </span>
                    ) : null}
                  </DialogTitle>
                  {isSelectedConnActive ? (
                    <Badge variant="success" className="gap-1 px-2 py-0.5 text-[10.5px]">
                      <span className="h-1.5 w-1.5 rounded-full bg-emerald-500 animate-pulse" />
                      活跃连接
                    </Badge>
                  ) : (
                    <Badge variant="outline" className="px-2 py-0.5 text-[10.5px] text-muted-foreground">
                      连接已结束
                    </Badge>
                  )}
                </div>
              </DialogHeader>

              <div className="min-h-0 min-w-0 flex-1 overflow-y-auto overflow-x-hidden pr-0.5 space-y-3 text-xs">
                {/* 1. Hop-by-hop Route Chain */}
                <div className="space-y-1.5">
                  <div className="text-[11px] font-medium text-muted-foreground">转发链路</div>
                  <div className="flex flex-wrap items-center gap-1.5 rounded-lg border bg-muted/25 p-2.5">
                    {(inspectedConn.route_chain || []).map((hop, idx) => (
                      <span key={`${hop}-${idx}`} className="inline-flex items-center gap-1.5">
                        {idx > 0 && <ArrowRight className="h-3 w-3 text-muted-foreground shrink-0" />}
                        <span
                          className={`rounded-md border px-2 py-0.5 font-mono text-[11px] ${
                            idx === inspectedConn.route_chain.length - 1
                              ? "border-foreground/20 bg-background font-semibold"
                              : idx === inspectedConn.route_chain.length - 2 &&
                                  inspectedConn.category === "residential"
                                ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400"
                                : idx === inspectedConn.route_chain.length - 2 &&
                                    inspectedConn.category === "proxy"
                                  ? "border-sky-500/30 bg-sky-500/10 text-sky-700 dark:text-sky-400"
                                  : "bg-background/80 text-foreground"
                          }`}
                        >
                          {hop}
                        </span>
                      </span>
                    ))}
                  </div>
                </div>

                {/* 2. Live Throughput & Transferred Bytes */}
                <div className="grid grid-cols-4 gap-2 rounded-lg border bg-muted/20 p-2.5 font-mono tabular-nums">
                  <div>
                    <div className="font-sans text-[10.5px] text-muted-foreground">实时下行</div>
                    <div className="mt-0.5 font-semibold text-emerald-600 dark:text-emerald-400">
                      {isSelectedConnActive ? formatSpeed(inspectedConn.down_bps) : "0 B/s"}
                    </div>
                  </div>
                  <div>
                    <div className="font-sans text-[10.5px] text-muted-foreground">实时上行</div>
                    <div className="mt-0.5 font-semibold text-sky-600 dark:text-sky-400">
                      {isSelectedConnActive ? formatSpeed(inspectedConn.up_bps) : "0 B/s"}
                    </div>
                  </div>
                  <div>
                    <div className="font-sans text-[10.5px] text-muted-foreground">累计下载</div>
                    <div className="mt-0.5 font-semibold">{formatBytes(inspectedConn.download_bytes)}</div>
                  </div>
                  <div>
                    <div className="font-sans text-[10.5px] text-muted-foreground">累计上传</div>
                    <div className="mt-0.5 font-semibold">{formatBytes(inspectedConn.upload_bytes)}</div>
                  </div>
                </div>

                {/* 3. Metadata Grid */}
                <div className="grid grid-cols-2 gap-x-4 gap-y-2 rounded-lg border p-3 text-[11px]">
                  <div>
                    <div className="text-muted-foreground">目标主机</div>
                    <div className="mt-0.5 font-mono break-all">{inspectedConn.host || "-"}</div>
                  </div>
                  <div>
                    <div className="text-muted-foreground">目标地址</div>
                    <div className="mt-0.5 font-mono">
                      {inspectedConn.dest_ip
                        ? `${inspectedConn.dest_ip}:${inspectedConn.dest_port}`
                        : `:${inspectedConn.dest_port}`}{" "}
                      ({inspectedConn.network.toUpperCase()})
                    </div>
                  </div>
                  <div>
                    <div className="text-muted-foreground">命中规则</div>
                    <div className="mt-0.5 font-medium">{inspectedConn.series_name}</div>
                  </div>
                  <div>
                    <div className="text-muted-foreground">接入入口</div>
                    <div className="mt-0.5 font-mono">
                      {inspectedConn.inbound} ({inspectedConn.source_addr})
                    </div>
                  </div>
                  <div>
                    <div className="text-muted-foreground">连接时长</div>
                    <div className="mt-0.5 font-mono">
                      {inspectedConn.start_at || "-"} ({formatDuration(inspectedConn.duration_sec)})
                    </div>
                  </div>
                  <div>
                    <div className="text-muted-foreground">出口节点</div>
                    <div
                      className="mt-0.5 font-mono truncate"
                      data-tip={inspectedConn.exit_name}
                      data-tip-overflow="true"
                    >
                      {inspectedConn.exit_name}
                    </div>
                  </div>
                  {inspectedConn.process_path && (
                    <div className="col-span-2">
                      <div className="text-muted-foreground">进程路径</div>
                      <div className="mt-0.5 font-mono text-[10.5px] text-muted-foreground break-all">
                        {inspectedConn.process_path}
                      </div>
                    </div>
                  )}
                  {inspectedConn.rule_raw && (
                    <div className="col-span-2">
                      <div className="text-muted-foreground">匹配规则</div>
                      <div className="mt-0.5 rounded bg-muted/50 px-2 py-1 font-mono text-[10px] text-muted-foreground break-all">
                        {inspectedConn.rule_raw}
                      </div>
                    </div>
                  )}
                </div>
              </div>

              <DialogFooter className="sm:justify-between">
                <div className="flex flex-wrap items-center gap-2">
                  {isSelectedConnActive && (
                    <Button
                      type="button"
                      size="sm"
                      variant="destructive"
                      disabled={closingConnId === inspectedConn.id}
                      onClick={() => handleCloseConnection(inspectedConn.id)}
                    >
                      {closingConnId === inspectedConn.id && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                      断开连接
                    </Button>
                  )}
                  {inspectedConnBypassTarget && (
                    <Button
                      type="button"
                      size="sm"
                      variant="outline"
                      disabled={savingSettings || inspectedConnBypassTarget.alreadyAdded}
                      onClick={() =>
                        void handleAddBypassApp({
                          app_name: inspectedConnBypassTarget.app_name,
                          app_path: inspectedConnBypassTarget.app_path,
                        })
                      }
                    >
                      {inspectedConnBypassTarget.alreadyAdded ? (
                        <>
                          <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-emerald-600 dark:text-emerald-400" />
                          <span>进程已直连</span>
                        </>
                      ) : (
                        <>
                          <AppWindow className="h-3.5 w-3.5 shrink-0 text-muted-foreground" />
                          <span className="max-w-[156px] truncate">
                            直连进程: {inspectedConnBypassTarget.app_name}
                          </span>
                        </>
                      )}
                    </Button>
                  )}
                  {inspectedConnHostBypassTarget && (
                    <Button
                      type="button"
                      size="sm"
                      variant="outline"
                      disabled={savingSettings || inspectedConnHostBypassTarget.alreadyAdded}
                      onClick={() =>
                        void handleQuickAddBypassHost(
                          inspectedConnHostBypassTarget.value,
                          inspectedConnHostBypassTarget.kind
                        )
                      }
                    >
                      {inspectedConnHostBypassTarget.alreadyAdded ? (
                        <>
                          <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-emerald-600 dark:text-emerald-400" />
                          <span>
                            {inspectedConnHostBypassTarget.kind === "ip" ? "IP 已直连" : "域名已直连"}
                          </span>
                        </>
                      ) : (
                        <>
                          <Globe className="h-3.5 w-3.5 shrink-0 text-muted-foreground" />
                          <span className="max-w-[180px] truncate">
                            {inspectedConnHostBypassTarget.kind === "ip" ? "直连 IP" : "直连域名"}:{" "}
                            <span className="font-mono">{inspectedConnHostBypassTarget.value}</span>
                          </span>
                        </>
                      )}
                    </Button>
                  )}
                </div>
                <Button type="button" size="sm" variant="outline" onClick={closeConnDetail}>
                  关闭
                </Button>
              </DialogFooter>
            </>
          )}
        </DialogContent>
      </Dialog>

      {/* Auto-Update Dialog */}
      <Dialog
        open={updateDialogOpen}
        onOpenChange={(open) => {
          setUpdateDialogOpen(open);
        }}
      >
        <DialogContent className="max-w-lg select-text">
          <DialogHeader>
            <div className="flex items-center justify-between gap-2 pr-6">
              <DialogTitle className="text-sm">版本更新</DialogTitle>
              <button
                type="button"
                onClick={() =>
                  openExternalURL(
                    `https://github.com/${updateInfo?.repo || "NoDeskAI/my-home-ip"}/releases`
                  )
                }
                className="inline-flex items-center gap-1 rounded-md border bg-muted/40 px-2 py-0.5 font-mono text-[10.5px] text-muted-foreground hover:bg-muted hover:text-foreground transition-colors cursor-pointer"
              >
                <span>{updateInfo?.repo || "NoDeskAI/my-home-ip"}</span>
                <ExternalLink className="h-3 w-3" />
              </button>
            </div>
          </DialogHeader>

          <div className="min-h-0 min-w-0 flex-1 overflow-y-auto overflow-x-hidden pr-0.5 space-y-3 text-xs">
            {/* Version Summary Card */}
            <div className="flex items-center justify-between gap-3 rounded-lg border bg-muted/25 p-3">
              <div className="space-y-1 min-w-0">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-muted-foreground">当前版本</span>
                  <span className="rounded bg-muted px-1.5 py-0.5 font-mono text-[11px] font-semibold">
                    v{currentUpdateVer}
                  </span>
                  {targetVersionCompare !== 0 &&
                  (selectedTargetRelease?.version || (targetVersionCompare > 0 ? updateInfo?.latest_version : "")) ? (
                    <>
                      <ArrowRight
                        className={`h-3.5 w-3.5 ${
                          targetVersionCompare > 0
                            ? "text-emerald-600 dark:text-emerald-400"
                            : "text-amber-600 dark:text-amber-400"
                        }`}
                      />
                      <span
                        className={`rounded px-1.5 py-0.5 font-mono text-[11px] font-semibold ring-1 ${
                          targetVersionCompare > 0
                            ? "bg-emerald-500/15 text-emerald-700 ring-emerald-500/30 dark:text-emerald-400"
                            : "bg-amber-500/15 text-amber-700 ring-amber-500/30 dark:text-amber-400"
                        }`}
                      >
                        v{selectedTargetRelease?.version || updateInfo?.latest_version}
                      </span>
                    </>
                  ) : null}
                  {behindVersionCount > 0 && (
                    <Badge variant="secondary" className="px-1.5 py-0 text-[10px] font-normal">
                      距离最新版差 {behindVersionCount} 个版本
                    </Badge>
                  )}
                </div>
                <div className="text-[11px] text-muted-foreground">
                  {checkingUpdate || updateInfo?.phase === "checking" ? (
                    "正在查询 GitHub 正式版 Release..."
                  ) : targetVersionCompare > 0 && selectedTargetRelease ? (
                    <span>
                      {displayedDeltaReleases.length > 1
                        ? `跨 ${displayedDeltaReleases.length} 个版本升级至 v${selectedTargetRelease.version}`
                        : `可升级至 v${selectedTargetRelease.version}`}
                      {selectedTargetRelease.asset_size
                        ? ` (${formatBytes(selectedTargetRelease.asset_size)})`
                        : ""}
                      {selectedTargetRelease.published_at
                        ? `，发布于 ${selectedTargetRelease.published_at}`
                        : ""}
                    </span>
                  ) : targetVersionCompare < 0 && selectedTargetRelease ? (
                    <span>
                      将从当前 v{currentUpdateVer} 切换至历史版本 v{selectedTargetRelease.version}
                      {selectedTargetRelease.asset_size
                        ? ` (${formatBytes(selectedTargetRelease.asset_size)})`
                        : ""}
                    </span>
                  ) : behindVersionCount > 0 && updateInfo?.latest_version ? (
                    `当前停留在 v${currentUpdateVer}，最新正式版为 v${updateInfo.latest_version}`
                  ) : updateInfo?.last_checked_at && !updateInfo.error ? (
                    `当前已是最新正式版本（上次检查 ${updateInfo.last_checked_at}）`
                  ) : (
                    `公开更新源 ${updateInfo?.repo || "NoDeskAI/my-home-ip"}`
                  )}
                </div>
              </div>

              <Button
                type="button"
                size="sm"
                variant="outline"
                disabled={checkingUpdate || isUpdatePipelineActive}
                onClick={() => handleCheckUpdate()}
                className="shrink-0"
              >
                <RefreshCw
                  className={`h-3.5 w-3.5 ${
                    checkingUpdate || updateInfo?.phase === "checking" ? "animate-spin" : ""
                  }`}
                />
                检查更新
              </Button>
            </div>

            {/* Target Version Selector */}
            {(availableReleases.length > 1 ||
              (availableReleases.length === 1 && !hasCurrentInReleases)) &&
              !isUpdatePipelineActive && (
              <div className="flex items-center justify-between gap-3 rounded-lg border bg-card px-3 py-2">
                <span className="text-[11px] font-medium text-muted-foreground shrink-0">
                  目标版本
                </span>
                <Select
                  value={effectiveTargetVersion}
                  onValueChange={(val) => setSelectedUpdateVersion(val)}
                >
                  <SelectTrigger className="h-7 w-auto min-w-[220px] max-w-[340px] text-[11px] font-mono">
                    <SelectValue placeholder="选择目标版本" />
                  </SelectTrigger>
                  <SelectContent>
                    {!hasCurrentInReleases && (
                      <SelectItem
                        key={currentUpdateVer}
                        value={currentUpdateVer}
                        className="text-[11px] font-mono"
                      >
                        v{currentUpdateVer} (当前版本)
                      </SelectItem>
                    )}
                    {availableReleases.map((rel) => {
                      const tagHint =
                        rel.is_latest && rel.relation === "current"
                          ? " (当前 / 最新)"
                          : rel.is_latest
                            ? " (最新)"
                            : rel.relation === "current"
                              ? " (当前版本)"
                              : rel.relation === "newer"
                                ? " (可升级)"
                                : " (历史版本)";
                      return (
                        <SelectItem
                          key={rel.version}
                          value={rel.version}
                          className="text-[11px] font-mono"
                        >
                          v{rel.version}
                          {tagHint}
                          {rel.published_at ? `  ${rel.published_at}` : ""}
                        </SelectItem>
                      );
                    })}
                  </SelectContent>
                </Select>
              </div>
            )}

            {/* Live Progress Bar during Download / Verify / Swap / Restart */}
            {(isUpdatePipelineActive || updateInfo?.phase === "done") && (
              <div className="space-y-2 rounded-lg border border-emerald-500/30 bg-emerald-500/5 p-3">
                <div className="flex items-center justify-between text-[11px]">
                  <span className="flex items-center gap-1.5 font-medium text-emerald-700 dark:text-emerald-400">
                    {updateInfo?.phase === "done" ? (
                      <CheckCircle2 className="h-3.5 w-3.5" />
                    ) : (
                      <Loader2 className="h-3.5 w-3.5 animate-spin" />
                    )}
                    {updateInfo?.message || "正在执行自动更新..."}
                  </span>
                  <span className="font-mono font-semibold tabular-nums">
                    {updateInfo?.progress_pct ?? 0}%
                  </span>
                </div>
                <div className="h-2 w-full overflow-hidden rounded-full bg-muted">
                  <div
                    className="h-full rounded-full bg-emerald-500 transition-all duration-300"
                    style={{ width: `${Math.max(3, Math.min(100, updateInfo?.progress_pct ?? 5))}%` }}
                  />
                </div>
              </div>
            )}

            {/* Error Alert */}
            {updateInfo?.error && (
              <Alert variant="destructive" className="py-2.5 text-[11px] leading-relaxed">
                <div className="min-w-0 flex-1 break-all">{updateInfo.error}</div>
              </Alert>
            )}

            {/* Release Notes (Multi-version Delta or Selected Target Version) */}
            {(displayedDeltaReleases.length > 0 ||
              (targetVersionCompare >= 0 && Boolean(updateInfo?.release_notes))) && (
              <div className="min-w-0 space-y-1.5">
                <div className="flex min-w-0 items-center justify-between gap-2 text-[11px] text-muted-foreground">
                  <span className="shrink-0 font-medium">
                    {targetVersionCompare > 0 && displayedDeltaReleases.length > 1 && selectedTargetRelease
                      ? `v${currentUpdateVer} 至 v${selectedTargetRelease.version} 累计更新内容（共 ${displayedDeltaReleases.length} 个版本）`
                      : targetVersionCompare < 0 && selectedTargetRelease
                        ? `v${selectedTargetRelease.version} 历史版本说明`
                        : `v${selectedTargetRelease?.version || updateInfo?.latest_version || currentUpdateVer} 版本更新内容`}
                  </span>
                  {(selectedTargetRelease?.asset_name || updateInfo?.asset_name) ? (
                    <span className="min-w-0 truncate font-mono text-[10.5px]">
                      {selectedTargetRelease?.asset_name || updateInfo?.asset_name}
                    </span>
                  ) : null}
                </div>

                {displayedDeltaReleases.length > 0 ? (
                  <div className="max-h-60 min-w-0 overflow-y-auto overflow-x-hidden divide-y rounded-lg border bg-muted/20">
                    {displayedDeltaReleases.map((rel) => (
                      <div key={rel.version} className="space-y-1.5 p-3">
                        <div className="flex items-center justify-between gap-2">
                          <div className="flex items-center gap-1.5">
                            <span className="font-mono text-xs font-semibold text-foreground">
                              v{rel.version}
                            </span>
                            {rel.is_latest && (
                              <Badge variant="success" className="px-1.5 py-0 text-[10px]">
                                最新
                              </Badge>
                            )}
                            {rel.relation === "current" && (
                              <Badge variant="secondary" className="px-1.5 py-0 text-[10px]">
                                当前
                              </Badge>
                            )}
                          </div>
                          {rel.published_at ? (
                            <span className="font-mono text-[10.5px] text-muted-foreground">
                              {rel.published_at}
                            </span>
                          ) : null}
                        </div>
                        <ReleaseNotesView
                          markdown={cleanReleaseNotesForDialog(rel.release_notes || "暂无详细更新说明")}
                        />
                      </div>
                    ))}
                  </div>
                ) : updateInfo?.release_notes ? (
                  <div className="max-h-56 min-w-0 overflow-y-auto overflow-x-hidden rounded-lg border bg-muted/20 p-3">
                    <ReleaseNotesView markdown={cleanReleaseNotesForDialog(updateInfo.release_notes)} />
                  </div>
                ) : null}
              </div>
            )}
          </div>

          <DialogFooter>
            <div className="flex items-center gap-2">
              <Button
                type="button"
                size="sm"
                variant="outline"
                onClick={() => setUpdateDialogOpen(false)}
              >
                关闭
              </Button>
              {targetVersionCompare !== 0 &&
                (selectedTargetRelease?.version || (targetVersionCompare > 0 ? updateInfo?.latest_version : "")) && (
                <Button
                  type="button"
                  size="sm"
                  disabled={isUpdatePipelineActive || checkingUpdate}
                  onClick={() =>
                    handleApplyUpdate(selectedTargetRelease?.version || updateInfo?.latest_version)
                  }
                  className={
                    targetVersionCompare > 0
                      ? "bg-emerald-600 text-white hover:bg-emerald-700 dark:bg-emerald-600 dark:hover:bg-emerald-500"
                      : ""
                  }
                >
                  {isUpdatePipelineActive ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <Download className="h-3.5 w-3.5" />
                  )}
                  {isUpdatePipelineActive
                    ? `正在安装 v${updateInfo?.target_version || selectedTargetRelease?.version || ""}...`
                    : targetVersionCompare < 0
                      ? `切换至 v${selectedTargetRelease?.version}`
                      : selectedTargetRelease?.is_latest !== false
                        ? `更新至 v${selectedTargetRelease?.version || updateInfo?.latest_version}`
                        : `更新至 v${selectedTargetRelease.version}`}
                </Button>
              )}
            </div>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Custom Residential Transit URI Dialog */}
      <Dialog open={customTransitDialogOpen} onOpenChange={setCustomTransitDialogOpen}>
        <DialogContent className="sm:max-w-[460px]">
          <DialogHeader>
            <DialogTitle>独立前置节点</DialogTitle>
          </DialogHeader>

          <div>
            <Input
              value={customTransitDraft}
              onChange={(e) => setCustomTransitDraft(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter" && customTransitDraft.trim()) {
                  e.preventDefault();
                  void handleSaveCustomTransitURI();
                }
              }}
              placeholder="vless:// / hy2:// / trojan:// / ss://..."
              className="font-mono text-xs"
              autoFocus
            />
          </div>

          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => setCustomTransitDialogOpen(false)}>
              取消
            </Button>
            <Button
              type="button"
              disabled={savingSettings || !customTransitDraft.trim()}
              onClick={handleSaveCustomTransitURI}
            >
              {savingSettings && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
              保存并启用
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <NotifyViewport items={notifies} onDismiss={dismissNotify} />
      <GlobalTooltipLayer />
    </div>
  );
}
