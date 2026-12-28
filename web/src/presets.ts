import type { InstalledApp, Series, SeriesApp } from "./types";

export interface RecommendedAppSpec {
  key: string;
  name: string;
  desc: string;
  matchHints: string[];
}

export interface SeriesPreset {
  key: string;
  label: string;
  name: string;
  nameAliases?: string[];
  nameKeywords?: string[];
  anchorDomain: string;
  appHints: string[];
  recommendedApps: RecommendedAppSpec[];
  domains: string[];
}

export const SERIES_PRESETS: SeriesPreset[] = [
  {
    key: "google",
    label: "Google 模板",
    name: "Google / Gemini 模板",
    nameAliases: ["google / gemini 系列", "google 系列", "gemini 系列", "google 模板", "gemini 模板"],
    nameKeywords: ["google", "gemini", "antigravity"],
    anchorDomain: "google.com",
    appHints: ["antigravity", "gemini", "google drive", "googledrivefs", "android studio", "studio64", "google earth"],
    recommendedApps: [
      { key: "antigravity", name: "Antigravity", desc: "AI 编程 IDE", matchHints: ["antigravity"] },
      { key: "google-drive", name: "Google Drive", desc: "云端硬盘客户端", matchHints: ["google drive", "googledrivefs"] },
      { key: "android-studio", name: "Android Studio", desc: "Android 开发环境", matchHints: ["android studio", "studio64"] },
      { key: "google-earth", name: "Google Earth Pro", desc: "桌面地球客户端", matchHints: ["google earth", "googleearth"] },
    ],
    domains: [
      "google.com",
      "googleapis.com",
      "gstatic.com",
      "googleusercontent.com",
      "googlevideo.com",
      "gemini.google.com",
      "aistudio.google.com",
      "makersuite.google.com",
      "deepmind.google",
      "withgoogle.com",
      "youtube.com",
      "youtu.be",
      "ytimg.com",
      "ggpht.com",
      "gvt1.com",
      "gvt2.com",
      "1e100.net",
      "android.com",
      "chrome.com",
      "recaptcha.net",
    ],
  },
  {
    key: "openai",
    label: "OpenAI 模板",
    name: "OpenAI / ChatGPT 模板",
    nameAliases: ["openai / chatgpt 系列", "openai 系列", "chatgpt 系列", "openai 模板", "chatgpt 模板"],
    nameKeywords: ["openai", "chatgpt", "codex"],
    anchorDomain: "openai.com",
    appHints: ["chatgpt", "codex"],
    recommendedApps: [
      { key: "chatgpt", name: "ChatGPT", desc: "官方桌面客户端", matchHints: ["chatgpt"] },
      { key: "codex", name: "Codex", desc: "AI 编程客户端", matchHints: ["codex"] },
    ],
    domains: [
      "openai.com",
      "chatgpt.com",
      "oaistatic.com",
      "oaiusercontent.com",
      "sora.com",
      "auth0.openai.com",
      "auth0.com",
      "featuregates.org",
      "statsigapi.net",
      "livekit.cloud",
      "challenges.cloudflare.com",
      "arkoselabs.com",
      "funcaptcha.com",
    ],
  },
  {
    key: "claude",
    label: "Claude 模板",
    name: "Anthropic / Claude 模板",
    nameAliases: ["anthropic / claude 系列", "claude 系列", "anthropic 系列", "claude 模板", "anthropic 模板"],
    nameKeywords: ["claude", "anthropic"],
    anchorDomain: "claude.ai",
    appHints: ["claude"],
    recommendedApps: [
      { key: "claude", name: "Claude", desc: "官方桌面客户端", matchHints: ["claude"] },
    ],
    domains: [
      "claude.ai",
      "anthropic.com",
      "claudeusercontent.com",
      "claude.com",
      "challenges.cloudflare.com",
      "stripe.com",
      "stripecdn.com",
      "stripe.network",
      "intercom.io",
    ],
  },
  {
    key: "cursor",
    label: "Cursor 模板",
    name: "Cursor / Windsurf 模板",
    nameAliases: ["cursor / windsurf 系列", "cursor 系列", "windsurf 系列", "cursor 模板", "windsurf 模板"],
    nameKeywords: ["cursor", "windsurf", "codeium"],
    anchorDomain: "cursor.com",
    appHints: ["cursor", "windsurf", "codeium"],
    recommendedApps: [
      { key: "cursor", name: "Cursor", desc: "AI 代码编辑器", matchHints: ["cursor"] },
      { key: "windsurf", name: "Windsurf", desc: "AI 代码编辑器", matchHints: ["windsurf", "codeium"] },
    ],
    domains: [
      "cursor.sh",
      "cursor.com",
      "cursorapi.com",
      "windsurf.com",
      "codeium.com",
    ],
  },
  {
    key: "x",
    label: "X / Grok 模板",
    name: "X / Grok 模板",
    nameAliases: ["x / grok 系列", "x (x.com) 系列", "x 系列", "twitter 系列", "grok 系列", "x 模板", "grok 模板"],
    nameKeywords: ["grok", "twitter"],
    anchorDomain: "x.com",
    appHints: ["grok", "tweetdeck", "twitter"],
    recommendedApps: [
      { key: "grok", name: "Grok", desc: "Grok 桌面端", matchHints: ["grok"] },
      { key: "x-app", name: "X / TweetDeck", desc: "X 桌面客户端", matchHints: ["x", "twitter", "tweetdeck"] },
    ],
    domains: [
      "x.com",
      "twitter.com",
      "twimg.com",
      "t.co",
      "twitter.co",
      "cms-twdigitalassets.com",
      "pscp.tv",
      "periscope.tv",
      "x.ai",
      "grok.com",
      "ads-twitter.com",
      "arkoselabs.com",
      "funcaptcha.com",
    ],
  },
  {
    key: "instagram",
    label: "Instagram 模板",
    name: "Instagram 模板",
    nameAliases: ["instagram 系列", "ig 系列", "meta / instagram 系列", "ig 模板", "meta / instagram 模板"],
    nameKeywords: ["instagram", "threads"],
    anchorDomain: "instagram.com",
    appHints: ["instagram", "threads", "messenger"],
    recommendedApps: [
      { key: "instagram", name: "Instagram", desc: "桌面端应用", matchHints: ["instagram"] },
      { key: "threads", name: "Threads", desc: "桌面端应用", matchHints: ["threads"] },
      { key: "messenger", name: "Messenger", desc: "Meta 消息桌面端", matchHints: ["messenger"] },
    ],
    domains: [
      "instagram.com",
      "cdninstagram.com",
      "fbcdn.net",
      "ig.me",
      "instagr.am",
      "facebook.com",
      "facebook.net",
      "fbsbx.com",
      "meta.com",
      "fb.com",
      "fb.me",
      "tfbnw.net",
      "threads.net",
      "threads.com",
    ],
  },
  {
    key: "tiktok",
    label: "TikTok 模板",
    name: "TikTok 模板",
    nameAliases: ["tiktok 系列", "tk 系列", "tk 模板"],
    nameKeywords: ["tiktok"],
    anchorDomain: "tiktok.com",
    appHints: ["tiktok", "livestudio", "capcut"],
    recommendedApps: [
      { key: "tiktok", name: "TikTok", desc: "桌面客户端", matchHints: ["tiktok"] },
      { key: "tiktok-live-studio", name: "TikTok LIVE Studio", desc: "直播推流桌面端", matchHints: ["tiktok live studio", "livestudio"] },
      { key: "capcut", name: "CapCut", desc: "剪映国际版桌面端", matchHints: ["capcut"] },
    ],
    domains: [
      "tiktok.com",
      "tiktokv.com",
      "tiktokv.org",
      "tiktokv.us",
      "tiktokv.eu",
      "tiktokw.us",
      "tiktokw.eu",
      "tiktokcdn.com",
      "tiktokcdn-us.com",
      "tiktokcdn-eu.com",
      "tiktokrow-cdn.com",
      "ttwstatic.com",
      "tiktokapis.com",
      "tik-tokapi.com",
      "musical.ly",
      "muscdn.com",
      "byteoversea.com",
      "byteintl.com",
      "ibyteimg.com",
      "ibytedtos.com",
      "sgsnssdk.com",
    ],
  },
  {
    key: "shopify",
    label: "Shopify 模板",
    name: "Shopify 模板",
    nameAliases: ["shopify 系列"],
    nameKeywords: ["shopify"],
    anchorDomain: "shopify.com",
    appHints: ["shopify"],
    recommendedApps: [
      { key: "shopify", name: "Shopify", desc: "商家管理桌面端", matchHints: ["shopify"] },
    ],
    domains: [
      "shopify.com",
      "myshopify.com",
      "shopifypreview.com",
      "shopifycdn.com",
      "shopifycdn.net",
      "shopifycloud.com",
      "shopifysvc.com",
      "shopifycs.com",
      "shopifyinc.com",
      "shopifyapps.com",
      "shop.app",
      "shoppay.com",
      "shop.dev",
      "shopify.dev",
      "shopify.ai",
      "shopify.plus",
      "shopifyplus.com",
      "shopifystatus.com",
      "linkpop.com",
      "shopify.ca",
      "shopify.co.uk",
      "shopify.jp",
      "shopify.hk",
      "shopify.sg",
      "shopify.de",
      "shopify.fr",
      "shopify.com.au",
      "stripe.com",
      "stripe.network",
      "stripecdn.com",
      "hcaptcha.com",
      "challenges.cloudflare.com",
      "recaptcha.net",
      "px-cloud.net",
      "px-cdn.net",
      "pxchk.net",
      "perimeterx.net",
      "nr-data.net",
      "newrelic.com",
      "arkoselabs.com",
      "funcaptcha.com",
    ],
  },
];

// Never auto-select generic browsers (Chrome, Safari, etc.) when filling a preset;
// browsers route matching domains automatically via Series domain rules.
const BROWSER_NAMES = ["chrome", "safari", "firefox", "arc", "edge", "brave", "opera", "ego", "vivaldi"];

function extractExecutableStem(appPath: string): string {
  const clean = appPath.trim().replace(/[\\/]+$/, "");
  const base = clean.split(/[\\/]/).pop() || "";
  return base.replace(/\.(app|exe|lnk)$/i, "").trim().toLowerCase();
}

export function appMatchesRecommendation(
  appName: string,
  appPath: string,
  spec: RecommendedAppSpec
): boolean {
  const lowerName = appName.trim().toLowerCase();
  const stem = extractExecutableStem(appPath);
  if (BROWSER_NAMES.some((b) => lowerName.includes(b) || stem.includes(b))) {
    return false;
  }
  if (spec.key === "tiktok" && (lowerName.includes("live studio") || stem.includes("livestudio"))) {
    return false;
  }
  if (lowerName === spec.name.toLowerCase()) {
    return true;
  }
  return spec.matchHints.some((hint) => {
    const h = hint.toLowerCase();
    if (h.length <= 2) {
      return lowerName === h || stem === h;
    }
    return lowerName.includes(h) || stem.includes(h);
  });
}

export function matchPresetApps(preset: SeriesPreset, installedApps: InstalledApp[]): SeriesApp[] {
  const out: SeriesApp[] = [];
  const seenPaths = new Set<string>();
  for (const spec of preset.recommendedApps) {
    const found = installedApps.find((app) => appMatchesRecommendation(app.name, app.path, spec));
    if (found) {
      const key = found.path.toLowerCase();
      if (!seenPaths.has(key)) {
        seenPaths.add(key);
        out.push({ app_name: found.name || spec.name, app_path: found.path });
      }
    }
  }
  return out;
}

export interface RecommendedAppStatus {
  spec: RecommendedAppSpec;
  linked?: SeriesApp;
  detected?: InstalledApp;
}

export interface SeriesAppsAnalysis {
  preset: SeriesPreset | null;
  recommended: RecommendedAppStatus[];
  customLinked: SeriesApp[];
}

export function resolveSeriesPreset(seriesName: string, domains: string[]): SeriesPreset | null {
  const sName = seriesName.trim().toLowerCase();
  const existingSet = new Set((domains || []).map(normalizeBareDomain).filter(Boolean));

  if (sName) {
    const exact = SERIES_PRESETS.find(
      (p) =>
        p.name.toLowerCase() === sName ||
        p.label.toLowerCase() === sName ||
        (p.nameAliases || []).some((alias) => alias.toLowerCase() === sName)
    );
    if (exact) return exact;

    const byKeyword = SERIES_PRESETS.find((p) =>
      (p.nameKeywords || []).some((kw) => sName.includes(kw.toLowerCase()))
    );
    if (byKeyword) return byKeyword;
  }

  const byAnchor = SERIES_PRESETS.filter((p) => existingSet.has(p.anchorDomain));
  if (byAnchor.length === 1) {
    return byAnchor[0];
  }
  return null;
}

export function analyzeSeriesApps(
  preset: SeriesPreset | null,
  linkedApps: SeriesApp[],
  installedApps: InstalledApp[]
): SeriesAppsAnalysis {
  if (!preset) {
    return {
      preset: null,
      recommended: [],
      customLinked: linkedApps || [],
    };
  }

  const claimedPaths = new Set<string>();
  const recommended: RecommendedAppStatus[] = preset.recommendedApps.map((spec) => {
    const linked = (linkedApps || []).find(
      (a) =>
        !claimedPaths.has(a.app_path.toLowerCase()) &&
        appMatchesRecommendation(a.app_name, a.app_path, spec)
    );
    if (linked) {
      claimedPaths.add(linked.app_path.toLowerCase());
    }
    const detected = (installedApps || []).find((inst) =>
      appMatchesRecommendation(inst.name, inst.path, spec)
    );
    return { spec, linked, detected };
  });

  const customLinked = (linkedApps || []).filter(
    (a) => !claimedPaths.has(a.app_path.toLowerCase())
  );

  return { preset, recommended, customLinked };
}

export function suggestDomainsForApp(appName: string): { seriesName: string; domains: string[] } {
  const lower = appName.toLowerCase();
  for (const preset of SERIES_PRESETS) {
    if (preset.appHints.some((h) => lower.includes(h))) {
      return { seriesName: preset.name, domains: preset.domains };
    }
  }
  return { seriesName: `${appName} 模板`, domains: [] };
}

export function parseDomainInput(text: string): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const rawLine of text.split(/[\n\r,，]+/)) {
    const noComment = rawLine.split("#")[0]?.trim() || "";
    if (!noComment) continue;
    let mode = "suffix";
    let body = noComment;
    const lower = body.toLowerCase();
    if (lower.startsWith("full:")) {
      mode = "full";
      body = body.slice(5).trim();
    } else if (lower.startsWith("domain:")) {
      mode = "full";
      body = body.slice(7).trim();
    } else if (lower.startsWith("keyword:")) {
      mode = "keyword";
      body = body.slice(8).trim();
    } else if (lower.startsWith("suffix:")) {
      mode = "suffix";
      body = body.slice(7).trim();
    }
    if (mode === "keyword") {
      const kw = body.toLowerCase();
      if (!kw || /[\s/\\]/.test(kw)) continue;
      const val = `keyword:${kw}`;
      if (!seen.has(val)) {
        seen.add(val);
        out.push(val);
      }
      continue;
    }
    const schemeIdx = body.indexOf("://");
    if (schemeIdx >= 0) {
      body = body.slice(schemeIdx + 3);
    }
    body = body.split(/[/?#\\]/)[0] || "";
    const atIdx = body.lastIndexOf("@");
    if (atIdx >= 0) {
      body = body.slice(atIdx + 1);
    }
    body = body
      .replace(/[。．｡]/g, ".")
      .replace(/:\d+$/, "")
      .replace(/^\*\./, "")
      .replace(/^\.+/, "")
      .replace(/\.+$/, "")
      .trim()
      .toLowerCase();
    if (
      !body ||
      !body.includes(".") ||
      !/^[\p{L}\p{N}\p{M}._-]+$/u.test(body) ||
      /^\d+\.\d+\.\d+\.\d+$/.test(body)
    ) {
      continue;
    }
    const norm = mode === "full" ? `full:${body}` : body;
    if (!seen.has(norm)) {
      seen.add(norm);
      out.push(norm);
    }
  }
  return out;
}

function normalizeBareDomain(raw: string): string {
  return raw
    .trim()
    .toLowerCase()
    .replace(/^(suffix:|full:|domain:)/, "")
    .replace(/^\*\./, "")
    .replace(/^\.+|\.+$/g, "");
}

export function findMissingPresetDomains(
  series: Series
): { preset: SeriesPreset; missing: string[] } | null {
  const matchedPreset = resolveSeriesPreset(series.name, series.domains || []);
  if (!matchedPreset) {
    return null;
  }

  const existingSet = new Set((series.domains || []).map(normalizeBareDomain).filter(Boolean));
  const missing = matchedPreset.domains.filter((d) => !existingSet.has(normalizeBareDomain(d)));
  if (missing.length === 0) {
    return null;
  }
  return { preset: matchedPreset, missing };
}

export function canonicalSeriesName(raw: string): string {
  const collapsed = raw.trim().replace(/\s+/g, " ").toLowerCase();
  if (!collapsed) return "";
  for (const suffix of [" 系列", " 模板", "系列", "模板"]) {
    if (collapsed.endsWith(suffix)) {
      const base = collapsed.slice(0, -suffix.length).trim();
      if (base) return base;
    }
  }
  return collapsed;
}

export function normalizeAppPathKey(rawPath: string): string {
  const trimmed = rawPath.trim().replace(/^["']+|["']+$/g, "");
  if (!trimmed || trimmed === ".") return "";
  const isWin =
    trimmed.includes("\\") || /^[a-zA-Z]:/.test(trimmed) || /\.exe$/i.test(trimmed);
  if (isWin) {
    const norm = trimmed.replace(/\//g, "\\").replace(/\\+$/, "");
    if (/^[a-zA-Z]:$/.test(norm)) return "";
    return norm.toLowerCase();
  }
  return trimmed.replace(/\/+$/, "");
}

export function findOwnerSeriesForApp(
  seriesList: Series[],
  appPath: string,
  excludeSeriesId?: string | null
): Series | null {
  const key = normalizeAppPathKey(appPath);
  if (!key) return null;
  for (const s of seriesList) {
    if (excludeSeriesId && s.id === excludeSeriesId) continue;
    if ((s.apps || []).some((a) => normalizeAppPathKey(a.app_path) === key)) {
      return s;
    }
  }
  return null;
}

function isDomainRuleCoveredByOther(rule: string, otherNormDomains: string[]): boolean {
  if (otherNormDomains.includes(rule)) return true;
  const otherSuffixes: string[] = [];
  const otherKeywords: string[] = [];
  const otherFull = new Set<string>();
  for (const d of otherNormDomains) {
    if (d.startsWith("full:")) {
      otherFull.add(d.slice(5));
    } else if (d.startsWith("keyword:")) {
      otherKeywords.push(d.slice(8));
    } else {
      otherSuffixes.push(d);
    }
  }
  if (rule.startsWith("keyword:")) {
    return otherKeywords.includes(rule.slice(8));
  }
  if (rule.startsWith("full:")) {
    const host = rule.slice(5);
    if (otherFull.has(host)) return true;
    if (otherSuffixes.some((s) => host === s || host.endsWith(`.${s}`))) return true;
    if (otherKeywords.some((kw) => host.includes(kw))) return true;
    return false;
  }
  if (otherSuffixes.some((s) => rule === s || rule.endsWith(`.${s}`))) return true;
  if (otherKeywords.some((kw) => rule.includes(kw))) return true;
  return false;
}

export function findSeriesConflict(
  seriesList: Series[],
  candidate: {
    id?: string | null;
    name: string;
    enabled?: boolean;
    apps: SeriesApp[];
    domains: string[];
  }
): string | null {
  const candCanon = canonicalSeriesName(candidate.name);
  const candDomains = parseDomainInput((candidate.domains || []).join("\n"));
  const candEnabled = candidate.enabled ?? true;
  let candIdx = seriesList.length;
  if (candidate.id) {
    const foundIdx = seriesList.findIndex((s) => s.id === candidate.id);
    if (foundIdx >= 0) candIdx = foundIdx;
  }

  for (let i = 0; i < seriesList.length; i++) {
    const other = seriesList[i];
    if (candidate.id && other.id === candidate.id) continue;

    if (candCanon && canonicalSeriesName(other.name) === candCanon) {
      return `已存在同名或同系模板「${other.name}」，请直接编辑原模板`;
    }

    for (const app of candidate.apps || []) {
      const key = normalizeAppPathKey(app.app_path);
      if (key && (other.apps || []).some((oa) => normalizeAppPathKey(oa.app_path) === key)) {
        return `应用「${app.app_name || app.app_path}」已关联在模板「${other.name}」中，请勿重复绑定`;
      }
    }

    if (candDomains.length > 0) {
      const otherDomains = parseDomainInput((other.domains || []).join("\n"));
      if (otherDomains.length === 0) continue;
      const otherSet = new Set(otherDomains);
      if (candDomains.every((d) => otherSet.has(d))) {
        return `当前域名集合已全部包含在模板「${other.name}」中，请直接编辑原模板`;
      }
      if (i < candIdx && other.enabled && candEnabled) {
        if (candDomains.every((d) => isDomainRuleCoveredByOther(d, otherDomains))) {
          return `当前域名集合已被前序模板「${other.name}」完全覆盖，请直接编辑原模板或调整域名`;
        }
      }
    }
  }
  return null;
}
