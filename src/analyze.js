import { sameSite, hostOf } from './domain.js';

// Words that hacked sites inject. Only reported when they appear for some
// visitors and not for the owner (or, softer, when they are on the page at all).
export const SPAM_TERMS = [
  'viagra', 'cialis', 'levitra', 'casino', 'cassino', 'slot gacor', 'slot online',
  'judi online', 'togel', 'poker online', 'fortune tiger', 'tigrinho',
  'replica watches', 'payday loan', 'cheap pharmacy', 'online pharmacy',
  'buy cheap', 'porn', 'xxx', 'escort',
];

const OBFUSCATION = [
  ['eval-decode', /eval\s*\(\s*(?:window\.)?(?:atob|unescape|decodeURIComponent|String\.fromCharCode)\s*\(/i],
  ['packer', /eval\s*\(\s*function\s*\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k\s*,\s*e\s*,\s*[rd]\s*\)/],
  ['charcode-array', /String\.fromCharCode\s*\(\s*(?:\d{1,3}\s*,\s*){30,}/],
  ['document-write-decode', /document\.write\s*\(\s*(?:unescape|atob|decodeURIComponent)\s*\(/i],
  ['hex-escape-blob', /(?:\\x[0-9a-fA-F]{2}){60,}/],
  ['long-base64', /["'`][A-Za-z0-9+/]{1000,}={0,2}["'`]/],
];

// Well-known script hosts that legitimately vary between visits or devices.
const COMMON_HOSTS = [
  'googletagmanager.com', 'google-analytics.com', 'googleadservices.com', 'googlesyndication.com',
  'doubleclick.net', 'gstatic.com', 'googleapis.com', 'google.com', 'facebook.net', 'facebook.com',
  'cloudflare.com', 'cloudflareinsights.com', 'jsdelivr.net', 'unpkg.com', 'jquery.com',
  'hotjar.com', 'clarity.ms', 'bing.com', 'tiktok.com', 'youtube.com', 'vimeo.com',
  'recaptcha.net', 'hcaptcha.com', 'wp.com', 'gravatar.com',
];

const CHALLENGE_TEXT =
  /cf-chl|challenge-platform|just a moment\.\.\.|attention required! \| cloudflare|your access to this site has been limited|sucuri website firewall|access denied|request blocked|são necessárias verificações|verify you are human/i;

export function analyzeHtml(html, pageUrl, status) {
  const scripts = [];
  for (const m of html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)) {
    const src = attr(m[1], 'src');
    scripts.push({ src: src ? resolve(src, pageUrl) : null, inline: src ? '' : m[2] });
  }

  const externalScriptHosts = new Set();
  for (const s of scripts) {
    if (s.src && /^https?:/i.test(s.src) && !sameSite(s.src, pageUrl)) externalScriptHosts.add(hostOf(s.src));
  }

  const inlineCode = scripts.map((s) => s.inline).join('\n');
  const obfuscation = new Set();
  for (const [name, re] of OBFUSCATION) if (re.test(inlineCode)) obfuscation.add(name);
  if ((inlineCode.match(/\b_0x[a-f0-9]{4,6}\b/g) || []).length >= 40) obfuscation.add('hex-identifiers');

  const jsRedirects = new Set();
  const redirectRe =
    /(?:\blocation(?:\s*\.\s*href)?\s*=\s*|\blocation\s*\.\s*(?:replace|assign)\s*\(\s*)["'`]((?:https?:)?\/\/[^"'`\s]+)["'`]/g;
  for (const m of inlineCode.matchAll(redirectRe)) {
    const target = resolve(m[1], pageUrl);
    if (target && !sameSite(target, pageUrl)) jsRedirects.add(target);
  }

  const metaRefresh = new Set();
  for (const m of html.matchAll(/<meta\b[^>]*>/gi)) {
    const tag = m[0];
    if (!/http-equiv\s*=\s*["']?refresh/i.test(tag)) continue;
    const content = attr(tag, 'content') || '';
    const u = content.match(/url\s*=\s*['"]?([^'";]+)/i);
    const target = u ? resolve(u[1].trim(), pageUrl) : null;
    if (target && !sameSite(target, pageUrl)) metaRefresh.add(target);
  }

  const hiddenIframes = new Set();
  for (const m of html.matchAll(/<iframe\b([^>]*)>/gi)) {
    const attrs = m[1];
    const src = attr(attrs, 'src');
    const hidden =
      /\b(?:width|height)\s*=\s*["']?0*[01](?:px)?["'\s>]/i.test(attrs + '>') ||
      /display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:[;"'\s]|$)/i.test(attrs);
    const target = src ? resolve(src, pageUrl) : null;
    if (hidden && target && /^https?:/i.test(target) && !sameSite(target, pageUrl) && !isCommonHost(hostOf(target))) {
      hiddenIframes.add(target);
    }
  }

  const text = visibleText(html);
  const words = text ? text.split(' ') : [];
  const lower = text;
  const spamTerms = new Set();
  for (const term of SPAM_TERMS) {
    const re = new RegExp(`(^|[^\\p{L}\\p{N}])${escapeRe(term)}($|[^\\p{L}\\p{N}])`, 'u');
    if (re.test(lower)) spamTerms.add(term);
  }

  const cjk = (text.match(/[\u3040-\u30ff\u3400-\u4dbf\u4e00-\u9fff]/g) || []).length;
  const letters = (text.match(/\p{L}/gu) || []).length || 1;

  const challenge =
    [401, 403, 406, 429, 503].includes(status) || (html.length < 30000 && CHALLENGE_TEXT.test(html));

  return {
    title: decodeEntities((html.match(/<title[^>]*>([\s\S]*?)<\/title>/i)?.[1] || '').replace(/\s+/g, ' ').trim()),
    wordCount: words.length,
    shingles: shingles(words),
    externalScriptHosts,
    obfuscation,
    jsRedirects,
    metaRefresh,
    hiddenIframes,
    spamTerms,
    cjkRatio: cjk / letters,
    challenge,
  };
}

export function isCommonHost(host) {
  return COMMON_HOSTS.some((h) => host === h || host.endsWith('.' + h));
}

export function jaccard(a, b) {
  if (a.size === 0 && b.size === 0) return 1;
  let inter = 0;
  const [small, big] = a.size < b.size ? [a, b] : [b, a];
  for (const x of small) if (big.has(x)) inter++;
  return inter / (a.size + b.size - inter);
}

function shingles(words, size = 3, cap = 20000) {
  const out = new Set();
  for (let i = 0; i + size <= words.length && out.size < cap; i++) out.add(words.slice(i, i + size).join(' '));
  if (words.length > 0 && words.length < size) out.add(words.join(' '));
  return out;
}

function visibleText(html) {
  const stripped = html
    .replace(/<(script|style|noscript|template|svg)\b[\s\S]*?<\/\1>/gi, ' ')
    .replace(/<!--[\s\S]*?-->/g, ' ')
    .replace(/<[^>]+>/g, ' ');
  return decodeEntities(stripped).replace(/\s+/g, ' ').trim().toLowerCase();
}

function decodeEntities(s) {
  return s
    .replace(/&nbsp;/gi, ' ')
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/&#0*39;|&apos;/gi, "'")
    .replace(/&#x([0-9a-f]+);/gi, (_, h) => safeChar(parseInt(h, 16)))
    .replace(/&#(\d+);/g, (_, d) => safeChar(parseInt(d, 10)));
}

function safeChar(code) {
  try {
    return String.fromCodePoint(code);
  } catch {
    return ' ';
  }
}

function attr(attrs, name) {
  const m = attrs.match(new RegExp(`\\b${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s>]+))`, 'i'));
  return m ? (m[1] ?? m[2] ?? m[3]) : null;
}

function resolve(href, base) {
  try {
    return new URL(href.trim(), base).href;
  } catch {
    return null;
  }
}

function escapeRe(s) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}
