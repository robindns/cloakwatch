// Two URLs belong to the same site when they share the registrable domain
// (www.example.com.br and loja.example.com.br are the same site).
// A small list of two-level public suffixes covers the common cases without
// shipping the whole Public Suffix List.

const TWO_LEVEL_SUFFIXES = new Set([
  'com.br', 'net.br', 'org.br', 'gov.br', 'edu.br', 'art.br', 'blog.br', 'eco.br',
  'ind.br', 'inf.br', 'adv.br', 'arq.br', 'eng.br', 'med.br', 'tur.br', 'tv.br',
  'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'com.au', 'net.au', 'org.au', 'co.nz',
  'co.jp', 'ne.jp', 'com.mx', 'com.ar', 'com.co', 'co.za', 'com.pt', 'com.tr',
  'co.in', 'co.id', 'com.sg', 'com.my', 'com.ph', 'com.cn', 'com.hk', 'com.tw',
  'co.kr', 'com.pe', 'com.uy', 'com.py', 'com.bo', 'com.ec', 'com.ve', 'co.il',
]);

export function siteKey(hostname) {
  const host = String(hostname).toLowerCase().replace(/\.$/, '');
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(':')) return host;
  const parts = host.split('.');
  if (parts.length <= 2) return host;
  const lastTwo = parts.slice(-2).join('.');
  return TWO_LEVEL_SUFFIXES.has(lastTwo) ? parts.slice(-3).join('.') : lastTwo;
}

export function sameSite(a, b) {
  try {
    return siteKey(new URL(a).hostname) === siteKey(new URL(b).hostname);
  } catch {
    return false;
  }
}

export function hostOf(url) {
  try {
    return new URL(url).hostname.toLowerCase();
  } catch {
    return String(url);
  }
}
