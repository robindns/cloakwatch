// Each persona is one way a real visitor (or Google robot) reaches the page.
// Cloaking malware shows the real site to some of them and spam or a
// redirect to others, so we visit as all of them and compare.

const CHROME_DESKTOP =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
const CHROME_ANDROID =
  'Mozilla/5.0 (Linux; Android 14; SM-S918B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36';
const GOOGLEBOT =
  'Mozilla/5.0 (Linux; Android 6.0.1; Nexus 5X Build/MMB29P) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)';
const ADSBOT =
  'Mozilla/5.0 (Linux; Android 6.0.1; Nexus 5X Build/MMB29P) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36 (compatible; AdsBot-Google-Mobile; +http://www.google.com/mobile/adsbot.html)';

export const PERSONAS = [
  // What the site owner usually sees.
  { id: 'baseline', ua: CHROME_DESKTOP },
  // Same visit again: tells natural variation (nonces, dates, rotating
  // banners) apart from real cloaking.
  { id: 'control', ua: CHROME_DESKTOP, control: true },
  { id: 'mobile-google', ua: CHROME_ANDROID, referer: 'https://www.google.com/' },
  {
    id: 'ad-click',
    ua: CHROME_ANDROID,
    referer: 'https://www.google.com/',
    adClick: true,
  },
  { id: 'social', ua: CHROME_ANDROID, referer: 'https://l.facebook.com/' },
  { id: 'googlebot', ua: GOOGLEBOT, bot: true },
  { id: 'adsbot', ua: ADSBOT, bot: true },
];

export function randomGclid() {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
  let id = 'Cj0KCQiA';
  const bytes = crypto.getRandomValues(new Uint8Array(40));
  for (const b of bytes) id += alphabet[b % alphabet.length];
  return id + '_BwE';
}

export function personaRequest(persona, url, gclid) {
  const target = new URL(url);
  if (persona.adClick) {
    target.searchParams.set('gclid', gclid);
    target.searchParams.set('utm_source', 'google');
    target.searchParams.set('utm_medium', 'cpc');
  }
  const headers = {
    'user-agent': persona.ua,
    accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
    'accept-language': 'pt-BR,pt;q=0.9,en-US;q=0.8,en;q=0.7',
  };
  if (persona.referer) headers.referer = persona.referer;
  return { url: target.href, headers };
}
