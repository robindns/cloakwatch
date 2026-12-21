export const PERSONA_LABELS = {
  en: {
    baseline: 'desktop visitor',
    'mobile-google': 'mobile visitor from Google',
    'ad-click': 'Google Ads click (mobile)',
    social: 'mobile visitor from Facebook',
    googlebot: 'Googlebot',
    adsbot: 'AdsBot (Google Ads robot)',
  },
  pt: {
    baseline: 'visitante no computador',
    'mobile-google': 'celular vindo do Google',
    'ad-click': 'clique no Google Ads (celular)',
    social: 'celular vindo do Facebook',
    googlebot: 'Googlebot',
    adsbot: 'AdsBot (robô do Google Ads)',
  },
};

export const VERDICTS = {
  en: {
    clean: 'No sign of cloaking',
    warning: 'Worth a look',
    suspicious: 'Suspicious',
    compromised: 'Likely compromised',
    error: 'Could not scan',
  },
  pt: {
    clean: 'Nenhum sinal de cloaking',
    warning: 'Pontos de atenção',
    suspicious: 'Suspeito',
    compromised: 'Provavelmente invadido',
    error: 'Não foi possível verificar',
  },
};

export const SEVERITY_LABELS = {
  en: { critical: 'CRITICAL', high: 'HIGH', medium: 'MEDIUM', info: 'INFO' },
  pt: { critical: 'CRÍTICO', high: 'ALTO', medium: 'MÉDIO', info: 'INFO' },
};

const T = {
  en: {
    unreachable: 'Could not reach the site ({error}).',
    'redirect-external':
      'Redirects to another domain ({target}) only for: {personas}. This is the classic pattern of a hacked site.',
    'baseline-redirect-external':
      'Every visitor is redirected to {target}. Check that this is intentional.',
    'meta-refresh-external': 'Meta refresh to {targets} only for: {personas}.',
    'js-redirect-external': 'A script redirects to {targets} only for: {personas}.',
    'js-redirect-baseline': 'A script on the page redirects to another domain for everyone ({targets}).',
    'spam-terms': 'Spam terms ({terms}) appear only for: {personas}.',
    'spam-terms-baseline':
      'Typical spam terms are on the page for everyone ({terms}). If the site is not about that, investigate.',
    'foreign-script-spam':
      'Japanese/Chinese text appears only for: {personas} (the "Japanese keyword hack").',
    'new-script-host':
      'Scripts from domains the normal visitor never gets ({hosts}) load only for: {personas}.',
    'hidden-iframe': 'Hidden iframe ({targets}) only for: {personas}.',
    'hidden-iframe-baseline': 'Hidden iframe pointing to another domain for everyone ({targets}).',
    'obfuscation-only': 'Obfuscated code ({patterns}) only for: {personas}.',
    'obfuscation-present':
      'Obfuscated code on the page for everyone ({patterns}). Some plugins do this legitimately, but it is common in injections.',
    'content-differs':
      'Content is very different from what the normal visitor sees ({similarity}% similar) for: {personas}.',
    'status-differs': 'Different HTTP status ({status}) for: {personas}.',
    'bot-blocked':
      'The site blocked our fake {personas} (HTTP {status}). Normal behind a firewall or Cloudflare, which check that the IP really belongs to Google. Those views could not be compared.',
    'persona-blocked': 'The site blocked the view as {personas} (HTTP {status}).',
    'fetch-failed': 'Could not load the view as {personas} ({error}).',
    safebrowsing: 'Google Safe Browsing flags {url} as {threat}.',
    'safebrowsing-error': 'Safe Browsing check failed ({error}).',
    'site-moved':
      '{from} permanently redirects everyone, Google included, to {to}, so {to} was scanned. If you did not move domains, that redirect itself is the problem.',
  },
  pt: {
    unreachable: 'Não foi possível acessar o site ({error}).',
    'redirect-external':
      'Redireciona para outro domínio ({target}) só para: {personas}. É o padrão clássico de site invadido.',
    'baseline-redirect-external':
      'Todos os visitantes são redirecionados para {target}. Confirme se é intencional.',
    'meta-refresh-external': 'Meta refresh para {targets} só para: {personas}.',
    'js-redirect-external': 'Um script redireciona para {targets} só para: {personas}.',
    'js-redirect-baseline': 'Um script da página redireciona todos para outro domínio ({targets}).',
    'spam-terms': 'Termos de spam ({terms}) aparecem só para: {personas}.',
    'spam-terms-baseline':
      'Termos típicos de spam aparecem para todos ({terms}). Se o site não for sobre isso, investigue.',
    'foreign-script-spam':
      'Texto em japonês/chinês aparece só para: {personas} (o "Japanese keyword hack").',
    'new-script-host':
      'Scripts de domínios que o visitante normal nunca recebe ({hosts}) carregam só para: {personas}.',
    'hidden-iframe': 'Iframe escondido ({targets}) só para: {personas}.',
    'hidden-iframe-baseline': 'Iframe escondido apontando para outro domínio, para todos ({targets}).',
    'obfuscation-only': 'Código ofuscado ({patterns}) só para: {personas}.',
    'obfuscation-present':
      'Código ofuscado na página para todos ({patterns}). Alguns plugins fazem isso de forma legítima, mas é comum em injeções.',
    'content-differs':
      'O conteúdo é muito diferente do que o visitante normal vê ({similarity}% parecido) para: {personas}.',
    'status-differs': 'Resposta HTTP diferente ({status}) para: {personas}.',
    'bot-blocked':
      'O site bloqueou o nosso falso {personas} (HTTP {status}). É normal com firewall ou Cloudflare, que conferem se o IP é mesmo do Google. Essas visões não puderam ser comparadas.',
    'persona-blocked': 'O site bloqueou a visão como {personas} (HTTP {status}).',
    'fetch-failed': 'Não foi possível carregar a visão como {personas} ({error}).',
    safebrowsing: 'O Google Safe Browsing marca {url} como {threat}.',
    'safebrowsing-error': 'A consulta ao Safe Browsing falhou ({error}).',
    'site-moved':
      '{from} redireciona todos, inclusive o Google, de forma permanente para {to}, então {to} foi analisado. Se você não mudou de domínio, esse redirecionamento é o problema.',
  },
};

export function detectLang(explicit) {
  const raw = explicit || globalThis.process?.env?.CLOAKWATCH_LANG || globalThis.process?.env?.LANG || '';
  return /^pt/i.test(raw) ? 'pt' : 'en';
}

export function describe(finding, lang = 'en') {
  const dict = T[lang] || T.en;
  const labels = PERSONA_LABELS[lang] || PERSONA_LABELS.en;
  const values = { ...finding.data, personas: finding.personas.map((p) => labels[p] || p).join(', ') };
  return (dict[finding.code] || finding.code).replace(/\{(\w+)\}/g, (_, k) => {
    const v = values[k];
    return Array.isArray(v) ? v.join(', ') : String(v ?? '');
  });
}
