import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { scan } from '../src/index.js';
import { siteKey, sameSite } from '../src/domain.js';
import { analyzeHtml } from '../src/analyze.js';

// A fake site that behaves like real infections, one path per scenario.
const ARTICLE = `Somos uma padaria artesanal em Campinas desde 1998. Fazemos pães de fermentação natural,
bolos caseiros e salgados para festas. Nosso horário de atendimento é de segunda a sábado, das sete da
manhã às oito da noite. Encomendas para eventos podem ser feitas pelo telefone ou pelo formulário de
contato. Trabalhamos com farinha orgânica, manteiga de verdade e muito carinho em cada receita que sai
do nosso forno todos os dias para a sua mesa.`;

function page(body, extraHead = '') {
  return `<!doctype html><html><head><title>Padaria Bom Pão</title>${extraHead}
<script src="https://www.googletagmanager.com/gtag/js?id=G-TEST"></script></head>
<body><h1>Padaria Bom Pão</h1><p>${body}</p></body></html>`;
}

let server;
let base;

before(async () => {
  server = http.createServer((req, res) => {
    const ua = req.headers['user-agent'] || '';
    const ref = req.headers.referer || '';
    const mobile = /Mobile|Android/.test(ua);
    const bot = /Googlebot|AdsBot/.test(ua);
    const url = new URL(req.url, 'http://x');
    const send = (status, html, headers = {}) => {
      res.writeHead(status, { 'content-type': 'text/html; charset=utf-8', ...headers });
      res.end(html);
    };
    const port = server.address().port;

    switch (url.pathname) {
      case '/clean':
        return send(200, page(ARTICLE));
      case '/dynamic':
        return send(200, page(ARTICLE + ' Pedido número ' + Math.random().toString(36).slice(2)));
      case '/mobile-redirect':
        // Classic: only mobile visitors coming from Google, never the owner.
        if (mobile && !bot && ref.includes('google')) {
          return send(302, '', { location: `http://127.0.0.1:${port}/landing?ref=spam` });
        }
        return send(200, page(ARTICLE));
      case '/japanese':
        if (bot) return send(200, page('激安 ブランド コピー 通販 激安 ブランド 財布 コピー 時計 スーパーコピー 激安 通販 ' .repeat(20) + ' casino'));
        return send(200, page(ARTICLE));
      case '/ad-inject':
        if (url.searchParams.has('gclid')) {
          const evil = `<script src="https://cdn-stats-analytics.example.net/s.js"></script>
<script>eval(atob('d2luZG93LmxvY2F0aW9uPSJodHRwczovL2V2aWwuZXhhbXBsZSI='))</script>`;
          return send(200, page(ARTICLE, evil));
        }
        return send(200, page(ARTICLE));
      case '/meta-refresh':
        if (mobile && !bot) return send(200, page(ARTICLE, '<meta http-equiv="refresh" content="0;url=https://spam.example.org/">'));
        return send(200, page(ARTICLE));
      case '/firewall':
        // Like Cloudflare/Wordfence: fake Googlebot from a non-Google IP is blocked.
        if (bot) return send(403, '<html><title>Just a moment...</title><body>cf-chl</body></html>');
        return send(200, page(ARTICLE));
      case '/moved':
        return send(301, '', { location: `http://127.0.0.1:${port}/clean` });
      case '/temp-elsewhere':
        return send(302, '', { location: `http://127.0.0.1:${port}/clean` });
      default:
        return send(404, page('não encontrado'));
    }
  });
  await new Promise((r) => server.listen(0, r));
  base = `http://localhost:${server.address().port}`;
});

after(() => server.close());

const opts = { delayMs: 0, timeoutMs: 5000 };
const codes = (r) => r.findings.map((f) => f.code);

test('clean site is clean', async () => {
  const r = await scan(base + '/clean', opts);
  assert.equal(r.verdict, 'clean', JSON.stringify(r.findings));
});

test('natural variation is not cloaking', async () => {
  const r = await scan(base + '/dynamic', opts);
  assert.equal(r.verdict, 'clean', JSON.stringify(r.findings));
});

test('mobile + Google referrer redirect is caught', async () => {
  const r = await scan(base + '/mobile-redirect', opts);
  assert.equal(r.verdict, 'compromised');
  const f = r.findings.find((x) => x.code === 'redirect-external');
  assert.ok(f);
  assert.deepEqual(f.personas.sort(), ['ad-click', 'mobile-google']);
  assert.match(f.data.target, /127\.0\.0\.1/);
});

test('Japanese keyword hack shown only to Google is caught', async () => {
  const r = await scan(base + '/japanese', opts);
  assert.equal(r.verdict, 'compromised');
  assert.ok(codes(r).includes('foreign-script-spam'));
  assert.ok(codes(r).includes('spam-terms'));
  const f = r.findings.find((x) => x.code === 'foreign-script-spam');
  assert.deepEqual(f.personas.sort(), ['adsbot', 'googlebot']);
});

test('script injected only on ad clicks is caught', async () => {
  const r = await scan(base + '/ad-inject', opts);
  assert.equal(r.verdict, 'suspicious');
  assert.ok(codes(r).includes('new-script-host'));
  assert.ok(codes(r).includes('obfuscation-only'));
  for (const f of r.findings.filter((x) => x.severity === 'high')) assert.deepEqual(f.personas, ['ad-click']);
});

test('meta refresh for mobile only is caught', async () => {
  const r = await scan(base + '/meta-refresh', opts);
  assert.equal(r.verdict, 'compromised');
  assert.ok(codes(r).includes('meta-refresh-external'));
});

test('firewall blocking fake Googlebot is not a false alarm', async () => {
  const r = await scan(base + '/firewall', opts);
  assert.equal(r.verdict, 'clean', JSON.stringify(r.findings));
  assert.ok(codes(r).includes('bot-blocked'));
});

test('site that moved domains is followed and the destination scanned', async () => {
  const r = await scan(base + '/moved', opts);
  assert.equal(r.verdict, 'clean', JSON.stringify(r.findings));
  assert.match(r.url, /127\.0\.0\.1/);
  assert.equal(r.movedFrom, base + '/moved');
  assert.ok(codes(r).includes('site-moved'));
});

test('temporary redirect of everyone elsewhere is a warning, not cloaking', async () => {
  const r = await scan(base + '/temp-elsewhere', opts);
  assert.equal(r.verdict, 'warning', JSON.stringify(r.findings));
  assert.deepEqual(codes(r), ['baseline-redirect-external']);
});

test('Tag Manager noscript iframe is not flagged', () => {
  const html = '<noscript><iframe src="https://www.googletagmanager.com/ns.html?id=GTM-X" height="0" width="0" style="display:none"></iframe></noscript>';
  assert.equal(analyzeHtml(html, 'https://s.com/', 200).hiddenIframes.size, 0);
});

test('unreachable site reports an error', async () => {
  const r = await scan('http://127.0.0.1:1/', { ...opts, timeoutMs: 2000 });
  assert.equal(r.verdict, 'error');
});

test('Safe Browsing match is critical', async () => {
  const fakeFetch = async (url, init) => {
    if (String(url).startsWith('https://safebrowsing.googleapis.com/')) {
      const body = JSON.parse(init.body);
      return Response.json({
        matches: [{ threatType: 'MALWARE', threat: { url: body.threatInfo.threatEntries[0].url } }],
      });
    }
    return fetch(url, init);
  };
  const r = await scan(base + '/clean', { ...opts, safeBrowsingKey: 'test', fetchImpl: fakeFetch });
  assert.equal(r.verdict, 'compromised');
  assert.equal(r.findings[0].code, 'safebrowsing');
});

test('siteKey handles Brazilian and UK suffixes', () => {
  assert.equal(siteKey('www.padaria.com.br'), 'padaria.com.br');
  assert.equal(siteKey('loja.padaria.com.br'), 'padaria.com.br');
  assert.equal(siteKey('shop.example.co.uk'), 'example.co.uk');
  assert.equal(siteKey('a.b.example.com'), 'example.com');
  assert.ok(sameSite('https://www.x.com.br/a', 'http://x.com.br/b'));
  assert.ok(!sameSite('https://x.com.br', 'https://y.com.br'));
});

test('analyzer detects obfuscation patterns', () => {
  const html = `<script>eval(function(p,a,c,k,e,d){return p})</script>
<script>document.write(unescape('%3Cscript%3E'))</script>
<iframe src="https://evil.example/x" width="0" height="0"></iframe>`;
  const f = analyzeHtml(html, 'https://site.com/', 200);
  assert.ok(f.obfuscation.has('packer'));
  assert.ok(f.obfuscation.has('document-write-decode'));
  assert.ok(f.hiddenIframes.has('https://evil.example/x'));
});

test('analyzer ignores spam words inside other words', () => {
  const f = analyzeHtml('<p>Ligue (11) 9xxxx-xxxx ou visite nosso cassinoteca</p>', 'https://s.com/', 200);
  assert.equal(f.spamTerms.size, 0);
});
