// Regenerates docs/demo-*.png: node docs/make-demo.mjs pt|en, then screenshot the HTML at 1200x675 (2x).
// Runs the real cloakwatch engine against a simulated infected site
// (reserved .example domains, so no real site is named) and writes an
// HTML "terminal window" with the output.
import { writeFileSync } from 'node:fs';
import { scan } from '../src/index.js';
import { renderText } from '../src/format.js';

const LANG = process.argv[2] || 'pt';
const SITE = LANG === 'pt' ? 'https://padaria-bompao.example/' : 'https://joes-bakery.example/';
const ARTICLE = `Somos uma padaria artesanal em Campinas desde 1998. Fazemos pães de fermentação natural,
bolos caseiros e salgados para festas. Atendemos de segunda a sábado, das sete da manhã às oito da noite.
Encomendas para eventos podem ser feitas pelo telefone ou pelo formulário de contato. Trabalhamos com
farinha orgânica, manteiga de verdade e muito carinho em cada receita que sai do nosso forno todos os dias.`;
const page = (body) =>
  `<!doctype html><html><head><title>Padaria Bom Pão</title></head><body><h1>Padaria Bom Pão</h1><p>${body}</p></body></html>`;
const SPAM = page('激安 ブランド コピー 通販 財布 時計 スーパーコピー 激安 通販 '.repeat(25) + ' casino');

async function fakeFetch(url, init) {
  const h = init.headers;
  const ua = h['user-agent'];
  const ref = h.referer || '';
  const bot = /Googlebot|AdsBot/.test(ua);
  const mobile = /Android|Mobile/.test(ua);
  if (mobile && !bot && ref.includes('google')) {
    return new Response(null, { status: 302, headers: { location: LANG === 'pt' ? 'https://remedio-barato.example/oferta' : 'https://cheap-pills.example/offer' } });
  }
  const html = bot ? SPAM : page(ARTICLE);
  return new Response(html, { status: 200, headers: { 'content-type': 'text/html; charset=utf-8' } });
}

const report = await scan(SITE, { fetchImpl: fakeFetch, delayMs: 0 });
const text = renderText(report, { lang: LANG, color: false })
  .split('\n')
  .filter((l) => !l.startsWith('Dica:') && !l.startsWith('Tip:'))
  .join('\n')
  .trimEnd();
console.log(text);

const esc = (s) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
const body = esc(text)
  .split('\n')
  .map((line) => {
    if (line.startsWith('cloakwatch')) return line.replace('cloakwatch', '<b class="w">cloakwatch</b>').replace(/(v0\.\d\.\d)/, '<span class="d">$1</span>');
    if (/Provavelmente invadido|Likely compromised/.test(line)) return `<b class="r big">${line}</b>`;
    if (/^(Visões testadas|Achados|Views tested|Findings):/.test(line)) return `<span class="h">${line}</span>`;
    if (line.includes('→')) return `<span class="r">${line}</span>`;
    if (/\d+% (igual|same)/.test(line)) {
      const pct = Number(line.match(/(\d+)% (igual|same)/)[1]);
      return pct < 50 ? `<span class="r">${line}</span>` : `<span class="g">${line}</span>`;
    }
    if (/CRÍTICO|CRITICAL/.test(line)) return line.replace(/CRÍTICO|CRITICAL/, (m) => `<b class="r">${m}</b>`);
    if (/^\s+(visitante no computador|desktop visitor)/.test(line)) return `<span class="g">${line}</span>`;
    return line;
  })
  .join('\n');

const html = `<!doctype html><html><head><meta charset="utf-8"><style>
html,body{margin:0;background:#0b1220}
body{width:1200px;height:675px;display:flex;align-items:center;justify-content:center;font-family:-apple-system,BlinkMacSystemFont,sans-serif;background:radial-gradient(circle at 20% 10%,#1e293b,#0b1220 70%)}
.win{width:1120px;border-radius:14px;background:#0f172a;box-shadow:0 30px 80px rgba(0,0,0,.6),0 0 0 1px #1f2a44;overflow:hidden}
.bar{height:38px;background:#172036;display:flex;align-items:center;padding:0 16px;gap:8px;color:#8a97b3;font-size:13px}
.dot{width:12px;height:12px;border-radius:50%}
.t{flex:1;text-align:center;margin-right:52px}
pre{margin:0;padding:22px 28px 26px;font:15.5px/1.62 "SF Mono",Menlo,Monaco,monospace;color:#cbd5e1;white-space:pre-wrap}
.p{color:#7dd3fc}.w{color:#fff}.d{color:#64748b}.h{color:#94a3b8}.r{color:#f87171}.g{color:#86efac}.big{font-size:17px}
</style></head><body><div class="win"><div class="bar"><span class="dot" style="background:#ff5f57"></span><span class="dot" style="background:#febc2e"></span><span class="dot" style="background:#28c840"></span><span class="t">Terminal</span></div>
<pre><span class="p">$</span> npx github:robindns/cloakwatch ${SITE.replace(/\/$/, '')}${LANG === 'pt' ? ' --lang pt' : ''}

${body}</pre></div></body></html>`;
writeFileSync(new URL(`./print-${LANG}.html`, import.meta.url), html);
console.log('\nverdict:', report.verdict);
