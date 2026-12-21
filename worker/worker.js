// Cloudflare Worker: checks your sites on a schedule and alerts a webhook
// (Slack, Discord, Google Chat, n8n, Zapier...) when something changes.
//
// Environment (wrangler.toml [vars] or secrets):
//   SITES              URLs separated by spaces, commas or new lines
//   WEBHOOK_URL        secret: where alerts are POSTed (JSON with text/content)
//   ACCESS_TOKEN       secret: enables GET /check?url=... with "Authorization: Bearer <token>"
//   SAFE_BROWSING_KEY  secret, optional: Google Safe Browsing key
//   LANG               "pt" or "en" (default "en")
//   BATCH_SIZE         sites per run (default 6, keeps the free plan's 50 subrequests per run)
//   STATE              optional KV binding: alerts only when a verdict changes

import { scan, renderText } from '../src/index.js';

export default {
  async scheduled(controller, env, ctx) {
    ctx.waitUntil(runBatch(env, controller.scheduledTime));
  },

  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname !== '/check') return new Response('cloakwatch\n', { status: 200 });
    const auth = request.headers.get('authorization') || '';
    if (!env.ACCESS_TOKEN || auth !== `Bearer ${env.ACCESS_TOKEN}`) {
      return new Response('unauthorized\n', { status: 401 });
    }
    const target = url.searchParams.get('url');
    if (!target) return new Response('missing ?url=\n', { status: 400 });
    const report = await scan(target, { safeBrowsingKey: env.SAFE_BROWSING_KEY, delayMs: 100 });
    if (url.searchParams.get('format') === 'text') {
      return new Response(renderText(report, { lang: env.LANG || 'en' }) + '\n', {
        headers: { 'content-type': 'text/plain; charset=utf-8' },
      });
    }
    return Response.json(report);
  },
};

async function runBatch(env, time) {
  const sites = String(env.SITES || '')
    .split(/[\s,]+/)
    .filter(Boolean);
  if (!sites.length) return;
  const size = Math.max(1, Number(env.BATCH_SIZE) || 6);
  const batches = Math.ceil(sites.length / size);
  const index = Math.floor(time / 3_600_000) % batches;
  const batch = sites.slice(index * size, index * size + size);

  for (const site of batch) {
    let report;
    try {
      report = await scan(site, { safeBrowsingKey: env.SAFE_BROWSING_KEY, delayMs: 100 });
    } catch (err) {
      console.log(`cloakwatch: ${site}: ${err.message}`);
      continue;
    }
    const previous = env.STATE ? await env.STATE.get(site) : null;
    const bad = report.verdict === 'compromised' || report.verdict === 'suspicious';
    const changed = env.STATE ? previous !== report.verdict : bad;
    if (env.STATE) await env.STATE.put(site, report.verdict);
    if (changed && (bad || previous)) await alert(env, report);
  }
}

async function alert(env, report) {
  if (!env.WEBHOOK_URL) return;
  const text = renderText(report, { lang: env.LANG || 'en' });
  await fetch(env.WEBHOOK_URL, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ text, content: text.slice(0, 1900), report }),
  });
}
