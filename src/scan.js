import { PERSONAS, personaRequest, randomGclid } from './personas.js';
import { fetchChain } from './fetch-chain.js';
import { analyzeHtml } from './analyze.js';
import { compareViews, verdictOf } from './compare.js';
import { checkSafeBrowsing } from './safebrowsing.js';
import { siteKey, hostOf } from './domain.js';

export const VERSION = '0.1.0';

export function normalizeUrl(input) {
  const raw = String(input).trim();
  const withScheme = /^https?:\/\//i.test(raw) ? raw : 'https://' + raw;
  const url = new URL(withScheme);
  if (!/^https?:$/.test(url.protocol)) throw new Error('Only http and https URLs are supported');
  return url.href;
}

/**
 * Visits the URL as several kinds of visitor and robot and reports whether
 * some of them get different content (cloaking), redirects or injected code.
 */
export async function scan(input, options = {}) {
  const { safeBrowsingKey, fetchImpl, timeoutMs = 15000, personas = PERSONAS, delayMs = 250 } = options;
  const url = normalizeUrl(input);
  const gclid = randomGclid();
  const views = [];

  for (const persona of personas) {
    const req = personaRequest(persona, url, gclid);
    const fetched = await fetchChain(req.url, { headers: req.headers, timeoutMs, fetchImpl });
    const features = fetched.html ? analyzeHtml(fetched.html, fetched.finalUrl, fetched.status) : null;
    views.push({ persona, fetch: fetched, features });
    if (delayMs) await new Promise((r) => setTimeout(r, delayMs));
  }

  // A site that moved: everyone, robots included, gets the same permanent
  // redirect to one other domain. Scan the destination instead (once).
  const targets = views.map((v) => v.fetch.externalRedirect);
  const permanent = views.every((v) => v.fetch.chain.some((h) => h.status === 301 || h.status === 308));
  if (!options.followedFrom && permanent && targets.every(Boolean)) {
    const sites = new Set(targets.map((t) => siteKey(hostOf(t))));
    if (sites.size === 1) {
      const destination = views.find((v) => !v.persona.control).fetch.externalRedirect;
      const report = await scan(destination, { ...options, followedFrom: url });
      report.findings.push({ severity: 'info', code: 'site-moved', data: { from: url, to: destination }, personas: [] });
      report.movedFrom = url;
      return report;
    }
  }

  const findings = compareViews(views);

  let safeBrowsing = null;
  if (safeBrowsingKey) {
    const urls = [url];
    for (const v of views) {
      if (v.fetch.externalRedirect) urls.push(v.fetch.externalRedirect);
      for (const t of v.features?.metaRefresh || []) urls.push(t);
      for (const t of v.features?.jsRedirects || []) urls.push(t);
    }
    safeBrowsing = await checkSafeBrowsing(urls, safeBrowsingKey, { fetchImpl });
    for (const m of safeBrowsing.matches) {
      findings.unshift({ severity: 'critical', code: 'safebrowsing', data: { url: m.url, threat: m.threat }, personas: [] });
    }
    if (safeBrowsing.error) {
      findings.push({ severity: 'info', code: 'safebrowsing-error', data: { error: safeBrowsing.error }, personas: [] });
    }
  }

  return {
    tool: 'cloakwatch',
    version: VERSION,
    url,
    scannedAt: new Date().toISOString(),
    verdict: verdictOf(findings),
    findings,
    views: views
      .filter((v) => !v.persona.control)
      .map((v) => ({
        persona: v.persona.id,
        status: v.fetch.status,
        error: v.fetch.error,
        finalUrl: v.fetch.finalUrl,
        externalRedirect: v.fetch.externalRedirect,
        chain: v.fetch.chain,
        title: v.features?.title ?? null,
        blocked: v.features?.challenge ?? false,
        similarity: v.similarity == null ? null : Math.round(v.similarity * 100),
      })),
    safeBrowsing: safeBrowsing ? { checked: true, error: safeBrowsing.error } : { checked: false },
  };
}
