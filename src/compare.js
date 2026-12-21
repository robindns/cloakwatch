import { jaccard, isCommonHost } from './analyze.js';
import { siteKey, hostOf } from './domain.js';

export const SEVERITY_ORDER = ['critical', 'high', 'medium', 'info'];

// views: [{ persona, fetch, features }], in PERSONAS order.
export function compareViews(views) {
  const findings = new Findings();
  const base = views.find((v) => v.persona.id === 'baseline');
  const control = views.find((v) => v.persona.control);

  if (!base || base.fetch.error) {
    findings.add('critical', 'unreachable', { error: base?.fetch.error || 'unknown' });
    return findings.list();
  }

  const baseTargetSite = base.fetch.externalRedirect ? siteKey(hostOf(base.fetch.externalRedirect)) : null;
  if (base.fetch.externalRedirect) {
    findings.add('medium', 'baseline-redirect-external', { target: base.fetch.externalRedirect });
  }

  const bf = base.features;
  const cf = control && !control.fetch.error && control.features ? control.features : null;
  const naturalSimilarity = bf && cf ? jaccard(bf.shingles, cf.shingles) : 1;
  const knownHosts = new Set([...(bf?.externalScriptHosts || []), ...(cf?.externalScriptHosts || [])]);

  if (bf) {
    if (bf.obfuscation.size) findings.add('medium', 'obfuscation-present', { patterns: [...bf.obfuscation] });
    if (bf.hiddenIframes.size) findings.add('medium', 'hidden-iframe-baseline', { targets: [...bf.hiddenIframes] });
    if (bf.spamTerms.size) findings.add('medium', 'spam-terms-baseline', { terms: [...bf.spamTerms] });
    if (bf.jsRedirects.size) findings.add('medium', 'js-redirect-baseline', { targets: [...bf.jsRedirects] });
  }

  for (const view of views) {
    const { persona, fetch: res, features: f } = view;
    if (persona.id === 'baseline' || persona.control) continue;
    const id = persona.id;

    if (res.error) {
      findings.add('info', 'fetch-failed', { error: res.error }, id);
      continue;
    }

    if (res.externalRedirect) {
      const targetSite = siteKey(hostOf(res.externalRedirect));
      if (targetSite !== baseTargetSite) {
        findings.add('critical', 'redirect-external', { target: res.externalRedirect }, id);
      }
      continue;
    }
    if (!f) continue;

    if (f.challenge && !bf?.challenge) {
      findings.add('info', persona.bot ? 'bot-blocked' : 'persona-blocked', { status: res.status }, id);
      continue;
    }
    if (!bf) continue;

    const newMeta = diff(f.metaRefresh, bf.metaRefresh);
    if (newMeta.length) findings.add('critical', 'meta-refresh-external', { targets: newMeta }, id);

    const newSpam = diff(f.spamTerms, bf.spamTerms);
    if (newSpam.length) findings.add('critical', 'spam-terms', { terms: newSpam }, id);

    if (f.cjkRatio > 0.2 && bf.cjkRatio < 0.05) findings.add('critical', 'foreign-script-spam', {}, id);

    const newJs = diff(f.jsRedirects, bf.jsRedirects);
    if (newJs.length) findings.add('high', 'js-redirect-external', { targets: newJs }, id);

    const newHosts = diff(f.externalScriptHosts, knownHosts).filter((h) => !isCommonHost(h));
    if (newHosts.length) findings.add('high', 'new-script-host', { hosts: newHosts }, id);

    const newIframes = diff(f.hiddenIframes, bf.hiddenIframes);
    if (newIframes.length) findings.add('high', 'hidden-iframe', { targets: newIframes }, id);

    const newObf = diff(f.obfuscation, bf.obfuscation);
    if (newObf.length) findings.add('high', 'obfuscation-only', { patterns: newObf }, id);

    if (f.wordCount >= 40 && bf.wordCount >= 40) {
      const similarity = jaccard(f.shingles, bf.shingles);
      view.similarity = similarity;
      if (similarity < 0.5 && similarity < naturalSimilarity - 0.3) {
        findings.add('high', 'content-differs', { similarity: Math.round(similarity * 100) }, id);
      }
    } else if (Math.abs(f.wordCount - bf.wordCount) > 200) {
      findings.add('high', 'content-differs', { similarity: 0 }, id);
    }

    const baseClass = Math.floor(base.fetch.status / 100);
    const viewClass = Math.floor(res.status / 100);
    if (baseClass !== viewClass) findings.add('medium', 'status-differs', { status: res.status }, id);
  }

  return findings.list();
}

export function verdictOf(findings) {
  const has = (s) => findings.some((f) => f.severity === s);
  if (findings.some((f) => f.code === 'unreachable')) return 'error';
  if (has('critical')) return 'compromised';
  if (has('high')) return 'suspicious';
  if (has('medium')) return 'warning';
  return 'clean';
}

function diff(a, b) {
  return [...a].filter((x) => !b.has(x));
}

// Merges the same finding seen by several personas into one entry.
class Findings {
  constructor() {
    this.map = new Map();
  }
  add(severity, code, data = {}, persona = null) {
    const key = code + '|' + JSON.stringify(data);
    let entry = this.map.get(key);
    if (!entry) {
      entry = { severity, code, data, personas: [] };
      this.map.set(key, entry);
    }
    if (persona && !entry.personas.includes(persona)) entry.personas.push(persona);
  }
  list() {
    return [...this.map.values()].sort(
      (a, b) => SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity),
    );
  }
}
