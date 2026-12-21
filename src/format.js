import { describe, PERSONA_LABELS, VERDICTS, SEVERITY_LABELS } from './messages.js';
import { hostOf } from './domain.js';

const ICON = { clean: '✅', warning: '🟡', suspicious: '🟠', compromised: '🔴', error: '⚠️' };
const SEV_ICON = { critical: '🔴', high: '🟠', medium: '🟡', info: 'ℹ️ ' };

export function renderText(report, { lang = 'en', color = false } = {}) {
  const c = color ? COLORS : NO_COLORS;
  const labels = PERSONA_LABELS[lang] || PERSONA_LABELS.en;
  const lines = [];
  lines.push(`${c.bold}cloakwatch${c.reset} ${c.dim}v${report.version}${c.reset}  ${report.url}`);
  lines.push(`${ICON[report.verdict]} ${c.bold}${VERDICTS[lang][report.verdict]}${c.reset}`);
  lines.push('');
  lines.push(lang === 'pt' ? 'Visões testadas:' : 'Views tested:');
  const width = Math.max(...report.views.map((v) => (labels[v.persona] || v.persona).length));
  for (const v of report.views) {
    const name = (labels[v.persona] || v.persona).padEnd(width);
    let detail;
    if (v.error) detail = `${c.red}${v.error}${c.reset}`;
    else if (v.externalRedirect) detail = `${c.red}${v.status} → ${hostOf(v.externalRedirect)}${c.reset}`;
    else if (v.blocked) detail = `${c.dim}${v.status} ${lang === 'pt' ? 'bloqueado' : 'blocked'}${c.reset}`;
    else {
      const sim = v.similarity == null ? '' : `  ${v.similarity}% ${lang === 'pt' ? 'igual ao visitante normal' : 'same as normal visitor'}`;
      detail = `${v.status}${sim}`;
    }
    lines.push(`  ${name}  ${detail}`);
  }
  const visible = report.findings;
  lines.push('');
  if (!visible.length) {
    lines.push(lang === 'pt' ? 'Nenhum achado.' : 'No findings.');
  } else {
    lines.push(lang === 'pt' ? 'Achados:' : 'Findings:');
    for (const f of visible) {
      lines.push(`  ${SEV_ICON[f.severity]} ${c.bold}${SEVERITY_LABELS[lang][f.severity]}${c.reset}  ${describe(f, lang)}`);
    }
  }
  if (!report.safeBrowsing.checked) {
    lines.push('');
    lines.push(
      c.dim +
        (lang === 'pt'
          ? 'Dica: passe --safe-browsing-key para também consultar a lista de sites perigosos do Google.'
          : 'Tip: pass --safe-browsing-key to also check Google’s list of dangerous sites.') +
        c.reset,
    );
  }
  return lines.join('\n');
}

const COLORS = { bold: '\x1b[1m', dim: '\x1b[2m', red: '\x1b[31m', reset: '\x1b[0m' };
const NO_COLORS = { bold: '', dim: '', red: '', reset: '' };
