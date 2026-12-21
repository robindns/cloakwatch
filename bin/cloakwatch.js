#!/usr/bin/env node
import { readFile } from 'node:fs/promises';
import { scan, renderText, detectLang, VERSION } from '../src/index.js';

const EXIT = { clean: 0, warning: 0, suspicious: 1, compromised: 2, error: 3 };

const HELP = `cloakwatch ${VERSION}
Detects cloaking: pages that show one thing to you and another to Google,
mobile visitors or ad clicks (the usual reason Google Ads flags a hacked site).

Usage:
  cloakwatch <url> [more urls...] [options]
  cloakwatch --file sites.txt

Options:
  --json                     Print the full report as JSON
  --lang pt|en               Output language (default: from $LANG)
  --safe-browsing-key KEY    Also check Google Safe Browsing (or set GOOGLE_SAFE_BROWSING_KEY)
  --file PATH                Read URLs from a file, one per line
  --timeout MS               Per-request timeout (default 15000)
  -h, --help                 Show this help

Exit codes: 0 clean or warnings, 1 suspicious, 2 likely compromised, 3 could not scan.`;

async function main(argv) {
  const urls = [];
  const opts = { json: false, lang: undefined, key: process.env.GOOGLE_SAFE_BROWSING_KEY, timeout: 15000 };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '-h' || a === '--help') return console.log(HELP), 0;
    else if (a === '-v' || a === '--version') return console.log(VERSION), 0;
    else if (a === '--json') opts.json = true;
    else if (a === '--lang') opts.lang = argv[++i];
    else if (a === '--safe-browsing-key') opts.key = argv[++i];
    else if (a === '--timeout') opts.timeout = Number(argv[++i]);
    else if (a === '--file') {
      const content = await readFile(argv[++i], 'utf8');
      urls.push(...content.split(/\r?\n/).map((l) => l.trim()).filter((l) => l && !l.startsWith('#')));
    } else if (a.startsWith('-')) {
      console.error(`Unknown option: ${a}\n\n${HELP}`);
      return 3;
    } else urls.push(a);
  }
  if (!urls.length) {
    console.error(HELP);
    return 3;
  }

  const lang = detectLang(opts.lang);
  const reports = [];
  let worst = 0;
  for (const url of urls) {
    let report;
    try {
      report = await scan(url, { safeBrowsingKey: opts.key, timeoutMs: opts.timeout });
    } catch (err) {
      console.error(`${url}: ${err.message}`);
      worst = Math.max(worst, 3);
      continue;
    }
    reports.push(report);
    worst = Math.max(worst, EXIT[report.verdict]);
    if (!opts.json) {
      console.log(renderText(report, { lang, color: process.stdout.isTTY }));
      console.log('');
    }
  }
  if (opts.json) console.log(JSON.stringify(reports.length === 1 ? reports[0] : reports, null, 2));
  return worst;
}

main(process.argv.slice(2)).then(
  (code) => process.exit(code),
  (err) => {
    console.error(err);
    process.exit(3);
  },
);
