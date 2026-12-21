# cloakwatch

**Your site looks fine to you. Google sees a casino.**

`cloakwatch` detects *cloaking*: hacked pages that show the real site to the owner and spam, malware or a redirect to Google, to mobile visitors or to people who click your ads. It is the usual reason Google Ads disapproves a site for *"compromised site"* or *"malicious software"* while the owner swears nothing is wrong.

Open source, zero dependencies, runs as a CLI or as a free Cloudflare Worker that watches your sites every hour.

[Leia em português](README.pt-BR.md)

```
npx github:robindns/cloakwatch https://your-site.com
```

```
cloakwatch v0.1.0  https://your-site.com/
🔴 Likely compromised

Views tested:
  desktop visitor               200
  mobile visitor from Google    302 → cheap-pills.example
  Google Ads click (mobile)     302 → cheap-pills.example
  mobile visitor from Facebook  200  100% same as normal visitor
  Googlebot                     200  12% same as normal visitor
  AdsBot (Google Ads robot)     200  12% same as normal visitor

Findings:
  🔴 CRITICAL  Redirects to another domain (https://cheap-pills.example/) only for: mobile visitor from Google, Google Ads click (mobile). This is the classic pattern of a hacked site.
  🔴 CRITICAL  Japanese/Chinese text appears only for: Googlebot, AdsBot (Google Ads robot) (the "Japanese keyword hack").
```

## Why this exists: nothing open source does it

We looked before building it (December 2026):

- **No open-source tool simulates what Google Ads sees.** On GitHub, "cloaking detection" returns academic experiments with 0 to 4 stars and no real activity in years. Nothing sends an AdsBot visit, a `gclid` ad click or a mobile visit from Google and compares them.
- **The big open-source WordPress security tools look elsewhere.** [WPScan](https://github.com/wpscanteam/wpscan) (~9.9k ★) checks versions and known vulnerabilities; [php-malware-finder](https://github.com/jvoisin/php-malware-finder) (~1.5k ★) scans files. Neither looks at the page the way Google and your visitors get it. The largest open-source WordPress firewall we found has 40 ★ and no commits since 2023.
- **The rest runs inside the hacked server, or is closed source.** A security plugin lives on the same server as the malware. Hosting scanners check files: Hostinger's Monarx-based scanner, for example, [does not scan the database](https://www.hostinger.com/support/6197555-how-to-use-the-malware-scanner-at-hostinger/), and that is where conditional redirects usually hide.

## Why it matters: what the 2026 reports say

From Patchstack's *State of WordPress Security in 2026* report (2025 data), as covered by [wp-content.co](https://wp-content.co/patchstack-wordpress-security-report-2026-vulnerabilities-rises-hosting-defenses-struggles/), [zerotowp](https://zerotowp.com/2026-03-20-patchstack-wordpress-security-report-2026) and [smartrobbie](https://smartrobbie.com.au/wordpress-security-maintenance/):

| | |
|---|---|
| New vulnerabilities in the WordPress ecosystem in 2025 | **11,334** (+42% vs 2024) |
| Found in plugins | **91%** |
| Had no fix when made public | **~46%** |
| Median time to the first exploitation attempt | **5 hours** |
| Actively exploited vulnerabilities blocked by hosting defenses | **12%** |

So sites get hacked between your updates, and the malware is built to hide from you:

- it fires **only on mobile**, **only for visitors coming from Google**, **only on the first visit** (a cookie hides it afterwards) and **never for logged-in admins** ([Guardian Gaze](https://www.guardiangaze.com/blog/wordpress-redirect-hack/), [Content Guard Pro](https://contentguardpro.com/wordpress-conditional-redirect-malware/));
- Google checks the **whole destination chain** of an ad, scripts and redirects included, not just the page you look at ([Sucuri](https://blog.sucuri.net/2024/01/how-to-fix-google-ads-disapproved-due-to-malicious-software.html), [Google Ads policy](https://support.google.com/adspolicy/answer/6020954)).

You only learn about it when the ads stop or the site gets a red warning. `cloakwatch` looks the way they look, before they do.

## How it works

For each URL it makes seven visits with no cookies, as:

| View | What it imitates |
|---|---|
| desktop visitor (twice) | you, the owner; the second visit measures natural variation |
| mobile visitor from Google | Android Chrome with a Google referrer |
| Google Ads click | the same, plus `gclid` and `utm_*` on the URL |
| mobile visitor from Facebook | Android Chrome with a Facebook referrer |
| Googlebot | Google's smartphone crawler user agent |
| AdsBot | the robot Google Ads sends to check landing pages |

Then it compares every view with yours:

- redirects to another domain (HTTP, meta refresh or JavaScript), recorded hop by hop; it **stops at the first foreign hop and never loads the malicious site**;
- spam words and the "Japanese keyword hack";
- script domains, hidden iframes and obfuscated code (`eval(atob(…))`, packers, char-code blobs) that only some views get;
- how much of the text is the same, measured against the natural variation between your own two visits;
- optionally, Google Safe Browsing.

A site behind Cloudflare or a firewall that blocks the fake Googlebot is reported as *info*, not as an alarm: those firewalls check that the IP really belongs to Google, which is the right behavior.

## Usage

### CLI (Node 20+)

```bash
npx github:robindns/cloakwatch https://your-site.com
npx github:robindns/cloakwatch --file sites.txt --lang pt
npx github:robindns/cloakwatch https://your-site.com --json > report.json
```

| Option | |
|---|---|
| `--json` | full report as JSON |
| `--lang pt\|en` | output language (default from `$LANG`) |
| `--safe-browsing-key KEY` | also check Google Safe Browsing (or `GOOGLE_SAFE_BROWSING_KEY`) |
| `--file PATH` | one URL per line |
| `--timeout MS` | per request, default 15000 |

Exit codes: `0` clean or only warnings, `1` suspicious, `2` likely compromised, `3` could not scan. Handy in CI or cron.

### Cloudflare Worker (free hourly monitoring)

```bash
git clone https://github.com/robindns/cloakwatch && cd cloakwatch
# edit SITES in wrangler.toml
npx wrangler secret put WEBHOOK_URL      # Slack, Discord, Google Chat, n8n...
npx wrangler secret put ACCESS_TOKEN     # optional, enables /check
npx wrangler deploy
```

Every hour it scans your sites and POSTs to the webhook (`{ text, content, report }`) when one looks suspicious. Bind a KV namespace as `STATE` to be alerted only when a verdict changes. On demand:

```bash
curl -H "Authorization: Bearer $TOKEN" "https://cloakwatch.<you>.workers.dev/check?url=https://your-site.com&format=text"
```

The free plan allows 50 subrequests per run and each site takes about 7, so the Worker scans `BATCH_SIZE` sites (default 6) per hour and rotates through the list.

### As a library

```js
import { scan, renderText } from 'cloakwatch';
const report = await scan('https://your-site.com');
console.log(report.verdict); // clean | warning | suspicious | compromised | error
```

## Limits (read this)

- **IP-verified cloaking.** Some malware checks that the visitor's IP really belongs to Google. Nobody outside Google can fake that, so it cannot be seen from outside; use the URL Inspection tool in Search Console for that case.
- **No JavaScript execution.** It reads the HTML and the inline scripts. Malware that only acts after the page runs JavaScript, or that lives in an external `.js` file, is caught only through its traces (new script domains, obfuscation). A headless-browser mode is on the roadmap.
- **Safe Browsing** is free for non-commercial use only ([terms](https://developers.google.com/safe-browsing/terms)). For paid monitoring use Google Web Risk.
- It detects; it does not clean. A *likely compromised* result means: clean the site (files **and** database), change passwords, then ask Google for a review.

## Roadmap

- headless-browser mode for JavaScript-only redirects
- WordPress plugin: firewall that loads before WordPress, database injection checks, quarantine mode and an emergency unlock page
- GitHub Action

## License

MIT © Robin Sartorio
