// Google Safe Browsing Lookup API (v4). Free, but Google's terms allow it for
// non-commercial use only; commercial monitoring should use Google Web Risk.
// https://developers.google.com/safe-browsing/terms

export async function checkSafeBrowsing(urls, apiKey, { fetchImpl = globalThis.fetch, timeoutMs = 15000 } = {}) {
  const unique = [...new Set(urls.filter(Boolean))].slice(0, 500);
  const body = {
    client: { clientId: 'cloakwatch', clientVersion: '0.1.0' },
    threatInfo: {
      threatTypes: ['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE', 'POTENTIALLY_HARMFUL_APPLICATION'],
      platformTypes: ['ANY_PLATFORM'],
      threatEntryTypes: ['URL'],
      threatEntries: unique.map((url) => ({ url })),
    },
  };
  try {
    const res = await fetchImpl(
      'https://safebrowsing.googleapis.com/v4/threatMatches:find?key=' + encodeURIComponent(apiKey),
      {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(body),
        signal: AbortSignal.timeout(timeoutMs),
      },
    );
    if (!res.ok) return { error: 'HTTP ' + res.status, matches: [] };
    const json = await res.json();
    return {
      error: null,
      matches: (json.matches || []).map((m) => ({ url: m.threat?.url, threat: m.threatType })),
    };
  } catch (err) {
    return { error: err?.message || 'error', matches: [] };
  }
}
