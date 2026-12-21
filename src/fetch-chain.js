import { sameSite } from './domain.js';

// Follows redirects by hand so every hop is recorded. When a hop leaves the
// site we stop there: the target is the evidence, and we never load a
// malicious destination.
export async function fetchChain(url, options = {}) {
  const {
    headers = {},
    timeoutMs = 15000,
    maxHops = 8,
    maxBytes = 2_000_000,
    fetchImpl = globalThis.fetch,
  } = options;

  const chain = [];
  let current = url;

  for (let hop = 0; hop <= maxHops; hop++) {
    let res;
    try {
      res = await fetchImpl(current, {
        headers,
        redirect: 'manual',
        signal: AbortSignal.timeout(timeoutMs),
      });
    } catch (err) {
      const reason = err?.name === 'TimeoutError' ? 'timeout' : err?.cause?.code || err?.message || 'error';
      chain.push({ url: current, error: reason });
      return { chain, finalUrl: current, status: 0, html: '', error: reason, externalRedirect: null };
    }

    const location = res.headers.get('location');
    if (res.status >= 300 && res.status < 400 && location) {
      chain.push({ url: current, status: res.status });
      await cancelBody(res);
      const next = new URL(location, current).href;
      if (!sameSite(next, url)) {
        chain.push({ url: next, external: true });
        return { chain, finalUrl: next, status: res.status, html: '', error: null, externalRedirect: next };
      }
      current = next;
      continue;
    }

    chain.push({ url: current, status: res.status });
    const type = res.headers.get('content-type') || '';
    let html = '';
    if (!type || /html|xml|text\/plain/i.test(type)) html = await readLimited(res, maxBytes);
    else await cancelBody(res);
    return { chain, finalUrl: current, status: res.status, html, error: null, externalRedirect: null };
  }

  return { chain, finalUrl: current, status: 0, html: '', error: 'too-many-redirects', externalRedirect: null };
}

async function cancelBody(res) {
  try {
    await res.body?.cancel();
  } catch {
    // body already consumed or not cancelable
  }
}

async function readLimited(res, maxBytes) {
  if (!res.body?.getReader) return (await res.text()).slice(0, maxBytes);
  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  let total = 0;
  let out = '';
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    out += decoder.decode(value, { stream: true });
    if (total >= maxBytes) {
      await reader.cancel().catch(() => {});
      break;
    }
  }
  return out + decoder.decode();
}
