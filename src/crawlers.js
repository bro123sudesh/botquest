'use strict';
const dns = require('node:dns').promises;

// Search engines publish that their crawlers resolve to these domains.
const ENGINES = [
  { agent: /googlebot|storebot-google|google-inspectiontool/i, hosts: ['.googlebot.com', '.google.com'] },
  { agent: /bingbot/i, hosts: ['.search.msn.com'] },
  { agent: /applebot/i, hosts: ['.applebot.apple.com'] },
  { agent: /yandex(bot|images)/i, hosts: ['.yandex.ru', '.yandex.net', '.yandex.com'] },
];
const MAX_LOOKUPS = 20;
const TIMEOUT = 2000;
const DAY = 86_400_000;

/**
 * Checks crawlers by reverse DNS, then forward DNS. The user agent alone proves nothing.
 * verdict() returns true (real), false (fake) or a promise while a lookup is running.
 * undefined means "could not tell".
 */
function createCrawlerCheck(cache, resolver = dns) {
  let running = 0;

  async function lookup(ip, hosts) {
    let names;
    try {
      names = await resolver.reverse(ip);
    } catch (err) {
      return ['ENOTFOUND', 'ENODATA'].includes(err.code) ? false : undefined;
    }
    const name = names.find((n) => hosts.some((h) => n.toLowerCase().endsWith(h)));
    if (!name) return false;
    try {
      const found = await resolver.lookup(name, { all: true });
      return found.some((a) => a.address === ip);
    } catch {
      return undefined;
    }
  }

  return function verdict(ip, userAgent) {
    const engine = ENGINES.find((e) => e.agent.test(userAgent));
    if (!engine) return undefined;
    const id = `${ip}|${engine.agent}`;
    const known = cache.get(id);
    if (known && known.until > Date.now()) return known.result;
    if (running >= MAX_LOOKUPS) return undefined;
    running += 1;
    let timer;
    const result = Promise.race([
      lookup(ip, engine.hosts),
      new Promise((ok) => { timer = setTimeout(ok, TIMEOUT); }),
    ]).then((r) => {
      cache.touch(id, () => ({})).result = r;
      cache.get(id).until = Date.now() + (r === undefined ? 60_000 : DAY);
      return r;
    }).finally(() => { clearTimeout(timer); running -= 1; });
    cache.touch(id, () => ({})).result = result; // later requests share this lookup
    cache.get(id).until = Date.now() + TIMEOUT * 2;
    return result;
  };
}

module.exports = { createCrawlerCheck };
