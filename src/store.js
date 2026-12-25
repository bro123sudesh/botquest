'use strict';

const TIMEOUT = 100;
const PAUSE = 10_000;

/** Wraps a connected `redis` (node-redis) or `ioredis` client. */
function redisStore(client, { prefix = 'botquest:' } = {}) {
  const run = typeof client?.call === 'function'
    ? (...args) => client.call(...args) // ioredis
    : typeof client?.sendCommand === 'function'
      ? (...args) => client.sendCommand(args) // node-redis
      : null;
  if (!run) throw new Error('botquest: redisStore() needs a redis or ioredis client');
  return {
    get: (key) => run('GET', prefix + key),
    set: (key, value, seconds) => run('SET', prefix + key, String(value), 'EX', String(seconds)),
  };
}

/** Makes any store safe to use on the request path: short timeout, and a pause after a failure. */
function safeStore(store, onError) {
  let pausedUntil = 0;
  async function guarded(work) {
    if (Date.now() < pausedUntil) return null;
    let timer;
    try {
      return await Promise.race([
        work(),
        new Promise((_, no) => { timer = setTimeout(() => no(new Error('store timed out')), TIMEOUT); }),
      ]);
    } catch (err) {
      if (Date.now() >= pausedUntil) onError(err);
      pausedUntil = Date.now() + PAUSE;
      return null;
    } finally {
      clearTimeout(timer);
    }
  }
  return {
    get: (key) => guarded(() => store.get(key)),
    set: (key, value, seconds) => guarded(() => store.set(key, value, seconds)),
  };
}

module.exports = { redisStore, safeStore };
