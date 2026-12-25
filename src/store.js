'use strict';

const TIMEOUT = 100;
const PAUSE = 10_000;

// Scripts run as one step inside Redis, so requests on different servers cannot slip in between.
const ADD = `if redis.call('SISMEMBER', KEYS[1], ARGV[1]) == 1 then return 1 end
if redis.call('SCARD', KEYS[1]) >= tonumber(ARGV[2]) then return 0 end
redis.call('SADD', KEYS[1], ARGV[1])
if redis.call('TTL', KEYS[1]) < 0 then redis.call('EXPIRE', KEYS[1], ARGV[3]) end
return 1`;
const TAKE = `if tonumber(redis.call('GET', KEYS[1]) or '0') >= tonumber(ARGV[1]) then return 0 end
if redis.call('INCR', KEYS[1]) == 1 then redis.call('EXPIRE', KEYS[1], ARGV[2]) end
return 1`;
const GIVE_BACK = `if tonumber(redis.call('GET', KEYS[1]) or '0') > 0 then return redis.call('DECR', KEYS[1]) end
return 0`;

/** Wraps a connected `redis` (node-redis) or `ioredis` client. */
function redisStore(client, { prefix = 'botquest:' } = {}) {
  const run = typeof client?.call === 'function'
    ? (...args) => client.call(...args) // ioredis
    : typeof client?.sendCommand === 'function'
      ? (...args) => client.sendCommand(args) // node-redis
      : null;
  if (!run) throw new Error('botquest: redisStore() needs a redis or ioredis client');
  const script = (code, key, ...args) => run('EVAL', code, '1', prefix + key, ...args.map(String));
  return {
    get: (key) => run('GET', prefix + key),
    set: (key, value, seconds) => run('SET', prefix + key, String(value), 'EX', String(seconds)),
    /** Adds a member to a limited set. 1 when it is in the set, 0 when the set is full. */
    add: (key, member, limit, seconds) => script(ADD, key, member, limit, seconds),
    /** Takes one try from a limited number. 1 when there was one left, 0 when not. */
    take: (key, limit, seconds) => script(TAKE, key, limit, seconds),
    giveBack: (key) => script(GIVE_BACK, key),
  };
}

/**
 * Makes any store safe to use on the request path: short timeout, and a pause after a failure.
 * Every call gives null when the store did not answer; this server's own counts still apply then.
 */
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
  const optional = (name) => (typeof store[name] === 'function'
    ? (...args) => guarded(() => store[name](...args))
    : async () => null);
  const isFull = (answer) => answer !== null && answer !== undefined && Number(answer) === 0;
  const add = optional('add');
  const take = optional('take');
  return {
    get: optional('get'),
    set: optional('set'),
    full: async (key, member, limit, seconds) => isFull(await add(key, member, limit, seconds)),
    spent: async (key, limit, seconds) => isFull(await take(key, limit, seconds)),
    giveBack: optional('giveBack'),
  };
}

module.exports = { redisStore, safeStore };
