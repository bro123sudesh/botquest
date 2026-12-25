'use strict';
const crypto = require('node:crypto');

// Fake keys are signed, so any request carrying one can be recognised without storage,
// even after the bot changes its IP. Layout: nonce(8) | masked world(4)+level(2) | mac(8).
const KEY = /itk_([0-9a-f]{44})/;

function createKeys(secret) {
  const hmac = (label, data) =>
    crypto.createHmac('sha256', secret).update(label).update('\0').update(data).digest();

  const mask = (buf, nonce) => {
    const m = hmac('mask', nonce);
    return Buffer.from(buf.map((b, i) => b ^ m[i]));
  };

  return {
    tag: (label, value) => hmac(label, String(value)).toString('hex', 0, 12),

    world: (visitorKey) => hmac('world', visitorKey).toString('hex', 0, 4),

    issue(world, level) {
      const body = Buffer.alloc(6);
      body.write(world, 0, 'hex');
      body.writeUInt16BE(Math.min(level, 65535), 4);
      const nonce = hmac('nonce', body).subarray(0, 8);
      const head = Buffer.concat([nonce, mask(body, nonce)]);
      return `itk_${Buffer.concat([head, hmac('mac', head).subarray(0, 8)]).toString('hex')}`;
    },

    /** Returns { world, level } when the text contains one of our fake keys. */
    find(text) {
      const m = KEY.exec(text);
      if (!m) return null;
      const raw = Buffer.from(m[1], 'hex');
      const head = raw.subarray(0, 14);
      if (!crypto.timingSafeEqual(raw.subarray(14), hmac('mac', head).subarray(0, 8))) return null;
      const body = mask(raw.subarray(8, 14), raw.subarray(0, 8));
      return { world: body.toString('hex', 0, 4), level: body.readUInt16BE(4) };
    },

    /** Repeatable random numbers, so the fake world stays consistent. */
    random(...parts) {
      let a = hmac('random', parts.join('|')).readUInt32BE(0);
      return (n) => {
        a = (a + 0x6d2b79f5) | 0;
        let t = Math.imul(a ^ (a >>> 15), 1 | a);
        t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
        return ((t ^ (t >>> 14)) >>> 0) % n;
      };
    },
  };
}

module.exports = { createKeys };
