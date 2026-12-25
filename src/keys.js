'use strict';
const crypto = require('node:crypto');

// Fake keys are signed, so any request carrying one can be recognised without storage, even
// after the bot changes its IP. Layout: mac(6) | masked world(4)+level(2). Keys are kept
// short because AI agents drop characters when they copy long ones.
const KEY = /itk_([0-9a-f]{24})(?![0-9a-f])/;

function createKeys(secret) {
  const hmac = (label, data) =>
    crypto.createHmac('sha256', secret).update(label).update('\0').update(data).digest();

  const mask = (buf, mac) => {
    const m = hmac('mask', mac);
    return Buffer.from(buf.map((b, i) => b ^ m[i]));
  };
  const sign = (body) => hmac('mac', body).subarray(0, 6);

  return {
    tag: (label, value) => hmac(label, String(value)).toString('hex', 0, 12),

    world: (visitorKey) => hmac('world', visitorKey).toString('hex', 0, 4),

    issue(world, level) {
      const body = Buffer.alloc(6);
      body.write(world, 0, 'hex');
      body.writeUInt16BE(Math.min(level, 65535), 4);
      const mac = sign(body);
      return `itk_${Buffer.concat([mac, mask(body, mac)]).toString('hex')}`;
    },

    /** Returns { world, level } when the text contains one of our fake keys. */
    find(text) {
      const m = KEY.exec(text);
      if (!m) return null;
      const raw = Buffer.from(m[1], 'hex');
      const mac = raw.subarray(0, 6);
      const body = mask(raw.subarray(6), mac);
      if (!crypto.timingSafeEqual(mac, sign(body))) return null;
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
