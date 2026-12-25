'use strict';
const net = require('node:net');

const MINUTE = 60_000;

/** Sends alerts to a Slack or Discord webhook, or as JSON { text } to any other https address. */
function webhook(url, { fetch: send = fetch } = {}) {
  const { protocol, hostname } = new URL(url);
  if (protocol !== 'https:') throw new Error('botquest: webhook() needs an https address');
  const discord = /(^|\.)discord(app)?\.com$/.test(hostname);
  return async (text) => {
    const res = await send(url, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(discord ? { content: text, allowed_mentions: { parse: [] } } : { text }),
      signal: AbortSignal.timeout(5000),
    });
    if (!res.ok) throw new Error(`alert webhook answered ${res.status}`);
  };
}

/** The first alert goes out at once. Later ones are summed up, so an attack cannot flood you. */
function createAlerts(send, { minutes, mode, onError }) {
  let waiting = [];
  let timer = null;

  function describe(events) {
    const lines = [];
    const caught = events.filter((e) => e.type === 'caught');
    if (caught.length === 1) {
      lines.push(`Caught a bot: ${caught[0].reason}, IP ${net.isIP(caught[0].ip) ? caught[0].ip : 'unknown'}`);
    } else if (caught.length) {
      const kinds = {};
      for (const e of caught) { const kind = e.reason.split(' /')[0]; kinds[kind] = (kinds[kind] || 0) + 1; }
      lines.push(`Caught ${caught.length} bots: ${Object.entries(kinds).map(([k, n]) => `${k} ${n}`).join(', ')}`);
    }
    if (events.some((e) => e.type === 'spray')) lines.push('Failed logins are far above normal. Someone may be guessing passwords.');
    return `BotQuest${mode === 'log' ? ' (log mode, nothing blocked)' : ''}: ${lines.join('\n')}`;
  }

  function deliver() {
    timer = null;
    if (!waiting.length) return;
    const text = describe(waiting);
    waiting = [];
    timer = setTimeout(deliver, minutes * MINUTE);
    timer.unref();
    Promise.resolve().then(() => send(text)).catch(onError);
  }

  return (event) => {
    if (event.type !== 'caught' && event.type !== 'spray') return;
    if (waiting.length < 10_000) waiting.push(event);
    if (!timer) deliver();
  };
}

module.exports = { webhook, createAlerts };
