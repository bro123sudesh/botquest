'use strict';
const crypto = require('node:crypto');

const esc = (v) => String(v).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
const digest = (v) => crypto.createHash('sha256').update(v).digest();

function duration(ms) {
  const s = Math.round(ms / 1000);
  return s < 60 ? `${s}s` : `${Math.floor(s / 60)}m ${s % 60}s`;
}

function html(s) {
  const table = (head, rows) => rows.length
    ? `<table><tr>${head.map((h) => `<th>${esc(h)}</th>`).join('')}</tr>${rows.map((r) =>
      `<tr>${r.map((c) => `<td>${esc(c)}</td>`).join('')}</tr>`).join('')}</table>`
    : '<p>Nothing yet.</p>';
  return `<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>BotQuest</title><style>:root{color-scheme:light dark}body{font:16px/1.5 system-ui;max-width:60rem;margin:2rem auto;padding:0 1rem}
table{border-collapse:collapse;width:100%}th,td{text-align:left;padding:.4rem .6rem;border-bottom:1px solid #8886;overflow-wrap:anywhere}</style>
<h1>BotQuest</h1><p>Mode: <b>${esc(s.mode)}</b>. ${s.requests} requests, ${s.trapHits} trap hits,
${s.quested} ${s.mode === 'log' ? 'would have been' : 'were'} sent to the quest,
${s.formHits} form traps, ${s.denied} requests for other people's records refused, ${s.limited} ${s.mode === 'log' ? 'would have been' : 'were'} rate limited.</p>
${s.underAttack ? '<p><b>Failed logins are far above normal. Someone may be guessing passwords.</b></p>' : ''}
<h2>Last days</h2>${table(['Day', 'Requests', 'Trap hits', 'Quest', 'Limited', 'Refused'],
    [...s.days].reverse().map((d) => [d.day, d.requests || 0, d.trapHits || 0, d.quested || 0, d.limited || 0, d.denied || 0]))}
<h2>Scoreboard</h2>${table(['Bot', 'Level', 'Time wasted', 'Requests', 'Last IP', 'User agent'],
    s.scoreboard.map((b) => [b.id, b.level, duration(b.wastedMs), b.requests, b.ip || 'removed', b.userAgent]))}
<h2>Why visitors were caught</h2>${table(['Reason', 'Times'], Object.entries(s.reasons))}
<h2>Traps</h2>${table(['Trap', 'Hits'], Object.entries(s.traps))}
<h2>Possibly exposed records</h2><p>These routes gave many different records to visitors without a login. Fine for public pages such as products; a security hole for orders or users.</p>
${table(['Route', 'Records'], s.exposed.map((e) => [e.route, e.records]))}
<h2>Possible route conflicts</h2><p>Your app answered these trap paths itself. Disable any that are real routes.</p>
${table(['Trap'], s.conflicts.map((c) => [c]))}`;
}

function createReport(snapshot, { password } = {}) {
  if (typeof password !== 'string' || password.length < 12) {
    throw new Error('botquest: report() needs a password of at least 12 characters');
  }
  const expected = digest(password);
  return function botquestReport(req, res) {
    const basic = /^Basic (.+)$/i.exec(req.headers.authorization || '');
    const given = basic ? Buffer.from(basic[1], 'base64').toString().replace(/^[^:]*:/, '') : '';
    res.setHeader('Cache-Control', 'no-store');
    if (!crypto.timingSafeEqual(digest(given), expected)) {
      res.statusCode = 401;
      res.setHeader('WWW-Authenticate', 'Basic realm="BotQuest"');
      return res.end('Unauthorized');
    }
    const wantsHtml = /text\/html/.test(req.headers.accept || '');
    res.setHeader('Content-Type', wantsHtml ? 'text/html; charset=utf-8' : 'application/json');
    res.setHeader('Content-Security-Policy', "default-src 'none'; style-src 'unsafe-inline'");
    return res.end(wantsHtml ? html(snapshot()) : JSON.stringify(snapshot()));
  };
}

module.exports = { createReport };
