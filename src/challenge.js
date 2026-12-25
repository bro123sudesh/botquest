'use strict';

const PATH = '/__botquest/check';
const MAX_BODY = 10_000;
const TIMEOUT = 5000;
const esc = (v) => String(v).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

/** Cloudflare Turnstile as the human check. */
function turnstile({ siteKey, secretKey, fetch: send = fetch } = {}) {
  if (!/^[\w-]+$/.test(siteKey || '') || !secretKey) throw new Error('botquest: turnstile() needs siteKey and secretKey');
  const host = 'https://challenges.cloudflare.com';
  return {
    field: 'cf-turnstile-response',
    source: host,
    html: `<div class="cf-turnstile" data-sitekey="${siteKey}"></div><script src="${host}/turnstile/v0/api.js" async defer></script>`,
    async verify(token, ip) {
      const res = await send(`${host}/turnstile/v0/siteverify`, {
        method: 'POST',
        body: new URLSearchParams({ secret: secretKey, response: token, remoteip: ip }),
        signal: AbortSignal.timeout(TIMEOUT),
      });
      return (await res.json()).success === true;
    },
  };
}

/** Only paths on this site, so the check cannot be used to send people elsewhere. */
const localPath = (to) => (typeof to === 'string' && /^\/(?![/\\])[^\\\s]*$/.test(to) ? to : '/');

function page(provider, to, failed) {
  return {
    status: failed ? 403 : 429,
    type: 'text/html',
    headers: {
      'Content-Security-Policy': `default-src 'none'; script-src ${provider.source}; frame-src ${provider.source}; ` +
        "style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
      'Referrer-Policy': 'same-origin',
    },
    body: `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<meta name="robots" content="noindex"><title>Quick check</title>
<style>:root{color-scheme:light dark}body{font:18px/1.5 system-ui;max-width:30rem;margin:15vh auto;padding:0 1rem}button{font:inherit;padding:.5rem 1rem;margin-top:1rem}</style>
<h1>Quick check</h1><p>${failed ? 'That did not work. Please try again.' : 'We are getting unusual traffic. Please confirm that you are a person.'}</p>
<noscript><p>This check needs JavaScript.</p></noscript>
<form method="post" action="${PATH}"><input type="hidden" name="to" value="${esc(localPath(to))}">${provider.html}<button>Continue</button></form></html>`,
  };
}

/** Reads a small form. BotQuest usually runs before the app's body parser. */
function readForm(req) {
  if (req.body && typeof req.body === 'object') return Promise.resolve(req.body);
  return new Promise((ok, no) => {
    let body = '';
    const timer = setTimeout(() => no(new Error('form timed out')), TIMEOUT);
    const stop = (done, value) => { clearTimeout(timer); done(value); };
    req.setEncoding('utf8');
    req.on('data', (part) => {
      if (body.length <= MAX_BODY) body += part;
    });
    req.on('end', () => stop(ok, body.length > MAX_BODY ? {} : Object.fromEntries(new URLSearchParams(body))));
    req.on('error', (err) => stop(no, err));
    req.on('close', () => stop(no, new Error('form closed')));
  });
}

module.exports = { turnstile, page, readForm, localPath, CHECK_PATH: PATH };
