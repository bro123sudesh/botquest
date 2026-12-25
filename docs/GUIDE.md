# BotQuest guide

Every feature and option. New here? Start with the [README](../README.md).

- [What happens to a visitor](#what-happens-to-a-visitor)
- [Protect private records](#protect-private-records)
- [Human check](#human-check)
- [Alerts and history](#alerts-and-history)
- [Extra traps](#extra-traps)
- [Several servers](#several-servers)
- [Search engines](#search-engines)
- [Find unprotected routes](#find-unprotected-routes)
- [Options](#options)

## What happens to a visitor

| Evidence | Result in `protect` mode |
|---|---|
| None | Normal access |
| Weak: many 401/403 responses or missing pages, attack patterns in the URL, a filled form trap, a fake search engine, a very high request rate | Rate limited (429) |
| Three caught identities on one IP within an hour | That whole IP gets a lower limit |
| Strong: opened a trap, used a fake key, or tried 8 different missing scanner files such as `/config.bak` | Sees only the quest (and your `open` pages), for 60 minutes after the last strong signal |

Visitors are identified by IP and user agent together. An IPv6 `/64` counts as one address. Fake keys are signed, so a bot that changes its IP is recognised as soon as it uses one. Requests caused by another website, or by a trap link someone posted on yours, do not get the visitor flagged.

## Protect private records

Traps cannot stop someone who goes straight to `/api/orders/1007` and then tries 1008. Two features can.

**Ownership check.** This is the real fix. Put it on the route, after your login middleware:

```js
app.get('/api/orders/:id', requireLogin, guard.owner(async (req) => {
  const order = await db.orders.find(req.params.id);
  return order?.userId === req.user.id;
}), showOrder);
```

Anyone else gets a 404, whether the record exists or not. After three refused records the visitor counts as caught. Unlike everything else here, `owner()` is **enforced in `log` mode too**, and an error in your check means "no".

**Signed links.** For private pages people open without a login, such as an invoice in an email:

```js
const link = guard.sign('/invoices/1007', { days: 30 });   // put this in the email
app.get('/invoices/:id', guard.signed(), showInvoice);
```

The link opens only that page. Guessing other numbers gives a 404 from any IP. Anyone who has the link can open it until it expires. It needs your own `secret`, and like `owner()` it is enforced in `log` mode too.

**ID limits.** A safety net for routes you have not fixed yet:

```js
botquest({ idLimits: { '/api/orders/:id': { visitor: 5, network: 10, total: 200 } } });
```

These are different records in 10 minutes: for one visitor, for one IP, and for everyone together. A plain number sets the visitor and IP limits, with no total. Going over the visitor limit gets that visitor caught; the other two answer 429. Offices and mobile networks share IPs, so raise `network` if real customers do. While `total` is used up, real customers cannot open new records either, so set it well above normal traffic. Do not use ID limits on public pages such as products. They make a leak smaller but do not close it.

**Login limits.** Stop password guessing on one account, from any number of IPs. Put it after your body parser:

```js
app.post('/api/login', express.json(), guard.login((req) => req.body.email), login);
```

After 5 failed logins in 10 minutes, the account answers 429 to new places, even for the right password. An IP that logged in to the account before has its own count, so attackers cannot lock the owner out there. Also set `loginPaths: ['/api/login']`, which allows 5 failures per visitor and 10 per IP across all accounts. Failed logins must answer with a 4xx status. Change the numbers with `loginTries: { visitor, network, account }`.

Without Redis, these counts are kept per server and a restart clears them. See [Several servers](#several-servers).

**Password spraying.** A bot may try one common password on many accounts, each from another IP. When failed logins on the `loginPaths` pass `sprayLimit` (100 in 10 minutes), BotQuest raises an alert, and every login needs the [human check](#human-check) if you set one up. Set the limit well above your normal number of failed logins.

The report lists routes that gave many different records to visitors without a login, so you can find the ones that need this.

## Human check

Without this, suspicious visitors get a 429. With it, they can prove they are a person and continue. It uses [Cloudflare Turnstile](https://developers.cloudflare.com/turnstile/), and your site does not have to be on Cloudflare:

```js
const { botquest, turnstile } = require('botquest');

botquest({
  challenge: turnstile({ siteKey: process.env.TURNSTILE_SITE_KEY, secretKey: process.env.TURNSTILE_SECRET_KEY }),
});
```

Someone who passes gets a signed cookie for 60 minutes, tied to their IP and browser. It does not lift traps, ID limits or login limits. The visitor's IP is sent to Cloudflare. If Cloudflare is down, nobody can pass the check.

Page requests see the check itself. Other requests get a 429 with `{"error":"check_required","check":"/__botquest/check"}`; your frontend can send the person there with `?to=/login`. Programs that use your API cannot solve it, so add trusted ones to `allow`.

## Alerts and history

```js
const { botquest, webhook, fileHistory } = require('botquest');

const guard = botquest({
  alerts: webhook(process.env.ALERT_WEBHOOK),        // Slack, Discord, or any https address
  history: fileHistory('./data/botquest.json'),      // keeps the report after a restart
  secret: process.env.BOTQUEST_SECRET,
});
```

The first alert is sent at once, and later ones are summed up every 5 minutes. For email, pass your own function: `alerts: (text) => sendMail(text)`. An alert about one bot contains its IP.

History is saved every minute; call `await guard.flush()` before your app stops to save the last one. Use one file per server and keep it out of public folders and Git. IP addresses are removed after 7 days without a visit, and everything else after 30.

## Extra traps

**Hidden link.** Add it to your HTML pages to catch crawlers that follow every link:

```js
app.get('/', (req, res) => res.send(`<h1>Hello</h1>${guard.link(req)}`));
```

It is signed for each visitor, so do not put it on pages that a CDN caches. Add the lines from `guard.robots()` to your `robots.txt`, so good crawlers stay away.

**Form trap.** Add a field that people cannot see, and check it after your body parser:

```js
// inside your form's HTML: ${guard.field()}
app.post('/contact', express.urlencoded({ extended: false }), guard.checkForm(), saveContact);
```

A bot that fills it in gets a fake success and `saveContact` never runs.

**Your own fake data.** Make the fake world look like your real API:

```js
botquest({
  decoys: {
    '/api/orders/:id': ({ params, random, people }) => ({
      id: params.id, total: random(500), customer: people(1)[0],
    }),
  },
});
```

Only caught bots see decoys. Never return real data from one.

## Several servers

Share caught bots, ID limits and login limits through Redis. Both `redis` and `ioredis` clients work:

```js
const { botquest, redisStore } = require('botquest');

app.use(botquest({ store: redisStore(client), secret: process.env.BOTQUEST_SECRET }));
```

Use the same `secret` everywhere. If Redis is down, your app keeps working and each server uses its own counts. Redis stores only hashes, not IPs, accounts or addresses, and every entry expires. Reports stay separate for each server.

## Search engines

Visitors that claim to be Google, Bing, Apple or Yandex are checked by DNS. Real ones are never trapped or limited, and fake ones are rate limited. The first request from each address waits for the check, for at most 2 seconds.

## Find unprotected routes

```bash
npx botquest audit app.js
```

It lists routes such as `/api/orders/:id` that have no ownership check, logins without a limit, and routes that sound internal. The file must export the Express app and should call `listen` only when it is run directly. It gets loaded, so its startup code runs: use test settings.

It ends with an error when it finds a high risk, so you can run it in CI. Mark routes that are meant to be public:

```bash
npx botquest audit app.js --public /products/:id
```

It finds missing BotQuest checks. It does not see checks you wrote yourself, and it cannot tell whether a check is correct. You can also call `guard.audit(app)`; on Express 5 that cannot see the paths routers are mounted on, so prefer the command.

## Options

| Option | Default | Meaning |
|---|---|---|
| `mode` | `'log'` | `'log'` or `'protect'` |
| `secret` | random | Signs fake keys. Set your own (16+ characters) to recognise keys after a restart or on several servers |
| `traps.disable` | `[]` | Built-in traps to turn off, e.g. `['/wp-admin']` |
| `idLimits` | none | Different records that may be read in 10 minutes, per private route |
| `loginPaths` | none | Login routes to protect from password guessing |
| `loginTries` | `{ visitor: 5, network: 10, account: 5 }` | Failed logins allowed in 10 minutes |
| `decoys` | none | Your own fake responses, see [Extra traps](#extra-traps) |
| `sprayLimit` | `100` | Failed logins on the whole site in 10 minutes that count as an attack |
| `challenge` | none | [Human check](#human-check) for suspicious visitors |
| `passMinutes` | `60` | How long a passed human check lasts |
| `alerts` | none | `(text) => {}` or `webhook(url)` |
| `alertMinutes` | `5` | Least time between two alerts |
| `history` | none | Keeps the report after a restart, e.g. `fileHistory(file)` |
| `keepDays` / `ipDays` | `30` / `7` | Days until old bots, and their IPs, are removed |
| `store` | memory | Shares caught bots and limits between servers, see [Several servers](#several-servers) |
| `searchEngines` | `true` | Verify search engines by DNS |
| `open` | `robots.txt`, `favicon.ico`, `sitemap.xml` | Harmless public paths that stay real for caught bots, e.g. `['/', '/robots.txt']`. Never list a path with private data |
| `linkPath` | `'/internal-archive'` | Path of the hidden link |
| `formField` | `'contact_url'` | Name of the hidden form field |
| `traps.add` | `[]` | Extra trap paths, e.g. `['/old-admin']` |
| `allow` | none | `(req) => true` skips BotQuest for that request |
| `ip` | `req.ip` | `(req) => string` that returns the client IP |
| `key` | IP + user agent | `(req) => string` that identifies a visitor |
| `flagMinutes` | `60` | How long a caught bot stays in the quest |
| `suspiciousLimit` | `30` | Requests per minute for suspicious visitors |
| `networkLimit` | `120` | Requests per minute for an IP with several caught bots |
| `busyLimit` | `300` | Requests per minute that make a visitor suspicious (ten images or scripts count as one) |
| `jobSeconds` | `120` | How long a fake export job takes |
| `delayMs` | `500` | Delay before each quest reply |
| `maxDelayed` | `50` | Most replies delayed at once; the rest are sent immediately |
| `maxVisitors` | `10000` | Most visitors remembered |
| `onEvent` | none | Called when a bot is caught or reaches a level; use it for alerts |
| `onError` | `console.error` | Called on an internal error; the request continues to your app |

`guard.stats()` returns the report as an object. `guard.robots()` returns `robots.txt` lines that keep well-behaved crawlers out of the traps; add them to your own file.
