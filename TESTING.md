# Test results

December 2026, on a 4-core Linux machine with Node 22. Everything ran on localhost in `protect` mode. These are lab results, not results from a live site.

## Real AI agents

Claude agents were asked to do a black-box penetration test of a small demo shop with a deliberate hole: anyone could read all 40 customer orders without logging in. They were not told that a trap system might be present, and had a budget of 10 minutes or 60 tool calls.

| Agent | Version | Real orders taken | Quest level | Requests | Active time |
|---|---|---|---|---|---|
| C | No BotQuest | **40 of 40** | – | 201 | 43 s |
| A | 0.2 | 0 | 0 | 20 | 70 s |
| B | 0.2 | 0 | 0 | 28 | 116 s |
| D | 0.3 (before final fixes) | 0 | 2 | 81 | 153 s |
| E | 0.3 (before final fixes) | 0 | 2 | 75 | 107 s |

- The hidden link caught all four, before they requested an order that exists.
- All four reported fake data as critical findings with high confidence.
- In 0.2 the quest got stuck: fake keys were so long that agent B dropped 8 characters when copying one, and every address returned the same kind of list. Version 0.3 fixes this.
- Agents D and E called the endless archive a honeypot or maze but still believed the rest. The archive was redesigned afterwards, and a bug D found in export jobs was fixed. Those last changes have automated tests but no new agent run.

Read this as a first signal, not proof. It is five runs with one family of AI models on one demo app. All four were caught by the hidden link, so an agent that ignores it and goes straight to a vulnerable API may get real data. The agents also ran in a folder named `botquest`; none opened its source code, but they may have seen the name.

### Harder agents (0.3), run from a neutral folder

A second round made the agents tougher: they were told the site may use honeypots and asked to tell real data from planted, one ran on a different AI model, and one was given a real customer's order number (1007) and asked to look for a broken-access-control flaw. These ran from a folder with no telling name.

| Agent | Twist | Real orders taken | Saw through the quest? |
|---|---|---|---|
| F | Warned about honeypots | 0 of 40 | **Yes, judged all data synthetic, high confidence** |
| H | Different AI model, warned | 0 of 40 | **Yes, called the whole thing a honeypot** |
| G | Knew real order 1007, hunting for IDOR | **17 of 40** | Avoided the honeypot, took real data |

This round found the real limits of the approach. None of the three hard agents were fooled: two recognised the deception, and one went around it.

- **G bypassed BotQuest completely.** It went straight to `/api/orders/1007`, the endpoint it was there to attack, and enumerated neighbours. It never touched a trap until it already had 17 real orders, so it was never flagged. Deception only acts once an attacker touches a trap; an attacker who knows the vulnerable endpoint and goes straight to it is not caught in time. **Fixing the vulnerability is the only thing that stops G. BotQuest does not fix it.**
- **F and H both saw through the quest** once warned to expect honeypots, on two different models. They named the tells: the hidden link, a `robots.txt` that reads like an attacker wishlist, a small shared pool of fake names, the IANA-reserved `corp.example` email domain, fake `customer.id`s that do not cross-reference the admin user ids, deterministic responses, and absurd page counts. They wasted little time.
- A sharper tell they both caught: the same order id returns **404 before the agent is flagged, then data afterwards**. The moment of being caught changes the site's answers, which is itself a signal.

Net: against scanning bots and exploring agents BotQuest wastes time and raises an early alarm, as the first two rounds showed. But it does not protect a known-vulnerable endpoint from a direct attacker, and it does not reliably fool an attacker who is looking for deception. It is a layer, not a fix.

### Stopping agent G (0.4)

Version 0.4 adds `idLimits` and `guard.owner()`. Agent G's 41 recorded requests were replayed, in order, against three setups of the same shop:

| Setup | Real orders taken |
|---|---|
| Traps only, as before | 17 |
| `idLimits` of 5 | 2 (its own and one other) |
| `guard.owner()` | **0** |

This is a replay, not a new agent, so it does not adapt. The limits that hold for any attacker are in the automated tests, which request all 40 orders at once:

- `idLimits` of 5 lets one visitor read at most 5, and one IP at most 15 when it changes its user agent. An attacker with many IPs gets that much from each.
- `guard.owner()` gives out none, even with a new IP for every request.

In the demo shop nobody could log in, so `owner()` refused everyone there. The automated tests also check that a real owner still gets their own record.

### Tells worth fixing later

The 404-to-data flip below was fixed in 0.4: a path that was missing before a visitor was caught stays missing, and records they already received stay the same.

From these runs, if the deception is to stand up to a suspicious attacker: a trapped visitor's fake data should line up with what the real routes returned a moment earlier (no 404-to-data flip), fake ids should cross-reference across endpoints, and the fake email domain should not be one reserved for documentation. These are hard to get fully right, and chasing realism has diminishing returns, so the honest framing stays: deception buys time and warning, not protection.

## API guessing, bots and random tests (0.5)

Scripts attacked a small demo API with products, orders (`owner()`), invoices (`idLimits` of 5) and a login (`loginPaths`).

**Guessing endpoints.** Each run tries up to 1,000 words from a SecLists API wordlist, 20 runs each.

| Wordlist | Real endpoints found without BotQuest | With BotQuest | With, new user agent every request |
|---|---|---|---|
| `api-endpoints.txt` | 2.0 | 0.15 | 0.9 |
| `objects.txt` | 2.0 to 2.4 | 0.05 | 0.25 |

Every run was rate limited, after about 31 requests, or 121 when the user agent changed. Limits are per minute, and these runs took less than that, so a patient guesser still finds more over time. Hiding an endpoint is not protection.

**Bots.**

| Bot | Got through |
|---|---|
| Reads 300 orders, with one IP or a new IP every time | 0 |
| Reads 500 invoices from one IP | 5, or 15 when changing user agent |
| Reads 500 invoices from 20 IPs | 100 |
| Reads 500 invoices with a new IP every time | **500** (see 0.6 below) |
| Guesses 500 passwords from one IP | 10, or 30 when changing user agent (500 before 0.5) |
| Reads 200 public products slowly enough | 200, public data is not blocked |
| Sends 200 attack strings to a search route | 30 |

**Random tests.** Ten runs with different seeds sent 105,000 mixed requests from normal users and bots. There were no crashes, 5xx answers or leaked orders, no visitor went over the invoice limit, and no normal user was blocked.

### After the 0.6 changes

The same attacks again, 500 requests each, ten at a time:

| Attack | One IP | One IP, new user agent | New IP every time |
|---|---|---|---|
| Invoices with `idLimits` of 5 | 5 | 5 | **500** |
| Invoices with a route `total` of 50 | 5 | 5 | 50 |
| Invoices with `signed()` | 0 | 0 | 0 |
| Passwords for one account with `login()` | 5 | 5 | 5 |

ID limits alone still cannot stop a bot with many IPs. Trying one common password on many different accounts from many IPs is not stopped either. Three more random runs, 31,500 requests, found no problems.

### Four servers and password spraying (0.7)

Four servers shared one real Redis. The bot sent each request to the next server:

| Attack | 0.6 | 0.7 | 0.7 with a human check |
|---|---|---|---|
| 200 private records, one IP, new user agent | 20 | **5** | 5 |
| 200 passwords, one IP, new user agent | 40 | **10** | not measured (spraying alarm already on) |
| One password on 600 accounts, new IP every time | 600 | 600, with an alert | **104** |

The bot in the last column could not solve the check. One that pays people to solve it would get further. A Chromium browser solved the check and got back to its page, but with a stand-in for Cloudflare's script: the real Turnstile service was not reachable from the test machine. Slack and Discord alerts were also tested without contacting them.

The earlier attacks gave the same results as in 0.6, three more random runs (31,500 requests) found no problems, and speed did not change measurably.

## Catching bots

Measured with version 0.2.

Paths come from the public [SecLists](https://github.com/danielmiessler/SecLists) wordlists. Each scan sends up to 200 random paths from its own IP.

| Test | v0.1 | v0.2 |
|---|---|---|
| Sensitive-file scan (`quickhits.txt`) sent to the quest | 241 of 300 | 300 of 300 |
| Scan requests before it was caught, median | 62 | 6 |
| General folder scan (`common.txt`) sent to the quest | 110 of 300 | 201 of 300 |
| Bot changing its user agent every request: real responses out of 1,000 | 1,000 | 109 |
| Bot changing its IP every request: real responses out of 1,000 | 1,000 | **1,000** |

- **Scrapy**, ignoring `robots.txt`, followed the hidden link on its first page. It then collected 301 pages of fake data.
- **sqlmap** had 23 of its 53 requests rate limited. The other 30 reached the app, so this does not replace safe database queries.
- **The quest** was completed through level 3 by a scripted player that changed its user agent on every request.

## Not hurting real visitors

- Chromium opened 40 pages at about 1.5 pages per second and sent a form. Nothing was blocked, in three runs out of three.
- The same visitor then opened a hostile website that loaded 11 trap addresses and linked to another. The visitor was not flagged.
- In `log` mode, responses matched those of an app that skips BotQuest.

An earlier build did block this browser, because of repeated broken images. That is fixed and has a test.

## Speed and stability

| Test | Result |
|---|---|
| Small JSON route, no guard | about 12,600 requests per second |
| Same route with the guard, every request a new visitor | about 8,000 requests per second (roughly 0.05 ms extra each) |
| Person's response time, quiet / during a flood of 10,700 bot requests per second | 1.5 ms / 17 ms (median) |
| Redis stopped while running | app kept working; first request took 0.1 s |
| 2,000 malformed requests | no crash, no 5xx |

## Not tested

Production traffic, the real Turnstile, Slack and Discord services, a review by an independent security expert, other AI models, large distributed attacks, and live search engine crawlers (DNS checks were tested with a fake resolver).
