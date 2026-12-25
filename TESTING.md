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

Production traffic, other AI models, large distributed attacks, and live search engine crawlers (DNS checks were tested with a fake resolver).
