# Test results

Version 0.2.0, December 2026, on a 4-core Linux machine with Node 22. Everything ran on localhost in `protect` mode. These are lab results, not results from a live site.

## Catching bots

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
- **The quest** was completed through level 3 by a scripted player that changed its user agent on every request. No real AI agent has been tested.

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

Real AI agents, production traffic, large distributed attacks, and live search engine crawlers (DNS checks were tested with a fake resolver).
