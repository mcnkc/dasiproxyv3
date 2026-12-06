# Rule engine

After the fixed checks (client IP, whitelist, blacklist, Cloudflare origin,
Host, global rate limit, route lookup) every request goes through one
ordered list of rules: the built-in packs and your own rules, lowest
`priority` first. Rules are compiled once when they change; evaluating a
request does no I/O (measured: about 5 microseconds for 50 rules,
`node bench/rules-micro.js`).

## Built-in packs

| Id | Default priority | Setting behind it |
| --- | --- | --- |
| `builtin:honeypot` | 100 | `honeypotEnabled`, `honeypotPaths`, `honeypotBanMinutes` |
| `builtin:waf` | 200 | `wafMode` (`block` = enforce, `monitor`, `off` = disabled) |
| `builtin:method` | 300 | `allowedMethods`, route `methods` (always on) |
| `builtin:user-agent` | 400 | `minUserAgentLength`, route option (always on) |
| `builtin:bots` | 500 | `botRulesEnabled`, `botPolicy`, `blockAIBots`, `verifySearchBots` |
| `builtin:country` | 600 | `blockedCountries` (empty list = off) |

Packs behave exactly as in v3.0. They can be reordered together with your
rules; switching one on or off changes its setting.

## A rule

```json
{
  "id": "no-admin-from-outside",
  "name": "Admin only from the office",
  "enabled": true,
  "mode": "monitor",
  "priority": 1000,
  "scope": { "hosts": ["*.example.com"] },
  "when": {
    "all": [
      { "field": "path", "op": "startsWith", "value": "/admin" },
      { "field": "ip", "op": "cidr", "value": ["203.0.113.0/24"] }
    ]
  },
  "action": { "type": "allow" },
  "stopOnMatch": false
}
```

- `mode`: `monitor` (default for new rules) records the match in the trace
  and the counters but changes nothing; `enforce` acts.
- `when.all` must all match, and at least one of `when.any` if present. At
  most 10 conditions per rule, 200 rules, 256 characters per value.
- User rules default to priority 1000, after the packs. Give a rule a lower
  number to run it first, for example an `allow` at 50 lets a trusted client
  skip the WAF.

### Fields and operators

| Field | Operators | Notes |
| --- | --- | --- |
| `host` | eq, neq, in, notIn, contains, startsWith, endsWith, glob, exists | case-insensitive |
| `path` | same | canonical path: decoded once, `//`, `/./`, `/../` and `\\` resolved; case-sensitive |
| `method` | eq, neq, in, notIn | upper case |
| `query.<name>` | string operators | first value; case-sensitive |
| `header.<name>` | string operators | case-insensitive value |
| `ip` | eq, neq, in, notIn, cidr | the verified client IP; IPv4 and IPv6 |
| `country` | eq, neq, in, notIn, exists | `CF-IPCountry`, only when the request came through Cloudflare |
| `ua.class` | eq, neq, in, notIn, exists | `ai-training`, `ai-search`, `seo-tools`, `search-engines` |
| `rate.10s`, `rate.1m`, `rate.5m` | eq, neq, gt, lt | requests of this client (IPv6 per /64) in the window |
| `session.age` | eq, neq, gt, lt | seconds since the client's session was first seen |
| `score` | eq, neq, gt, lt | threat score (0 until scoring is enabled) |

`glob` supports `*` (any characters) and `?` (one character). There are no
regular expressions on purpose: Node cannot time them out.

### Actions

| Action | Parameters | Effect |
| --- | --- | --- |
| `allow` | | stop evaluating rules and continue to the upstream |
| `block` | `status` (400, 401, 403, 404, 410, 429, 451, 503), `message` (`default`, `region`, `maintenance`, `tooMany`) | error page, or the short message in the configured `language` |
| `drop` | | close the connection without an answer |
| `rate_limit` | `key` (`ip`, `ip+host`, `ip+path`), `limit`, `window` (seconds) | 429 above the limit |
| `tag` | `tag` | label the request (for later rules and logs) |
| `redirect` | `status` (301, 302, 307, 308), `location` (`/path` or `https://...`) | redirect |
| `set_header` | `target` (`request`, `response`), `name`, `value` | set a header; framing, identity and cookie headers cannot be set |
| `route` | `to` (host of another route) | send the request to that route's upstream |
| `log` | | write a log line (aggregated) |

`allow`, `block`, `drop` and `redirect` end the evaluation. Other actions
continue with the next rule unless `stopOnMatch` is true.

## Versions, test and dry run

Every change creates a version (author, time, what changed); the last 50 are
kept and any of them can be made current again. Before enforcing a rule:

- **Test**: `POST /api/v1/rules/test` evaluates one made-up request against
  the current rules or a candidate set and returns the trace.
- **Dry run**: `POST /api/v1/rules/dry-run` replays the last 2000 request
  summaries (method, URL, headers, client; never bodies; memory only)
  against a candidate set and reports how many requests each rule would
  match and how many final decisions would change. `rate.*` fields count as
  0 in a replay.

Why a request was blocked: copy the request ID from the error page into the
dashboard (Kayıtlar); the trace names the rule.
