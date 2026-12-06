# dasiiproxy SDK

A small client for the dasiiproxy dashboard API. One file
(`sdk/dasiiproxy.js`), no dependencies, Node 18 or later (or any runtime
with `fetch`).

## Token

Create a token on **Ayarlar → API anahtarları** (or `POST /api/v1/tokens`
with a dashboard session) and give it only the scopes you need:

| Scope | Allows |
| --- | --- |
| `read` | every GET |
| `bans:write` | add and remove bans |
| `routes:write` | routes, upstreams, canary, DNS fixes |
| `rules:write` | Kural Motoru |
| `cache:write` | cache purge |
| `attack:write` | Saldırı Modu override |
| `config:write` | settings (no secrets), reload, config apply |
| `admin` | all of the above and the remaining write endpoints |

Tokens can never log in, change the password or 2FA, rotate the dpsession
key or manage tokens. The token is shown once; only its hash is stored.

## Use

```js
const { DasiiClient, DasiiError } = require('./sdk/dasiiproxy');

const api = new DasiiClient({ baseUrl: 'http://127.0.0.1:8081', token: process.env.DASII_TOKEN });

await api.bans.add('203.0.113.9', { minutes: 60, reason: 'scanner' });
const bans = await api.bans.list(); // every ban
const page = await api.bans.list({ page: 1, pageSize: 25, search: 'scanner' }); // { items, total, page, pageSize, totalPages }
await api.cache.purge('shop.example.com', '/blog');
const doc = await api.config.export();
const plan = await api.config.apply(doc, { dryRun: true });

try {
    await api.attack.set('on');
} catch (e) {
    if (e instanceof DasiiError) console.error(e.status, e.code);
}
```

Available: `status()`, `metrics()`, `bans.{list,add,remove,exportJson,previewImport,import}`,
`routes.{list,add,remove,setOptions}`, `rules.{list,create,update,remove,toggle}`,
`cache.{stats,purge}`, `attack.{status,set}`, `config.{export,validate,apply}`,
and `request(method, path, body)` for anything else in `docs/openapi.yaml`.

Keep the dashboard port private (it listens on 127.0.0.1 by default); use
an SSH tunnel or a VPN to reach it from automation hosts.
