'use strict';

// Cloudflare DNS adapter: keeps proxied A/AAAA records for routes.
//   ensureRecords(domain, { catchAll })
//                          create missing records; update the content of
//                          records dasiiproxy created; never touch records
//                          made by hand (no dasiiproxy comment). With
//                          catchAll the "*.<domain>" wildcard as well.
//   deleteRecords(domain)  delete only records dasiiproxy created, for the
//                          domain and its "*.<domain>" wildcard
//   ensureWildcard(domain) / deleteWildcard(domain)
//                          the wildcard alone (catch-all turned on / off)
// Ownership is the record comment, so a wildcard made by hand is never
// changed or deleted. A name with any hand-made A, AAAA or CNAME record is
// left alone entirely: adding the missing AAAA to a hand-made A would send
// IPv6 visitors here while IPv4 ones go elsewhere. Calls for one name run
// one after another (per zone and name), so turning catch-all off right
// after a save cannot have the save's create land after the delete.
// Every call resolves to a list of { type, action, status } and never
// throws; action is created | updated | kept | foreign | deleted | failed.
// Entries for the wildcard name carry wildcard: true.
// baseUrl is injectable so tests run against a local mock server.

const http = require('http');
const https = require('https');

const COMMENT = 'Added via dasiiproxy';
const RECORD_ID = /^[a-f0-9]{32}$/;
const MAX_BODY = 1024 * 1024;

// zone|name -> tail of that name's queue. Module-wide: workspaces build a
// client per call (cloudflareFor), and the queue must cover all of them.
const chains = new Map();
function serial(key, fn) {
    const prev = chains.get(key) || Promise.resolve();
    const run = prev.then(fn, fn);
    const tail = run.catch(() => {});
    chains.set(key, tail);
    tail.then(() => {
        if (chains.get(key) === tail) chains.delete(key);
    });
    return run;
}

// A record dasiiproxy did not make (no comment of ours) among A, AAAA, CNAME.
const handMade = (records) => records.some((r) => (r.type === 'A' || r.type === 'AAAA' || r.type === 'CNAME') && (r.type === 'CNAME' || r.comment !== COMMENT));

function createCloudflareClient({ getConfig, log, baseUrl = 'https://api.cloudflare.com/client/v4', timeoutMs = 15000 }) {
    const base = new URL(baseUrl);
    const transport = base.protocol === 'http:' ? http : https;

    // Resolves { status, json } (json is null when the body is not JSON).
    function call(method, apiPath, payload) {
        const data = payload ? JSON.stringify(payload) : null;
        return new Promise((resolve, reject) => {
            const req = transport.request(
                {
                    method,
                    hostname: base.hostname,
                    port: base.port || undefined,
                    path: base.pathname.replace(/\/$/, '') + apiPath,
                    timeout: timeoutMs,
                    headers: {
                        Authorization: `Bearer ${getConfig().cfApiToken}`,
                        ...(data ? { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(data) } : {}),
                    },
                },
                (res) => {
                    let body = '';
                    res.setEncoding('utf8');
                    res.on('data', (c) => {
                        if (body.length < MAX_BODY) body += c;
                    });
                    res.on('end', () => {
                        let json = null;
                        try {
                            json = JSON.parse(body);
                        } catch {
                            json = null;
                        }
                        resolve({ status: res.statusCode, json });
                    });
                }
            );
            req.on('timeout', () => req.destroy(new Error('timeout')));
            req.on('error', reject);
            req.end(data);
        });
    }

    const ok = (r) => r.status >= 200 && r.status < 300 && (!r.json || r.json.success !== false);
    const zonePath = (c) => `/zones/${encodeURIComponent(c.cfZoneId)}/dns_records`;

    // Records of exactly one name. The answer is filtered by name again, so
    // a "*." lookup can never act on the records of a real subdomain.
    async function list(c, name) {
        const r = await call('GET', `${zonePath(c)}?name=${encodeURIComponent(name)}`);
        if (!ok(r) || !r.json || !Array.isArray(r.json.result)) return { error: r.status };
        return { records: r.json.result.filter((rec) => rec && String(rec.name).toLowerCase() === name) };
    }

    const ready = (c) => Boolean(c.enableCloudflare && c.cfApiToken && c.cfZoneId && c.serverPublicIp);
    const canDelete = (c) => Boolean(c.enableCloudflare && c.cfApiToken && c.cfZoneId);
    const wildcardOf = (domain) => `*.${domain}`;
    const wantedOf = (c) => (c.serverPublicIpv6 ? [['A', c.serverPublicIp], ['AAAA', c.serverPublicIpv6]] : [['A', c.serverPublicIp]]);
    const asWildcard = (out) => out.map((o) => ({ ...o, wildcard: true }));
    const report = (out, name) => {
        for (const o of out) (o.action === 'failed' ? log.error : log.info)('[CLOUDFLARE]', o.action, o.type, name, o.status);
        return out;
    };

    // Creates or updates the records of one DNS name (a route's host or its
    // "*." wildcard): A to serverPublicIp (+ AAAA to serverPublicIpv6), proxied.
    const ensureName = (c, name) => serial(`${c.cfZoneId}|${name}`, () => ensureNameNow(c, name));
    const deleteName = (c, name) => serial(`${c.cfZoneId}|${name}`, () => deleteNameNow(c, name));

    async function ensureNameNow(c, name) {
        const out = [];
        try {
            const found = await list(c, name);
            if (found.error) {
                log.error('[CLOUDFLARE ERROR] list failed:', found.error);
                return [{ type: '*', action: 'failed', status: found.error }];
            }
            const foreign = handMade(found.records);
            for (const [type, content] of wantedOf(c)) {
                const existing = found.records.find((r) => r.type === type);
                if (foreign) {
                    out.push({ type, action: 'foreign', status: 200 }); // hand-made: leave it
                } else if (existing && existing.content === content) {
                    out.push({ type, action: 'kept', status: 200 });
                } else if (existing) {
                    if (!RECORD_ID.test(String(existing.id))) {
                        out.push({ type, action: 'failed', status: 0 });
                        continue;
                    }
                    const r = await call('PATCH', `${zonePath(c)}/${existing.id}`, { content });
                    out.push({ type, action: ok(r) ? 'updated' : 'failed', status: r.status });
                } else {
                    const r = await call('POST', zonePath(c), { type, name, content, proxied: true, comment: COMMENT });
                    out.push({ type, action: ok(r) ? 'created' : 'failed', status: r.status });
                }
            }
        } catch (err) {
            log.error('[CLOUDFLARE ERROR] request failed:', err.message);
            return [{ type: '*', action: 'failed', status: 0 }];
        }
        return report(out, name);
    }

    // Deletes the records of one DNS name that dasiiproxy created.
    async function deleteNameNow(c, name) {
        const out = [];
        try {
            const found = await list(c, name);
            if (found.error) {
                log.error('[CLOUDFLARE ERROR] list failed:', found.error);
                return [{ type: '*', action: 'failed', status: found.error }];
            }
            for (const rec of found.records) {
                if (rec.comment !== COMMENT) {
                    out.push({ type: rec.type, action: 'foreign', status: 200 });
                    continue;
                }
                if (!RECORD_ID.test(String(rec.id))) continue;
                const r = await call('DELETE', `${zonePath(c)}/${rec.id}`);
                out.push({ type: rec.type, action: ok(r) ? 'deleted' : 'failed', status: r.status });
            }
        } catch (err) {
            log.error('[CLOUDFLARE ERROR] request failed:', err.message);
            return [{ type: '*', action: 'failed', status: 0 }];
        }
        return report(out, name);
    }

    // catchAll: also the "*.<domain>" record with the same settings, so the
    // subdomains a catch-all route serves resolve to this server too.
    async function ensureRecords(domain, { catchAll = false } = {}) {
        const c = getConfig();
        if (!ready(c)) return [];
        const out = await ensureName(c, domain);
        if (catchAll) out.push(...asWildcard(await ensureName(c, wildcardOf(domain))));
        return out;
    }

    // The route is gone: its records go, and so does the wildcard
    // dasiiproxy made for it while it was a catch-all. Hand-made records stay.
    async function deleteRecords(domain) {
        const c = getConfig();
        if (!canDelete(c)) return [];
        const out = await deleteName(c, domain);
        out.push(...asWildcard(await deleteName(c, wildcardOf(domain))));
        return out;
    }

    // Catch-all turned on / off on a route that stays.
    async function ensureWildcard(domain) {
        const c = getConfig();
        return ready(c) ? asWildcard(await ensureName(c, wildcardOf(domain))) : [];
    }
    async function deleteWildcard(domain) {
        const c = getConfig();
        return canDelete(c) ? asWildcard(await deleteName(c, wildcardOf(domain))) : [];
    }

    // Zone security level ("Under Attack" mode). Values Cloudflare accepts:
    // off, essentially_off, low, medium, high, under_attack.
    const LEVELS = ['off', 'essentially_off', 'low', 'medium', 'high', 'under_attack'];
    const levelPath = (c) => `/zones/${encodeURIComponent(c.cfZoneId)}/settings/security_level`;
    const configured = (c) => Boolean(c.cfApiToken && c.cfZoneId);
    // Resolves the current level, or null when unknown.
    async function getSecurityLevel() {
        const c = getConfig();
        if (!configured(c)) return null;
        try {
            const r = await call('GET', levelPath(c));
            const v = ok(r) && r.json && r.json.result && r.json.result.value;
            return LEVELS.includes(v) ? v : null;
        } catch (err) {
            log.error('[CLOUDFLARE ERROR] security level read failed:', err.message);
            return null;
        }
    }
    // Resolves true when Cloudflare confirmed the new level.
    async function setSecurityLevel(value) {
        const c = getConfig();
        if (!configured(c) || !LEVELS.includes(value)) return false;
        try {
            const r = await call('PATCH', levelPath(c), { value });
            const done = ok(r) && r.json && r.json.result && r.json.result.value === value;
            (done ? log.info : log.error)('[CLOUDFLARE] security level', value, done ? 'set' : `failed (${r.status})`);
            return Boolean(done);
        } catch (err) {
            log.error('[CLOUDFLARE ERROR] security level write failed:', err.message);
            return false;
        }
    }

    // Read-only DNS check of one name: what ensureName would do.
    async function nameStatus(c, name) {
        const found = await list(c, name);
        if (found.error) return { state: 'failed', status: found.error, records: [] };
        const records = [];
        const foreign = handMade(found.records);
        for (const [type, content] of wantedOf(c)) {
            const e = found.records.find((r) => r.type === type);
            let state = 'ok';
            if (foreign) state = 'foreign';
            else if (!e) state = 'missing';
            else if (e.content !== content) state = 'differs';
            else if (e.proxied === false) state = 'proxiedOff';
            records.push({ type, state, content: e ? e.content : null, wanted: content });
        }
        const order = ['failed', 'missing', 'differs', 'proxiedOff', 'foreign', 'ok'];
        const worst = records.map((r) => r.state).sort((a, b) => order.indexOf(a) - order.indexOf(b))[0] || 'ok';
        return { state: worst, records };
    }

    // Read-only DNS check of one route: what ensureRecords would do.
    // state: ok | missing | differs | foreign | proxiedOff | failed | off
    // With catchAll the answer also has wildcard: { name, state, records }
    // for "*.<domain>"; the route's own state is that of its own records.
    async function dnsStatus(domain, { catchAll = false } = {}) {
        const c = getConfig();
        if (!ready(c)) return { domain, state: 'off', records: [] };
        try {
            const out = { domain, ...(await nameStatus(c, domain)) };
            if (catchAll) {
                const name = wildcardOf(domain);
                out.wildcard = { name, ...(await nameStatus(c, name)) };
            }
            return out;
        } catch (err) {
            log.error('[CLOUDFLARE ERROR] request failed:', err.message);
            return { domain, state: 'failed', status: 0, records: [] };
        }
    }

    // Generic call for other adapters (ban sync); never logs the token.
    const request = (method, apiPath, payload) => call(method, apiPath, payload);

    return { ensureRecords, deleteRecords, ensureWildcard, deleteWildcard, dnsStatus, getSecurityLevel, setSecurityLevel, request };
}

module.exports = { createCloudflareClient, COMMENT };
