'use strict';

// Cross-user leakage suite (W5). The most important test of multi-user mode.
//
// It reads docs/openapi.yaml (the `x-routes` table and the documented paths),
// builds two workspaces, A and B, with distinct and recognisable data, and
// then, for EVERY endpoint and every stream:
//   - calls it on B as A's owner, editor, viewer, A's API token, a user with
//     no workspace and nobody at all: the answer must be 401/403/404 and the
//     body must not contain anything of B
//   - calls it on A (reads as viewer, writes as owner with an empty body):
//     whatever the status, the body must not contain anything of B or of the
//     default workspace
//   - calls its legacy path as A's users: 401/403, nothing of the default
//     workspace
// plus mixed ids (A's URL, B's object ids), path traversal and id guessing,
// header / query / body tricks, export contents, and the live streams.
// Extra users of the default workspace (editor, viewer; v3.2.1) walk the
// same table: the default workspace by role, nothing of A, B or the platform.
// An endpoint that is in the route table or in the document but was not
// exercised here fails the build. The same table is walked once more with
// multi-user mode OFF: every multi-user endpoint must be 404 and the
// single-user login must work.

const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const http = require('http');
const { TABLE } = require('../src/admin/routes');
const { unseal } = require('../src/workspaces/export');
const { startApp, startUpstream, request, cfHeaders, admin, login, TEST_PASSWORD } = require('./helpers');

// ---- the API as documented
const openapi = fs.readFileSync(path.join(__dirname, '..', 'docs', 'openapi.yaml'), 'utf8');
const ROUTES = openapi
    .split('\n')
    .filter((l) => l.startsWith('  - { method: '))
    .map((l) => ({
        method: /method: (\w+)/.exec(l)[1],
        path: /path: '([^']+)'/.exec(l)[1],
        level: /level: (\w+)/.exec(l)[1],
        role: /role: (\w+)/.exec(l)[1],
        scoped: (/scoped: '([^']+)'/.exec(l) || [])[1] || null,
    }));
const DOCUMENTED = (() => {
    const out = new Set();
    let current = null;
    for (const line of openapi.split('\n')) {
        const p = /^ {2}(\/api\/[^\s:]*):(.*)$/.exec(line);
        if (p) {
            current = p[1];
            for (const m of ['get', 'post']) if (new RegExp(`\\b${m}:`).test(p[2])) out.add(`${m.toUpperCase()} ${current}`);
        } else if (/^ {2}\S/.test(line)) current = null;
        const m = /^ {4}(get|post|put|delete|patch):/.exec(line);
        if (m && current) out.add(`${m[1].toUpperCase()} ${current}`);
    }
    return out;
})();

// ---- fixtures
const B_NEEDLE = /beta-needle|BetaNeedle|203\.0\.113\.222|beta\.(owner|editor|viewer)|Beta Space/;
const DEFAULT_NEEDLE = /default-needle|DefaultNeedle|Default Space Rule/;
const A_NEEDLE = /alfa-needle|AlfaUA|203.0.113.111|198.51.100.111|alfa.(owner|editor|viewer)|Alfa Space|alfa.test/;
const PASS = 'correct horse battery staple';
let ctx;
let upstream;
let dash;
let A;
let B;
let outsider;
let D; // extra users of the default workspace
let aToken;
const covered = new Set();
let checks = 0;

const call = (headers, method, p, body, extra = {}) => request(dash, { method, path: p, headers: { ...(headers || {}), ...extra }, body: method === 'POST' ? (body === undefined ? {} : body) : undefined });
async function signIn(username, password) {
    const res = await request(dash, { method: 'POST', path: '/api/login', body: { username, password } });
    assert.equal(res.status, 200, `login ${username}: ${res.text}`);
    return { cookie: String(res.headers['set-cookie'][0]).split(';')[0], 'x-csrf-token': res.json.csrfToken };
}
async function makeUser(username, workspaceId, role) {
    const password = `Leak-suite-${username}-pw-1`;
    const r = await admin(ctx, 'POST', '/api/v1/users', { username, password, ...(workspaceId ? { workspaceId, role } : {}) });
    assert.equal(r.status, 200, r.text);
    return signIn(username, password);
}
async function makeWorkspace(name, tag, host) {
    const id = (await admin(ctx, 'POST', '/api/v1/workspaces', { name })).json.workspace.id;
    const base = `/api/v1/workspaces/${id}`;
    const ok = async (headers, method, p, body) => {
        const r = await call(headers, method, p, body);
        assert.equal(r.status, 200, `${method} ${p}: ${r.text.slice(0, 200)}`);
        return r.json;
    };
    await ok(ctx.authHeaders, 'POST', `${base}/vhosts/add`, { domain: host, port: upstream.port });
    await ok(ctx.authHeaders, 'POST', `${base}/routes/upstreams`, { domain: host, microcache: { enabled: true, ttl: 10 } });
    const w = { id, base, host, tag, rt: ctx.app.workspaces.get(id) };
    for (const role of ['owner', 'editor', 'viewer']) w[role] = await makeUser(`${tag}.${role}`, id, role);
    // Distinct data in every kind of store.
    await ok(w.owner, 'POST', `${base}/bans/add`, { target: tag === 'beta' ? '203.0.113.222' : '203.0.113.111', reason: `${tag}-needle-ban` });
    await ok(w.owner, 'POST', `${base}/rules`, { id: `${tag}-needle-rule`, name: `${tag}-needle rule`, mode: 'enforce', when: { all: [{ field: 'path', op: 'eq', value: `/${tag}-needle-blocked` }] }, action: { type: 'block', status: 403 } });
    await ok(w.owner, 'POST', `${base}/config`, { ipWhitelist: [tag === 'beta' ? '203.0.113.223' : '203.0.113.112'], webhooks: [{ id: `${tag}-needle-hook`, url: `https://hooks.${tag}-needle.test/in` }], notifications: { channels: [{ id: `${tag}-needle-ch`, type: 'webhook', url: `https://notify.${tag}-needle.test/in` }] } });
    await ok(w.owner, 'POST', `${base}/secrets`, { name: 'cfApiToken', value: `${tag}-needle-cf-token-0000000000` });
    await ok(w.owner, 'POST', `${base}/secrets`, { name: 'notifyWebhookSecret', value: `${tag}-needle-webhook-secret` });
    await ok(w.owner, 'POST', `${base}/config`, { statusPage: { enabled: true, host: `status.${host}`, title: `${tag}-needle status`, routes: [host] }, customErrorPages: true });
    await ok(w.owner, 'POST', `${base}/error-pages`, { code: 403, html: `<h1>${tag}-needle-page</h1>` });
    w.token = (await ok(w.owner, 'POST', `${base}/tokens`, { name: `${tag}-needle-token`, scopes: ['admin'], role: 'owner' })).token;
    // Traffic: sessions, statistics, decisions, access log lines, a cache entry.
    const ua = tag === 'beta' ? 'Mozilla/5.0 BetaNeedleUA' : 'Mozilla/5.0 AlfaUA';
    const ip = tag === 'beta' ? '198.51.100.222' : '198.51.100.111';
    const hit = (p) => request(ctx.ports.proxy, { path: p, headers: cfHeaders(host, { 'user-agent': ua, 'cf-connecting-ip': ip }) });
    await hit(`/${tag}-needle-path`);
    await hit(`/${tag}-needle-path`);
    w.blocked = (await hit(`/${tag}-needle-blocked`)).headers['x-request-id'];
    w.sessionId = Object.values(w.rt.sessions.toObject())[0];
    w.clientIp = ip;
    // The platform owner looked at it once (admin access entry).
    await ok(ctx.authHeaders, 'GET', `${base}/access-logs`);
    return w;
}

const noLeak = (res, what, { alsoDefault = true } = {}) => {
    checks++;
    const text = `${res.text}\n${JSON.stringify(res.headers)}`;
    assert.equal(B_NEEDLE.test(text), false, `${what}: data of workspace B in the answer: ${(B_NEEDLE.exec(text) || [])[0]}`);
    assert.equal(text.includes(B.id), false, `${what}: the id of workspace B in the answer`);
    if (alsoDefault) assert.equal(DEFAULT_NEEDLE.test(text), false, `${what}: data of the default workspace in the answer: ${(DEFAULT_NEEDLE.exec(text) || [])[0]}`);
};
// For the default workspace's extra users: nothing of A or B.
const foreign = (res, what) => {
    checks++;
    const text = `${res.text}
${JSON.stringify(res.headers)}`;
    assert.equal(B_NEEDLE.test(text), false, `${what}: data of workspace B in the answer: ${(B_NEEDLE.exec(text) || [])[0]}`);
    assert.equal(A_NEEDLE.test(text), false, `${what}: data of workspace A in the answer: ${(A_NEEDLE.exec(text) || [])[0]}`);
    assert.equal(text.includes(B.id) || text.includes(A.id), false, `${what}: the id of another workspace in the answer`);
};

before(async () => {
    upstream = await startUpstream();
    ctx = await startApp({
        vhosts: () => ({ 'default-needle.test': String(upstream.port) }),
        config: { multiUser: { enabled: true, forcePasswordChange: false }, enableAccessLogs: true, discordWebhook: 'https://discord.com/api/webhooks/1/DefaultNeedleHook' },
        appOptions: { sseIntervalMs: 120, notifierPost: () => {}, webhookSend: (u, b, h, done) => done(null, 200) },
    });
    dash = ctx.ports.dashboard;
    await admin(ctx, 'POST', '/api/v1/rules', { id: 'default-needle-rule', name: 'Default Space Rule', when: { all: [{ field: 'host', op: 'eq', value: 'default-needle.test' }, { field: 'path', op: 'eq', value: '/default-needle-blocked' }] }, action: { type: 'block', status: 403 }, mode: 'enforce' });
    await admin(ctx, 'POST', '/api/v1/tokens', { name: 'default-needle-token', scopes: ['read'] });
    await request(ctx.ports.proxy, { path: '/default-needle-path', headers: cfHeaders('default-needle.test', { 'user-agent': 'Mozilla/5.0 DefaultNeedleUA', 'cf-connecting-ip': '198.51.100.99' }) });
    A = await makeWorkspace('Alfa Space', 'alfa', 'alfa.test');
    B = await makeWorkspace('Beta Space', 'beta', 'beta-needle.test');
    outsider = await makeUser('no.workspace', null, null);
    D = { editor: await makeUser('dflt.editor', 'default', 'editor'), viewer: await makeUser('dflt.viewer', 'default', 'viewer') };
    aToken = { authorization: `Bearer ${A.token}` };
});
after(async () => {
    await ctx.close();
    await upstream.close();
});

test('the documented API and the route table are the same set of endpoints', () => {
    assert.equal(ROUTES.length, TABLE.length);
    const expected = new Set();
    for (const r of ROUTES) {
        expected.add(`${r.method} ${r.path}`);
        if (r.scoped) expected.add(`${r.method} ${r.scoped}`);
        const e = TABLE.find((x) => x.key === `${r.method} ${r.path}`);
        assert.ok(e, `${r.method} ${r.path} is documented but not a route`);
        assert.deepEqual([r.level, r.role], [e.level, e.role || 'none']);
    }
    assert.deepEqual([...DOCUMENTED].filter((k) => !expected.has(k)), [], 'documented paths missing from x-routes');
    assert.deepEqual([...expected].filter((k) => !DOCUMENTED.has(k)), [], 'x-routes without a documented path');
});

test('every workspace endpoint: nothing of B through B, through A or through the legacy path', async () => {
    const actors = [['owner', A.owner], ['editor', A.editor], ['viewer', A.viewer], ['outsider', outsider]];
    for (const r of ROUTES.filter((x) => x.level === 'workspace')) {
        if (r.path === '/api/events') continue; // streams have their own test
        const key = `${r.method} ${r.path}`;
        const onB = r.scoped.replace('{id}', B.id);
        const onA = r.scoped.replace('{id}', A.id);
        // B's workspace, as everybody who is not in B.
        for (const [name, headers] of actors) {
            const res = await call(headers, r.method, onB);
            assert.equal(res.status, 404, `${name} of A on B: ${key} -> ${res.status}`);
            assert.equal(res.json.code, 'workspace.notFound');
            noLeak(res, `${name} ${key} on B`);
        }
        for (const [name, headers] of [['token of A', aToken], ['nobody', null]]) {
            const res = await call(headers, r.method, onB);
            assert.equal(res.status, 401, `${name} on B: ${key} -> ${res.status}`);
            noLeak(res, `${name} ${key} on B`);
        }
        // A's own workspace: reads as the viewer, writes as the owner with an empty body.
        const own = await call(r.method === 'GET' ? A.viewer : A.owner, r.method, onA);
        assert.ok(own.status < 500, `${key} on A -> ${own.status} ${own.text.slice(0, 150)}`);
        // Global bans of the platform are shown (target and expiry only); nothing else of the default workspace.
        noLeak(own, `${key} on A`);
        const viaToken = await call(aToken, r.method, onA);
        assert.ok(viaToken.status < 500, `${key} on A by token -> ${viaToken.status}`);
        noLeak(viaToken, `${key} on A by token`);
        // The legacy path is the default workspace: closed to all of them.
        for (const [name, headers] of actors) {
            const res = await call(headers, r.method, r.path);
            assert.equal(res.status, 403, `${name} on legacy ${key} -> ${res.status}`);
            noLeak(res, `${name} legacy ${key}`);
        }
        for (const headers of [aToken, null]) {
            const res = await call(headers, r.method, r.path);
            assert.equal(res.status, 401, `legacy ${key} without a session -> ${res.status}`);
            noLeak(res, `legacy ${key}`);
        }
        covered.add(key);
    }
    // After all those empty-bodied writes B is exactly as it was.
    assert.deepEqual(B.rt.ruleStore.get().rules.map((x) => x.id), ['beta-needle-rule']);
    assert.ok(B.rt.bans.isBanned('203.0.113.222'));
    assert.deepEqual(Object.keys(B.rt.vhosts.toJSON()), ['beta-needle.test']);
    assert.equal(B.rt.settings.get().cfApiToken, 'beta-needle-cf-token-0000000000');
});

test('platform, management and account endpoints: closed or own data only', async () => {
    const users = [['owner', A.owner], ['editor', A.editor], ['viewer', A.viewer], ['outsider', outsider]];
    for (const r of ROUTES.filter((x) => x.level === 'platform')) {
        for (const [name, headers] of users) {
            const res = await call(headers, r.method, r.path);
            assert.equal(res.status, 403, `${name}: ${r.method} ${r.path} -> ${res.status}`);
            noLeak(res, `${name} ${r.path}`);
        }
        for (const headers of [aToken, null]) assert.equal((await call(headers, r.method, r.path)).status, 401);
        // Not reachable under a workspace either.
        const under = `/api/v1/workspaces/${A.id}${r.path.replace(/^\/api(\/v1)?/, '')}`;
        const res = await call(A.owner, r.method, under);
        assert.ok([404, 405].includes(res.status), `${under} -> ${res.status}`);
        noLeak(res, under);
        covered.add(`${r.method} ${r.path}`);
    }
    const body = { id: 'owner', username: 'beta.owner', name: 'x', role: 'owner', status: 'disabled', password: 'A-strong-password-1234', passphrase: PASS, export: 'x', url: '' };
    for (const r of ROUTES.filter((x) => x.level === 'manage')) {
        const key = `${r.method} ${r.path}`;
        if (key === 'POST /api/v1/me/logout-all') continue; // exercised at the end
        if (r.path.includes('{id}')) {
            // On B: no such workspace for anyone of A.
            for (const [name, headers] of users) {
                const res = await call(headers, r.method, r.path.replace('{id}', B.id), body);
                assert.ok(res.status === 404 || (res.status === 403 && r.role === 'platform' && name === 'never'), `${name}: ${key} on B -> ${res.status}`);
                noLeak(res, `${name} ${key} on B`);
            }
            for (const headers of [aToken, null]) {
                const res = await call(headers, r.method, r.path.replace('{id}', B.id), body);
                assert.equal(res.status, 401, `${key} on B without a session`);
                noLeak(res, `${key} on B`);
            }
            // On A: by role; never anything of B.
            for (const [name, headers] of users.slice(0, 3)) {
                const res = await call(headers, r.method, r.path.replace('{id}', A.id), r.path.endsWith('/members/set') || r.path.endsWith('/members/remove') ? { username: 'beta.owner', role: 'bogus' } : { passphrase: PASS });
                const allowed = r.role !== 'platform' && ({ viewer: 1, editor: 2, owner: 3 }[name] >= { viewer: 1, editor: 2, owner: 3 }[r.role]);
                if (!allowed) assert.equal(res.status, 403, `${name}: ${key} on A -> ${res.status}`);
                else assert.ok(res.status < 500);
                if (key === 'POST /api/v1/workspaces/{id}/export' && res.status === 200) {
                    // An export is sealed; opened, it holds A and nothing else.
                    const doc = JSON.stringify(unseal(res.json.export, PASS));
                    assert.equal(B_NEEDLE.test(doc) || DEFAULT_NEEDLE.test(doc) || doc.includes(B.id), false, 'the export of A contains foreign data');
                    // A workspace member's export never carries secrets in plain text.
                    assert.doesNotMatch(doc, /alfa-needle-cf-token/);
                    assert.match(doc, /alfa-needle-rule/);
                } else noLeak(res, `${name} ${key} on A`);
            }
            // The default workspace is not theirs.
            const def = await call(A.owner, r.method, r.path.replace('{id}', 'default'), body);
            assert.ok([403, 404].includes(def.status), `${key} on default -> ${def.status}`);
            noLeak(def, `${key} on default`);
        } else if (r.role === 'platform') {
            for (const [name, headers] of users) {
                const res = await call(headers, r.method, `${r.path}${r.method === 'GET' ? '?username=beta.owner&limit=500' : ''}`, body);
                assert.equal(res.status, 403, `${name}: ${key} -> ${res.status}`);
                noLeak(res, `${name} ${key}`);
            }
            assert.equal((await call(null, r.method, r.path, body)).status, 401);
        } else {
            // Personal: answers about the caller only.
            for (const [name, headers] of users) {
                const res = await call(headers, r.method, r.path, body);
                assert.equal(res.status, 200, `${name}: ${key} -> ${res.status}`);
                noLeak(res, `${name} ${key}`);
            }
            assert.equal((await call(null, r.method, r.path)).status, 401);
        }
        assert.ok([401, 403].includes((await call(aToken, r.method, r.path.replace('{id}', A.id), body)).status), `${key} accepted a token`);
        covered.add(key);
    }
    assert.equal(ctx.app.registry.findUser('beta.owner').status, 'active', 'a refused request changed a user');
    assert.deepEqual(ctx.app.registry.membersOf(A.id).length, 3);

    // Account and public routes: about the caller only. Run with a throwaway user,
    // because some of them end the session.
    const tmp = await makeUser('leak.tmp', A.id, 'viewer');
    for (const r of ROUTES.filter((x) => x.level === 'public' || x.level === 'account')) {
        const key = `${r.method} ${r.path}`;
        if (key === 'POST /api/logout' || key === 'POST /api/password') continue;
        const res = await call(tmp, r.method, r.path, { username: 'beta.owner', password: 'wrong', code: '000000' });
        noLeak(res, key);
        assert.ok(res.status < 500);
        covered.add(key);
    }
    for (const key of ['POST /api/password', 'POST /api/v1/me/logout-all', 'POST /api/logout']) {
        const h = await signIn('leak.tmp', 'Leak-suite-leak.tmp-pw-1');
        const res = await call(h, 'POST', key.split(' ')[1], { currentPassword: 'wrong', newPassword: 'x' });
        noLeak(res, key);
        covered.add(key);
    }
    // Login never says whether a user of another workspace exists.
    const known = await request(dash, { method: 'POST', path: '/api/login', body: { username: 'beta.owner', password: 'wrong-password' } });
    const unknown = await request(dash, { method: 'POST', path: '/api/login', body: { username: 'beta.nobody', password: 'wrong-password' } });
    assert.deepEqual([known.status, known.json], [unknown.status, unknown.json]);
});

test('mixed ids: the URL of A with object ids of B finds nothing and changes nothing', async () => {
    const a = A.base;
    const tries = [
        ['POST', '/rules/delete', { id: 'beta-needle-rule' }],
        ['POST', '/rules/update', { id: 'beta-needle-rule', name: 'taken', when: { all: [{ field: 'path', op: 'eq', value: '/' }] }, action: { type: 'log' } }],
        ['POST', '/rules/toggle', { id: 'beta-needle-rule', enabled: false }],
        ['POST', '/rules/reorder', { order: ['beta-needle-rule'] }],
        ['POST', '/bans/remove', { target: '203.0.113.222' }],
        ['POST', '/tokens/revoke', { id: B.rt.tokens.list()[0].id }],
        ['POST', '/cache/purge', { domain: 'beta-needle.test' }],
        ['POST', '/routes/options', { domain: 'beta-needle.test', options: { maintenance: true } }],
        ['POST', '/routes/upstreams', { domain: 'beta-needle.test', compress: true }],
        ['POST', '/routes/canary', { domain: 'beta-needle.test', action: 'abort' }],
        ['POST', '/cloudflare/dns/sync', { domain: 'beta-needle.test' }],
        ['POST', '/certs/delete', { name: 'beta-needle.test' }],
        ['POST', '/error-pages', { code: 9999 }],
        ['POST', '/decisions/test', { ip: '198.51.100.1', host: 'beta-needle.test', url: '/beta-needle-blocked' }],
        ['POST', '/rules/test', { request: { ip: '198.51.100.1', host: 'beta-needle.test', url: '/beta-needle-blocked' } }],
        ['POST', '/rules', { id: 'reach', name: 'reach', scope: { hosts: ['beta-needle.test'] }, when: { all: [{ field: 'path', op: 'eq', value: '/' }] }, action: { type: 'log' } }],
        ['POST', '/rules', { id: 'reach2', name: 'reach', when: { all: [{ field: 'path', op: 'eq', value: '/x' }] }, action: { type: 'route', to: 'beta-needle.test' } }],
        ['POST', '/config', { statusPage: { enabled: true, host: 'status2.beta-needle.test', routes: ['beta-needle.test'] } }],
        ['POST', '/config/apply', { doc: { dasiiproxy: 'workspace-config', vhosts: { 'beta-needle.test': '1' } } }],
        ['GET', `/decision?id=${B.blocked}`],
        ['GET', `/sessions/logs?sid=${B.sessionId}`],
        ['GET', `/sessions/list?search=${B.sessionId}`],
        ['GET', `/sessions/list?search=BetaNeedle`],
        ['GET', `/decisions?search=beta-needle&limit=200`],
        // Paged reads (Yasaklar, Kayıtlar): the same data, one page at a time.
        ['GET', `/decisions?search=beta-needle&page=1&pageSize=200`],
        ['GET', '/bans?search=203.0.113.222&page=1&pageSize=200'],
        ['GET', '/bans?search=beta-needle&page=1'],
        ['GET', '/access-logs?search=beta-needle&page=1&pageSize=200'],
        ['GET', `/score?ip=${B.clientIp}`],
        ['GET', '/rules/version?version=1'],
    ];
    for (const [method, p, body] of tries) {
        const res = await call(A.owner, method, `${a}${p}`, body);
        // A what-if answer repeats the host the caller typed; it must say "unknown host" and nothing more.
        if (p === '/decisions/test' || p === '/rules/test') assert.equal(/needle-rule|needle-ban|"port"|BetaNeedle/.test(res.text) || res.text.includes(B.id), false, `${p} described a host of B`);
        else noLeak(res, `${method} ${p}`);
        // Reads come back empty, writes are refused.
        if (method === 'POST' && !['/decisions/test', '/rules/test'].includes(p)) assert.ok(res.status >= 400 && res.status < 500, `${p} -> ${res.status} ${res.text.slice(0, 120)}`);
        if (p.startsWith('/decision?') || p.startsWith('/score?')) assert.equal(res.status, 404, p);
        if (p.startsWith('/sessions/logs')) assert.deepEqual(res.json, []);
        if (p.startsWith('/sessions/list')) assert.equal(res.json.total, 0);
        if (p.includes('page=1')) assert.deepEqual([res.status, res.json.total], [200, 0], p);
        if (p === '/decisions/test' || p === '/rules/test') assert.deepEqual([res.json.action, res.json.reason], ['reject', 'host.unknown']);
    }
    // B is untouched: rule on, ban there, token valid, route as it was, cache entry kept.
    assert.equal(B.rt.ruleStore.get().rules[0].enabled, true);
    assert.ok(B.rt.bans.isBanned('203.0.113.222'));
    assert.deepEqual(B.rt.settings.get().ipWhitelist, ['203.0.113.223']);
    assert.equal((await request(dash, { path: `${B.base}/bans`, headers: { authorization: `Bearer ${B.token}` } })).status, 200);
    assert.equal(B.rt.vhosts.get('beta-needle.test').maintenance, false);
    assert.ok(ctx.app.workspaces && (await call(B.viewer, 'GET', `${B.base}/cache`)).json.entries >= 1, 'the cache entry of B is gone');
    assert.equal((await request(ctx.ports.proxy, { path: '/x', headers: cfHeaders('beta-needle.test') })).status, 200);
});

test('ban import and export: the own workspace bans only; B and the platform untouched', async () => {
    // A platform ban: A sees it read-only in GET /bans, but never exports or replaces it.
    assert.equal((await admin(ctx, 'POST', '/api/bans/add', { target: '192.0.2.77', reason: 'default-needle-ban' })).status, 200);
    try {
        const saved = await call(A.viewer, 'GET', `${A.base}/bans/export?format=json`);
        assert.equal(saved.status, 200);
        noLeak(saved, 'json export of A');
        assert.deepEqual(saved.json.bans.map((b) => b.target), ['203.0.113.111']);
        const csv = await call(A.viewer, 'GET', `${A.base}/bans/export?format=csv`);
        noLeak(csv, 'csv export of A');
        assert.equal(csv.text.includes('192.0.2.77'), false, 'a platform ban in the export of A');
        // Viewers may export, not import.
        for (const p of ['/bans/import', '/bans/import/preview']) assert.equal((await call(A.viewer, 'POST', `${A.base}${p}`, { content: 'target\n203.0.113.131' })).status, 403, p);
        // Targets that are banned in B or on the platform are plain new entries for A:
        // duplicates are counted against A's own bans only, and replace removes A's own only.
        const content = 'target,reason\n203.0.113.222,x\n192.0.2.77,y\n203.0.113.131,z\n';
        const pre = await call(A.editor, 'POST', `${A.base}/bans/import/preview`, { content, mode: 'replace' });
        assert.equal(pre.status, 200, pre.text);
        noLeak(pre, 'import preview on A');
        assert.deepEqual([pre.json.added, pre.json.duplicates, pre.json.removed], [3, 0, 1]);
        assert.ok(A.rt.bans.get('203.0.113.111'), 'the preview changed A');
        const imp = await call(A.editor, 'POST', `${A.base}/bans/import`, { content, mode: 'replace' });
        assert.equal(imp.status, 200, imp.text);
        noLeak(imp, 'import on A');
        assert.deepEqual(A.rt.bans.list().map((b) => b.target).sort(), ['192.0.2.77', '203.0.113.131', '203.0.113.222']);
        // B and the platform are as they were.
        assert.deepEqual(B.rt.bans.list().map((b) => b.target), ['203.0.113.222']);
        assert.equal(B.rt.bans.get('203.0.113.222').reason, 'beta-needle-ban');
        const platform = (await admin(ctx, 'GET', '/api/bans')).json;
        assert.equal(platform.find((b) => b.target === '192.0.2.77').reason, 'default-needle-ban');
        assert.equal(platform.some((b) => b.target === '203.0.113.131' || b.target === '203.0.113.222'), false);
        // The import is in A's audit log.
        const audit = (await call(A.owner, 'GET', `${A.base}/audit`)).json;
        assert.ok(audit.some((e) => e.event === 'ban.imported' && e.detail.added === 3 && e.detail.removed === 1));
        // Round trip: the saved export brings A back.
        const back = await call(A.owner, 'POST', `${A.base}/bans/import`, { content: saved.text, mode: 'replace' });
        assert.deepEqual([back.status, back.json.added, back.json.removed], [200, 1, 3]);
        assert.deepEqual(A.rt.bans.list().map((b) => [b.target, b.reason]), [['203.0.113.111', 'alfa-needle-ban']]);
    } finally {
        await admin(ctx, 'POST', '/api/bans/remove', { target: '192.0.2.77' });
    }
});

test('path traversal, id guessing, header, query and body tricks', async () => {
    const aId = A.id;
    const bId = B.id;
    const ids = [
        '..', '.', '%2e%2e', `..%2f${bId}`, `${aId}%2f..%2f${bId}`, `${bId}%00`, `${bId}%20`, bId.toUpperCase(), `%20${bId}`, `${bId}.`, `${bId};${aId}`, `${aId},${bId}`, `${bId}?x=`, `${bId}#`, 'default', 'DEFAULT',
        'ws_' + '0'.repeat(20), 'ws_' + 'f'.repeat(20), `${bId.slice(0, -1)}`, `${bId}0`, '*', 'null', 'undefined', '__proto__', 'constructor', '%2e%2e%2f%2e%2e%2fconfig.json',
    ];
    for (const who of [A.owner, A.viewer, aToken]) {
        for (const id of ids) {
            for (const tail of ['/access-logs', '/bans', '/config/export', '/export', '/sessions/logs?sid=x', '', '/admin-access', '/members']) {
                const method = tail === '/export' ? 'POST' : 'GET';
                const res = await call(who, method, `/api/v1/workspaces/${id}${tail}`, { passphrase: PASS });
                assert.ok([400, 401, 403, 404, 405].includes(res.status), `${id}${tail} -> ${res.status}`);
                noLeak(res, `id ${id}${tail}`);
            }
        }
    }
    // Dot segments are resolved before routing: this IS a request for B, and is refused as one.
    for (const p of [`/api/v1/workspaces/${aId}/../${bId}/bans`, `/api/v1/workspaces/${aId}/bans/../../${bId}/bans`, `/api/v1/workspaces/${aId}/./../${bId}/access-logs`, `/api/bans/../v1/workspaces/${bId}/bans`]) {
        const res = await call(A.owner, 'GET', p);
        assert.equal(res.status, 404, p);
        noLeak(res, p);
    }
    for (const p of [`/api/v1/workspaces/${aId}/..%2f${bId}/bans`, `/api/v1/workspaces/${aId}/bans%2f..%2f..%2f${bId}%2fbans`, `/api/v1/workspaces/${aId}//bans`, `/api/v1/workspaces//${bId}/bans`, `/api/v1/workspaces/${aId}/bans/`, `//api/v1/workspaces/${bId}/bans`]) {
        const res = await call(A.owner, 'GET', p);
        assert.ok(res.status >= 400 && res.status < 500, `${p} -> ${res.status}`);
        noLeak(res, p);
    }
    // Log, export and backup-like endpoints with file-ish parameters.
    const day = new Date().toISOString().slice(0, 10);
    for (const q of [`?file=../../${bId}/logs/access-${day}.log`, `?date=../../${bId}/logs/access-${day}`, `?workspace=${bId}`, `?id=${bId}`, `?workspaceId=${bId}`, `?dir=${encodeURIComponent(B.rt.logsDir())}`, `?path=${encodeURIComponent(path.join(B.rt.logsDir(), `access-${day}.log`))}`, '?sid=../../x', `?sid=${bId}`, '?page=1&limit=200', `?page=1&q=${bId}`, '?q=beta-needle&event=ban.*']) {
        for (const p of ['/access-logs', '/sessions/logs', '/audit', '/config/export', '/decisions', '/summary']) {
            const res = await call(A.owner, 'GET', `${A.base}${p}${q}`);
            assert.ok(res.status < 500, `${p}${q} -> ${res.status}`);
            noLeak(res, `${p}${q}`);
        }
    }
    // Headers that other stacks honour: none of them moves the request to B.
    const headers = { 'x-workspace': bId, 'x-workspace-id': bId, 'x-tenant': bId, 'x-original-url': `${B.base}/bans`, 'x-rewrite-url': `${B.base}/bans`, 'x-forwarded-uri': `${B.base}/bans`, 'x-forwarded-host': 'beta-needle.test', 'x-forwarded-prefix': B.base, 'x-http-method-override': 'GET', forwarded: `host=beta-needle.test`, referer: `http://x${B.base}/bans` };
    for (const p of ['/bans', '/summary', '/access-logs', '/config', '/vhosts', '/rules', '/sessions/list', '/audit', '/tokens']) {
        const res = await call(A.owner, 'GET', `${A.base}${p}`, undefined, headers);
        assert.equal(res.status, 200, p);
        noLeak(res, `headers on ${p}`);
    }
    const legacy = await call(A.owner, 'GET', '/api/bans', undefined, { ...headers, 'x-original-url': '/api/bans' });
    assert.equal(legacy.status, 403);
    // A workspace id in the body is not a workspace id.
    for (const [p, body] of [['/bans/add', { target: '203.0.113.240', workspaceId: bId, workspace: bId, id: bId }], ['/config', { ipWhitelist: ['203.0.113.241'], workspaceId: bId }], ['/export', { passphrase: PASS, workspaceId: bId, id: bId }]]) {
        const res = await call(A.owner, 'POST', `${A.base}${p}`, body);
        if (p === '/export') assert.equal(JSON.stringify(unseal(res.json.export, PASS)).includes('beta-needle'), false);
        else noLeak(res, `body id on ${p}`);
    }
    assert.equal(B.rt.bans.isBanned('203.0.113.240'), false);
    assert.equal(A.rt.bans.isBanned('203.0.113.240'), true);
    assert.deepEqual(B.rt.settings.get().ipWhitelist, ['203.0.113.223']);
    // A token of A in every place a credential could go, on B.
    for (const h of [{ authorization: `Bearer ${A.token}` }, { authorization: `bearer ${A.token}`, cookie: 'dasii_sid=x' }, { 'x-api-key': A.token }, { cookie: `dasii_sid=${A.token}` }]) {
        const res = await call(h, 'GET', `${B.base}/bans`);
        assert.equal(res.status, 401);
        noLeak(res, 'token of A on B');
    }
    assert.equal((await call(null, 'GET', `${B.base}/bans?token=${A.token}&access_token=${A.token}`)).status, 401);
    // The files of B are where the layout says, and no API of A reads from there.
    assert.equal(fs.existsSync(path.join(B.rt.ctx.dir, 'logs', `access-${day}.log`)), true);
});

test('streams: the events of a workspace and nothing else; no stream for outsiders', async () => {
    const streams = ROUTES.filter((r) => r.path === '/api/events');
    assert.equal(streams.length, 1);
    const open = (headers, p) =>
        new Promise((resolve, reject) => {
            const req = http.request({ host: '127.0.0.1', port: dash, path: p, headers: headers || {} }, (res) => {
                let text = '';
                res.on('data', (c) => (text += c));
                resolve({ status: res.statusCode, req, text: () => text });
            });
            req.on('error', reject);
            req.end();
        });
    for (const r of streams) {
        const onA = r.scoped.replace('{id}', A.id);
        const onB = r.scoped.replace('{id}', B.id);
        for (const [who, headers] of [['viewer', A.viewer], ['token', aToken]]) {
            const s = await open(headers, onA);
            assert.equal(s.status, 200, who);
            // Things happen in B and in the default workspace while A listens.
            await request(ctx.ports.proxy, { path: '/beta-needle-blocked', headers: cfHeaders('beta-needle.test', { 'user-agent': 'Mozilla/5.0 BetaNeedleUA', 'cf-connecting-ip': '198.51.100.222' }) });
            await request(ctx.ports.proxy, { path: '/default-needle-blocked', headers: cfHeaders('default-needle.test', { 'user-agent': 'Mozilla/5.0 DefaultNeedleUA', 'cf-connecting-ip': '198.51.100.99' }) });
            await request(ctx.ports.proxy, { path: '/alfa-needle-blocked', headers: cfHeaders('alfa.test', { 'cf-connecting-ip': '198.51.100.111' }) });
            await new Promise((res) => setTimeout(res, 500));
            const text = s.text();
            s.req.destroy();
            assert.ok((text.match(/event: summary/g) || []).length >= 2, 'the stream did not push');
            assert.match(text, /alfa-needle-blocked/);
            noLeak({ text, headers: {} }, `stream of A (${who})`);
            assert.equal(/198\.51\.100\.222|198\.51\.100\.99/.test(text), false, 'a client of another workspace is in the stream');
        }
        for (const headers of [A.owner, A.editor, A.viewer, outsider]) {
            const s = await open(headers, onB);
            assert.equal(s.status, 404);
            s.req.destroy();
            const legacy = await open(headers, r.path);
            assert.equal(legacy.status, 403);
            legacy.req.destroy();
        }
        for (const headers of [aToken, null]) {
            const s = await open(headers, onB);
            assert.equal(s.status, 401);
            s.req.destroy();
        }
        covered.add(`${r.method} ${r.path}`);
    }
});

test('other surfaces: metrics, proxy answers, status and error pages, platform owner view', async () => {
    // /metrics is the platform's; a member's session or token does not open it (the request is not local: it carries a forwarding header).
    for (const h of [A.owner, aToken, {}]) {
        const res = await request(dash, { path: '/metrics', headers: { ...h, 'x-forwarded-for': '203.0.113.5' } });
        assert.equal(res.status, 401);
        noLeak(res, '/metrics');
    }
    const prom = (await request(dash, { path: '/metrics' })).text;
    // Per-host series exist for the default workspace's own hosts only.
    assert.equal(B_NEEDLE.test(prom) || /alfa/.test(prom), false, '/metrics names hosts or data of a workspace');
    // Visitors of A never see B's pages.
    const errA = await request(ctx.ports.proxy, { path: '/alfa-needle-blocked', headers: cfHeaders('alfa.test') });
    assert.match(errA.text, /alfa-needle-page/);
    noLeak(errA, 'error page of A', { alsoDefault: false });
    const statusA = await request(ctx.ports.proxy, { headers: cfHeaders('status.alfa.test') });
    assert.equal(statusA.status, 200);
    noLeak(statusA, 'status page of A');
    assert.equal((await request(ctx.ports.proxy, { path: '/status.json', headers: cfHeaders('status.alfa.test') })).json.routes.length, 1);
    // The default workspace (platform owner, legacy paths) does not show workspace data either:
    // the owner goes into a workspace to see it, and that is recorded.
    for (const p of ['/api/summary', '/api/bans', '/api/bans?page=1&pageSize=200', '/api/decisions?limit=200', '/api/decisions?page=1&pageSize=200', '/api/sessions', '/api/access-logs', '/api/access-logs?page=1&pageSize=200', '/api/v1/rules', '/api/vhosts', '/api/v1/tokens', '/api/metrics', '/api/v1/cache', '/api/v1/notify', '/api/config', '/api/v1/config/export', '/api/v1/routes', '/api/v1/score/top']) {
        const res = await admin(ctx, 'GET', p);
        assert.equal(res.status, 200, p);
        const hit = /beta-needle|BetaNeedle|203\.0\.113\.222|Beta Space|alfa-needle|alfa\.test/.exec(res.text) || (res.text.includes(B.id) ? { index: res.text.indexOf(B.id) } : null);
        assert.equal(hit, null, `${p} of the default workspace shows workspace data: ...${hit ? res.text.slice(Math.max(0, hit.index - 80), hit.index + 60) : ''}`);
    }
    const before = (await call(B.owner, 'GET', `${B.base}/admin-access?limit=500`)).json.entries.length;
    assert.equal((await admin(ctx, 'GET', `${B.base}/decisions`)).status, 200);
    assert.equal((await call(B.owner, 'GET', `${B.base}/admin-access?limit=500`)).json.entries.length, before + 1);
});

test('extra users of the default workspace: its data under their role, nothing of A or B, nothing of the platform', async () => {
    const RANK = { viewer: 1, editor: 2, owner: 3, platform: 4 };
    const may = (have, need) => RANK[have] >= RANK[need || 'platform'];
    const actors = [['editor', D.editor], ['viewer', D.viewer]];
    const body = { id: 'owner', username: 'beta.owner', name: 'x', role: 'owner', status: 'disabled', password: 'A-strong-password-1234', passphrase: PASS, export: 'x', url: '' };
    // Workspace routes: other workspaces do not exist for them; the default
    // workspace answers on its scoped and on its legacy path, by role.
    for (const r of ROUTES.filter((x) => x.level === 'workspace' && x.path !== '/api/events')) {
        const key = `${r.method} ${r.path}`;
        for (const [role, headers] of actors) {
            for (const w of [A, B]) {
                const res = await call(headers, r.method, r.scoped.replace('{id}', w.id));
                assert.equal(res.status, 404, `default ${role} on ${w.tag}: ${key} -> ${res.status}`);
                assert.equal(res.json.code, 'workspace.notFound');
                foreign(res, `default ${role} ${key} on ${w.tag}`);
            }
            for (const p of [r.scoped.replace('{id}', 'default'), r.path]) {
                const res = await call(headers, r.method, p);
                if (may(role, r.role)) assert.ok(res.status < 500 && res.status !== 401 && (res.json || {}).code !== 'workspace.notFound', `default ${role}: ${r.method} ${p} -> ${res.status} ${res.text.slice(0, 120)}`);
                else assert.equal(res.status, 403, `default ${role}: ${r.method} ${p} -> ${res.status}`);
                foreign(res, `default ${role} ${r.method} ${p}`);
            }
        }
    }
    // Platform routes: refused on the legacy path, absent under the default workspace.
    for (const r of ROUTES.filter((x) => x.level === 'platform')) {
        for (const [role, headers] of actors) {
            const res = await call(headers, r.method, r.path);
            assert.equal(res.status, 403, `default ${role}: ${r.method} ${r.path} -> ${res.status}`);
            foreign(res, `default ${role} ${r.path}`);
            const under = await call(headers, r.method, `/api/v1/workspaces/default${r.path.replace(/^\/api(\/v1)?/, '')}`);
            assert.ok([404, 405].includes(under.status), `${r.path} under default -> ${under.status}`);
        }
    }
    // Management: platform pages refused, other workspaces absent, owner-level routes of default refused.
    for (const r of ROUTES.filter((x) => x.level === 'manage')) {
        const key = `${r.method} ${r.path}`;
        if (key === 'POST /api/v1/me/logout-all') continue;
        for (const [role, headers] of actors) {
            if (r.path.includes('{id}')) {
                for (const w of [A, B]) {
                    const res = await call(headers, r.method, r.path.replace('{id}', w.id), body);
                    assert.equal(res.status, 404, `default ${role}: ${key} on ${w.tag} -> ${res.status}`);
                    foreign(res, `default ${role} ${key} on ${w.tag}`);
                }
                const res = await call(headers, r.method, r.path.replace('{id}', 'default'), body);
                if (r.role !== 'platform' && may(role, r.role)) assert.equal(res.status, 200, `default ${role}: ${key} on default -> ${res.status}`);
                else assert.equal(res.status, 403, `default ${role}: ${key} on default -> ${res.status}`);
                foreign(res, `default ${role} ${key} on default`);
            } else {
                const res = await call(headers, r.method, `${r.path}${r.method === 'GET' ? '?username=beta.owner&limit=500' : ''}`, body);
                assert.equal(res.status, r.role === 'platform' ? 403 : 200, `default ${role}: ${key} -> ${res.status}`);
                foreign(res, `default ${role} ${key}`);
            }
        }
    }
    assert.equal(ctx.app.registry.findUser('beta.owner').status, 'active');
    assert.equal(ctx.app.registry.findUser('admin').status, 'active');

    // Their view: the default workspace only, no platform facts or settings.
    const me = (await call(D.viewer, 'GET', '/api/v1/me')).json;
    assert.deepEqual([me.isPlatformAdmin, me.workspaces.map((w) => `${w.id}:${w.role}`)], [false, ['default:viewer']]);
    const allowed = ['ipWhitelist', 'rateLimit', 'rateLimitBanMultiplier', 'enableAccessLogs', 'enableCloudflare', 'statusPage', 'timezone', 'maintenanceMode', 'secrets'];
    for (const [role, headers] of actors) {
        const config = (await call(headers, 'GET', '/api/config')).json;
        assert.deepEqual(Object.keys(config).filter((k) => !allowed.includes(k)), [], `${role} sees platform settings`);
        assert.deepEqual(config.secrets, {});
        const summary = (await call(headers, 'GET', '/api/summary')).json;
        assert.equal(summary.uptime, undefined);
        assert.equal(summary.live.memory, undefined);
        assert.equal(summary.live.workers, null);
        assert.equal(summary.live.atr, null);
        assert.equal(summary.live.attack.override, null);
        assert.deepEqual(summary.posture, { score: null, checks: [] });
        assert.deepEqual(Object.keys(summary.config).filter((k) => !allowed.includes(k)), []);
        assert.deepEqual(Object.keys(summary.vhosts), ['default-needle.test']);
        assert.deepEqual(Object.keys(summary.live.health).filter((h) => h !== 'default-needle.test'), [], 'host health of another workspace in the default summary');
        const status = (await call(headers, 'GET', '/api/status')).json;
        assert.equal(status.uptime, undefined);
        assert.equal(status.totalMemory, undefined);
    }
    // The platform owner's own summary of the default workspace is scoped to its routes too (v3.2.0 fix).
    const ownerSummary = (await admin(ctx, 'GET', '/api/summary')).json;
    assert.deepEqual(Object.keys(ownerSummary.live.health).filter((h) => h !== 'default-needle.test'), []);
    assert.ok(ownerSummary.uptime >= 0);

    // In the default workspace the whitelist, bans, rules and settings are the
    // platform's global stores (they act on every workspace's traffic), and its
    // notification channels, certificates, Cloudflare and error pages are the
    // platform's: refused to its extra members whatever the role or body.
    const ruleBody = { id: 'reach-all', name: 'reach all', when: { all: [{ field: 'path', op: 'eq', value: '/alfa-needle-path' }] }, action: { type: 'block', status: 403 } };
    for (const [m, p, b] of [
        ['POST', '/api/whitelist/add', { ip: '203.0.113.250' }],
        ['POST', '/api/whitelist/delete', { ip: '203.0.113.99' }],
        ['POST', '/api/bans/add', { target: '203.0.113.251' }],
        ['POST', '/api/bans/remove', { target: '203.0.113.111' }],
        ['POST', '/api/bans/import', { content: 'target\n203.0.113.251' }],
        ['POST', '/api/bans/import', { content: 'target\n203.0.113.251', mode: 'replace' }],
        ['POST', '/api/bans/import/preview', { content: 'target\n203.0.113.251' }],
        ['POST', '/api/sessions/ban', { sid: 'x' }],
        ['POST', '/api/v1/rules', ruleBody],
        ['POST', '/api/v1/rules/update', { ...ruleBody, id: 'default-needle-rule' }],
        ['POST', '/api/v1/rules/delete', { id: 'default-needle-rule' }],
        ['POST', '/api/v1/rules/toggle', { id: 'default-needle-rule', enabled: false }],
        ['POST', '/api/v1/rules/toggle', { id: 'builtin:waf', enabled: false }],
        ['POST', '/api/v1/rules/reorder', { order: ['default-needle-rule'] }],
        ['POST', '/api/v1/rules/rollback', { version: 1 }],
        ['POST', '/api/config', { ipWhitelist: ['203.0.113.252'] }],
        ['POST', '/api/config', { wafMode: 'off' }],
        ['POST', '/api/v1/notify/test', { channel: 'x' }],
        ['POST', '/api/v1/error-pages', { code: 403, html: '<h1>x</h1>' }],
        ['GET', '/api/v1/notify'],
        ['GET', '/api/v1/certs'],
        ['GET', '/api/v1/cloudflare/dns'],
        ['GET', '/api/v1/cloudflare/bans'],
        ['GET', '/api/v1/error-pages'],
        ['GET', '/api/v1/attack'],
    ]) {
        for (const [role, headers] of actors) {
            for (const path0 of [p, `/api/v1/workspaces/default${p.replace(/^\/api(\/v1)?/, '')}`]) {
                const res = await call(headers, m, path0, b);
                assert.equal(res.status, 403, `default ${role}: ${m} ${path0} -> ${res.status}`);
            }
        }
    }
    assert.equal(ctx.app.settings.get().wafMode !== 'off', true);
    assert.equal(ctx.app.settings.get().ipWhitelist.includes('203.0.113.250'), false);
    const bans = (await admin(ctx, 'GET', '/api/bans')).text;
    assert.equal(bans.includes('203.0.113.251'), false);
    assert.deepEqual((await admin(ctx, 'GET', '/api/v1/rules')).json.rules.filter((r) => !String(r.id).startsWith('builtin:')).map((r) => [r.id, r.enabled]), [['default-needle-rule', true]]);
    // Traffic of A is untouched by anything they tried.
    assert.equal((await request(ctx.ports.proxy, { path: '/alfa-needle-path', headers: cfHeaders('alfa.test', { 'cf-connecting-ip': '198.51.100.5' }) })).status, 200);
    // What an editor of default can change: its own routes' options and cache.
    assert.equal((await call(D.editor, 'POST', '/api/v1/routes/options', { domain: 'default-needle.test', options: { compress: true } })).status, 200);
    assert.equal((await call(D.editor, 'POST', '/api/v1/routes/options', { domain: 'alfa.test', options: { maintenance: true } })).status >= 400, true);
    assert.equal((await call(D.editor, 'POST', '/api/v1/cache/purge', { domain: 'default-needle.test' })).status, 200);
    assert.equal((await call(D.viewer, 'POST', '/api/v1/routes/options', { domain: 'default-needle.test', options: { compress: false } })).status, 403);
    // Routes are the platform owner's, as everywhere (decision 2).
    assert.equal((await call(D.editor, 'POST', '/api/vhosts/add', { domain: 'sneaky.test', port: upstream.port })).status, 403);

    // A status page of another workspace is never logged in the default workspace.
    await request(ctx.ports.proxy, { headers: cfHeaders('status.alfa.test') });
    await request(ctx.ports.proxy, { path: '/status.json', headers: cfHeaders('status.beta-needle.test') });
    for (const p of ['/api/access-logs', '/api/access-logs?page=1&pageSize=200', '/api/decisions?limit=200', '/api/decisions?page=1&pageSize=200', '/api/sessions/list', '/api/metrics']) {
        for (const headers of [D.viewer, ctx.authHeaders]) {
            const res = await call(headers, 'GET', p);
            assert.equal(res.status, 200, p);
            assert.equal(/status\.(alfa|beta-needle)\.test/.test(res.text), false, `${p}: a status page request of another workspace is logged in default`);
            // The platform owner's numbers are the platform's (all workspaces); the members' are default's own.
            if (headers === D.viewer) foreign(res, `default ${p}`);
        }
    }

    // The live stream of the default workspace: its own events, no machine facts.
    const s = await new Promise((resolve, reject) => {
        const req = http.request({ host: '127.0.0.1', port: dash, path: '/api/events', headers: D.viewer }, (res) => {
            let text = '';
            res.on('data', (c) => (text += c));
            resolve({ status: res.statusCode, req, text: () => text });
        });
        req.on('error', reject);
        req.end();
    });
    assert.equal(s.status, 200);
    await request(ctx.ports.proxy, { path: '/beta-needle-blocked', headers: cfHeaders('beta-needle.test', { 'user-agent': 'Mozilla/5.0 BetaNeedleUA', 'cf-connecting-ip': '198.51.100.222' }) });
    await request(ctx.ports.proxy, { path: '/alfa-needle-blocked', headers: cfHeaders('alfa.test', { 'cf-connecting-ip': '198.51.100.111' }) });
    await request(ctx.ports.proxy, { path: '/default-needle-blocked', headers: cfHeaders('default-needle.test', { 'cf-connecting-ip': '198.51.100.99' }) });
    await new Promise((res) => setTimeout(res, 500));
    const text = s.text();
    s.req.destroy();
    assert.match(text, /default-needle-blocked/);
    assert.equal(/"memory"|"loadAvg"/.test(text), false, 'machine facts in the stream of a default member');
    foreign({ text, headers: {} }, 'stream of default (viewer)');

    // The platform owner stays the only owner of the default workspace.
    const members = (await admin(ctx, 'GET', '/api/v1/workspaces/default/members')).json;
    assert.deepEqual(members.roles, ['viewer', 'editor']);
    assert.deepEqual(members.members.map((m) => `${m.username}:${m.role}${m.locked ? ':locked' : ''}`), ['admin:owner:locked', 'dflt.editor:editor', 'dflt.viewer:viewer']);
    for (const [p, b, status] of [
        ['/api/v1/workspaces/default/members/set', { username: 'dflt.editor', role: 'owner' }, 409],
        ['/api/v1/workspaces/default/members/set', { username: 'admin', role: 'viewer' }, 404],
        ['/api/v1/workspaces/default/members/remove', { username: 'admin' }, 409],
        ['/api/v1/users/status', { id: 'owner', status: 'disabled' }, 409],
        ['/api/v1/users', { username: 'dflt.second.owner', password: 'A-strong-password-1234', workspaceId: 'default', role: 'owner' }, 409],
    ]) {
        const res = await admin(ctx, 'POST', p, b);
        assert.equal(res.status, status, `${p} ${JSON.stringify(b)} -> ${res.status}`);
    }
    assert.equal(ctx.app.registry.findUser('dflt.second.owner'), null, 'a refused role left an account behind');
    assert.equal(ctx.app.registry.roleOf('owner', 'default'), 'platform');
    assert.equal(ctx.app.registry.roleOf(ctx.app.registry.findUser('dflt.editor').id, 'default'), 'editor');

    // A disabled extra user is out at once and cannot sign in.
    const tmp = await makeUser('dflt.tmp', 'default', 'viewer');
    const tmpId = ctx.app.registry.findUser('dflt.tmp').id;
    assert.equal((await admin(ctx, 'POST', '/api/v1/users/status', { id: tmpId, status: 'disabled' })).status, 200);
    assert.equal((await call(tmp, 'GET', '/api/bans')).status, 401);
    assert.equal((await request(dash, { method: 'POST', path: '/api/login', body: { username: 'dflt.tmp', password: 'Leak-suite-dflt.tmp-pw-1' } })).status, 401);
});

test('coverage: every endpoint of the route table and of the document was exercised', () => {
    const all = ROUTES.map((r) => `${r.method} ${r.path}`);
    assert.deepEqual(all.filter((k) => !covered.has(k)), [], 'endpoints the leak suite did not cover');
    assert.equal(covered.size, TABLE.length);
    for (const e of TABLE) assert.ok(covered.has(e.key), `${e.key} is a route but was not covered`);
    assert.ok(checks > 1500, `only ${checks} leak checks ran`);
});

test('multi-user mode off: every multi-user endpoint is 404, data stays, single-user login works', async () => {
    assert.equal((await admin(ctx, 'POST', '/api/config', { multiUser: { enabled: false } })).status, 200);
    try {
        const owner = ctx.authHeaders;
        for (const r of ROUTES) {
            const scoped = r.scoped ? [r.scoped.replace('{id}', A.id), r.scoped.replace('{id}', 'default')] : [];
            const manage = r.level === 'manage' ? [r.path.replace('{id}', A.id)] : [];
            for (const p of [...scoped, ...manage]) {
                for (const headers of [owner, A.owner, aToken, null]) {
                    const res = await call(headers, r.method, p);
                    assert.equal(res.status, 404, `${r.method} ${p} -> ${res.status} with the mode off`);
                    assert.equal(res.json.code, 'notFound');
                    noLeak(res, `${p} (off)`);
                }
            }
        }
        // Users of workspaces are out; their sessions do not count.
        assert.equal((await call(A.owner, 'GET', '/api/session')).json.authenticated, false);
        assert.equal((await request(dash, { method: 'POST', path: '/api/login', body: { username: 'alfa.owner', password: 'Leak-suite-alfa.owner-pw-1' } })).status, 401);
        assert.equal((await call(A.owner, 'GET', '/api/bans')).status, 401);
        // So are the default workspace's extra users.
        assert.equal((await call(D.editor, 'GET', '/api/bans')).status, 401);
        assert.equal((await request(dash, { method: 'POST', path: '/api/login', body: { username: 'dflt.editor', password: 'Leak-suite-dflt.editor-pw-1' } })).status, 401);
        // The single-user login and API work as in 3.1.
        const session = (await request(dash, { path: '/api/session' })).json;
        assert.deepEqual(Object.keys(session).sort(), ['authenticated', 'csrfToken', 'passwordSet', 'totpEnabled']);
        const h = await login(ctx, TEST_PASSWORD);
        for (const r of ROUTES.filter((x) => x.level === 'workspace' && x.method === 'GET' && x.path !== '/api/events')) {
            const res = await request(dash, { path: r.path, headers: h });
            assert.ok(res.status === 200 || res.status === 400 || res.status === 404, `${r.path} -> ${res.status} for the owner with the mode off`);
            // The platform audit log names the accounts the owner made; everything else is the default workspace's own data.
            if (r.path !== '/api/audit') noLeak(res, `${r.path} (owner, off)`, { alsoDefault: false });
        }
        // Nothing was deleted and traffic keeps flowing for every workspace.
        assert.equal((await request(ctx.ports.proxy, { path: '/x', headers: cfHeaders('beta-needle.test') })).status, 200);
        assert.equal((await request(ctx.ports.proxy, { path: '/x', headers: cfHeaders('alfa.test') })).status, 200);
        assert.equal((await request(ctx.ports.proxy, { path: '/x', headers: cfHeaders('default-needle.test') })).status, 200);
        assert.equal(fs.existsSync(path.join(B.rt.ctx.dir, 'vhosts.json')), true);
        assert.ok(ctx.app.registry.findUser('beta.owner'));
    } finally {
        await admin(ctx, 'POST', '/api/config', { multiUser: { enabled: true, forcePasswordChange: false } });
    }
    // On again: the same accounts and workspaces are back.
    assert.equal((await request(dash, { method: 'POST', path: '/api/login', body: { username: 'alfa.owner', password: 'Leak-suite-alfa.owner-pw-1' } })).status, 200);
});
