'use strict';

// W3: workspace secrets, Cloudflare per workspace, notifications and
// webhooks per workspace, custom error pages, status pages, backups.

const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const http = require('http');
const { deriveKey, seal, open } = require('../src/workspaces/settings');
const cmds = require('../src/cli/commands');
const { startApp, startUpstream, request, cfHeaders, admin } = require('./helpers');

const TOKEN = { platform: 'platform-token-000000000000', A: 'alfa-token-AAAAAAAAAAAAAAAAAAAA', B: 'beta-token-BBBBBBBBBBBBBBBBBBBB' };
const ZONE = { platform: 'f'.repeat(32), A: 'a'.repeat(32), A2: 'c'.repeat(32), B: 'b'.repeat(32) };
const HOOK = { platform: 'https://discord.com/api/webhooks/100/platformPLATFORM', A: 'https://discord.com/api/webhooks/200/alfaALFAalfa', B: 'https://discord.com/api/webhooks/300/betaBETAbeta' };

let ctx;
let upstream;
let cf;
let dash;
let A;
let B;
const posts = []; // notifier deliveries: { url, body }
const hooks = []; // outbound webhook deliveries: { url, event }

// Records which token and zone every Cloudflare call used.
async function mockCloudflare() {
    const calls = [];
    const levels = new Map();
    const records = [];
    const server = http.createServer((req, res) => {
        let body = '';
        req.on('data', (c) => (body += c));
        req.on('end', () => {
            const url = new URL(req.url, 'http://x');
            const m = /^\/client\/v4\/zones\/([a-f0-9]{32})\/(.*)$/.exec(url.pathname);
            const token = String(req.headers.authorization || '').replace(/^Bearer /, '');
            const zone = m ? m[1] : null;
            calls.push({ token, zone, method: req.method, what: m ? m[2] : url.pathname, name: url.searchParams.get('name') || (body && JSON.parse(body).name) || null });
            const send = (status, obj) => {
                res.writeHead(status, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify(obj));
            };
            if (!m) return send(404, { success: false });
            if (m[2] === 'settings/security_level') {
                if (req.method === 'PATCH') levels.set(zone, JSON.parse(body).value);
                return send(200, { success: true, result: { value: levels.get(zone) || 'medium' } });
            }
            if (m[2] === 'dns_records' && req.method === 'GET') return send(200, { success: true, result: records.filter((r) => r.zone === zone && r.name === url.searchParams.get('name')) });
            if (m[2] === 'dns_records' && req.method === 'POST') {
                const rec = { id: String(records.length + 1).padStart(32, '0'), zone, ...JSON.parse(body) };
                records.push(rec);
                return send(200, { success: true, result: rec });
            }
            return send(200, { success: true, result: [] });
        });
    });
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    return { calls, levels, records, baseUrl: `http://127.0.0.1:${server.address().port}/client/v4`, close: () => new Promise((r) => server.close(r)) };
}

async function signIn(username, password) {
    const res = await request(dash, { method: 'POST', path: '/api/login', body: { username, password } });
    assert.equal(res.status, 200, res.text);
    return { cookie: String(res.headers['set-cookie'][0]).split(';')[0], 'x-csrf-token': res.json.csrfToken };
}
async function makeWorkspace(name, host) {
    const id = (await admin(ctx, 'POST', '/api/v1/workspaces', { name })).json.workspace.id;
    assert.equal((await admin(ctx, 'POST', `/api/v1/workspaces/${id}/vhosts/add`, { domain: host, port: upstream.port })).status, 200);
    const low = name.toLowerCase();
    const users = {};
    for (const role of ['owner', 'editor', 'viewer']) {
        const password = `Initial-${low}-${role}-pw-1`;
        assert.equal((await admin(ctx, 'POST', '/api/v1/users', { username: `${low}.${role}`, password, workspaceId: id, role })).status, 200);
        users[role] = await signIn(`${low}.${role}`, password);
    }
    return { id, host, base: `/api/v1/workspaces/${id}`, rt: ctx.app.workspaces.get(id), ...users };
}
const call = (headers, method, p, body) => request(dash, { method, path: p, headers: headers || {}, body: method === 'POST' ? body || {} : undefined });

before(async () => {
    upstream = await startUpstream();
    cf = await mockCloudflare();
    ctx = await startApp({
        vhosts: () => ({ 'default.test': String(upstream.port) }),
        config: { multiUser: { enabled: true, forcePasswordChange: false }, enableCloudflare: true, cfApiToken: TOKEN.platform, cfZoneId: ZONE.platform, discordWebhook: HOOK.platform, webhooks: [{ id: 'platform', url: 'https://hooks.platform.test/in', events: ['*'] }] },
        appOptions: {
            cloudflareBaseUrl: cf.baseUrl,
            notifierPost: (url, body) => posts.push({ url, body: JSON.stringify(body) }),
            webhookSend: (url, body, headers, done) => {
                hooks.push({ url, event: JSON.parse(body).event, data: JSON.parse(body).data });
                done(null, 200);
            },
        },
    });
    dash = ctx.ports.dashboard;
    A = await makeWorkspace('Alfa', 'a.test');
    B = await makeWorkspace('Beta', 'b.test');
});
after(async () => {
    await ctx.close();
    await upstream.close();
    await cf.close();
});

test('secrets: sealed per workspace, never shown to anyone, rotated in place', async () => {
    // Only the workspace owner (or the platform owner) may set a secret.
    for (const who of [A.editor, A.viewer]) assert.equal((await call(who, 'POST', `${A.base}/secrets`, { name: 'cfApiToken', value: TOKEN.A })).status, 403);
    assert.equal((await call(B.owner, 'POST', `${A.base}/secrets`, { name: 'cfApiToken', value: TOKEN.B })).status, 404);
    for (const bad of [{ name: 'dashboardPasswordHash', value: 'x'.repeat(40) }, { name: 'platformSecret', value: 'x'.repeat(40) }, { name: 'cfApiToken' }, { name: 'cfApiToken', value: 'short' }, { name: '__proto__', value: 'x' }]) {
        assert.equal((await call(A.owner, 'POST', `${A.base}/secrets`, bad)).status, 400, JSON.stringify(bad));
    }
    const set = await call(A.owner, 'POST', `${A.base}/secrets`, { name: 'cfApiToken', value: TOKEN.A });
    assert.equal(set.status, 200);
    assert.equal(set.text.includes(TOKEN.A), false);
    assert.deepEqual([set.json.secrets.cfApiToken.set, set.json.secrets.cfApiToken.last4], [true, 'AAAA']);
    assert.equal((await call(A.owner, 'POST', `${A.base}/secrets`, { name: 'discordWebhook', value: HOOK.A })).status, 200);
    assert.equal((await call(B.owner, 'POST', `${B.base}/secrets`, { name: 'cfApiToken', value: TOKEN.B })).status, 200);
    assert.equal((await call(B.owner, 'POST', `${B.base}/secrets`, { name: 'discordWebhook', value: HOOK.B })).status, 200);

    // Nobody can read a value back: not a member, not the owner, not the platform owner.
    const everywhere = [];
    for (const who of [A.owner, A.editor, A.viewer, ctx.authHeaders]) {
        for (const p of ['/config', '/summary', '/notify', '/cloudflare/bans', '/audit', '/tokens', '/config/export', '/posture']) everywhere.push((await call(who, 'GET', `${A.base}${p}`)).text);
    }
    everywhere.push((await admin(ctx, 'GET', '/api/v1/platform/audit?limit=500')).text, (await admin(ctx, 'GET', '/api/audit?limit=500')).text, (await admin(ctx, 'GET', '/api/v1/workspaces')).text, JSON.stringify(ctx.app.log.recent()));
    const blob = everywhere.join('\n');
    for (const secret of [TOKEN.A, TOKEN.B, HOOK.A, HOOK.B, ctx.app.getConfig().platformSecret]) assert.equal(blob.includes(secret), false, 'a secret value was returned');
    const view = (await admin(ctx, 'GET', `${A.base}/config`)).json.secrets;
    assert.deepEqual(Object.keys(view.cfApiToken).sort(), ['last4', 'set', 'source', 'updatedAt', 'usable']);
    // The audit log names the secret, not its value.
    const audit = (await call(A.owner, 'GET', `${A.base}/audit`)).json.filter((e) => e.event === 'secret.updated');
    assert.deepEqual(audit.map((e) => e.detail.name).sort(), ['cfApiToken', 'discordWebhook']);

    // On disk: sealed, 0600, and bound to this workspace and this name.
    const fileA = path.join(A.rt.ctx.dir, 'workspace-secrets.json');
    const rawA = fs.readFileSync(fileA, 'utf8');
    for (const secret of [TOKEN.A, HOOK.A]) assert.equal(rawA.includes(secret), false, 'a secret is stored in the clear');
    await call(A.owner, 'POST', `${A.base}/config`, { enableAccessLogs: true });
    assert.equal(fs.readFileSync(path.join(A.rt.ctx.dir, 'workspace.json'), 'utf8').includes(TOKEN.A), false);
    if (process.platform !== 'win32') assert.equal(fs.statSync(fileA).mode & 0o777, 0o600);
    const sealedA = JSON.parse(rawA).cfApiToken;
    const platformSecret = ctx.app.getConfig().platformSecret;
    assert.equal(open(deriveKey(platformSecret, A.id), 'cfApiToken', sealedA), TOKEN.A);
    assert.equal(open(deriveKey(platformSecret, B.id), 'cfApiToken', sealedA), null, 'another workspace key opened it');
    assert.equal(open(deriveKey(platformSecret, A.id), 'discordWebhook', sealedA), null, 'the value opened under another name');
    assert.equal(open(deriveKey('x'.repeat(43), A.id), 'cfApiToken', sealedA), null);
    assert.throws(() => deriveKey('short', A.id));
    assert.notDeepEqual(seal(deriveKey(platformSecret, A.id), 'cfApiToken', TOKEN.A), seal(deriveKey(platformSecret, A.id), 'cfApiToken', TOKEN.A), 'a fresh IV per seal');
    // A sealed value copied into another workspace's file does not work there.
    const fileB = path.join(B.rt.ctx.dir, 'workspace-secrets.json');
    const keepB = fs.readFileSync(fileB, 'utf8');
    fs.writeFileSync(fileB, JSON.stringify({ ...JSON.parse(keepB), cfApiToken: sealedA }));
    B.rt.settings.load();
    assert.equal(B.rt.settings.get().cfApiToken, undefined);
    assert.deepEqual([B.rt.settings.publicView().secrets.cfApiToken.set, B.rt.settings.publicView().secrets.cfApiToken.usable], [true, false]);
    fs.writeFileSync(fileB, keepB);
    B.rt.settings.load();
    assert.equal(B.rt.settings.get().cfApiToken, TOKEN.B);

    // Rotation replaces the value; removal clears it.
    const rotated = 'alfa-token-rotated-ZZZZZZZZ9999';
    assert.equal((await call(A.owner, 'POST', `${A.base}/secrets`, { name: 'cfApiToken', value: rotated })).json.secrets.cfApiToken.last4, '9999');
    assert.equal(A.rt.settings.get().cfApiToken, rotated);
    assert.equal((await call(A.owner, 'POST', `${A.base}/secrets`, { name: 'cfApiToken', value: '' })).json.secrets.cfApiToken.set, false);
    assert.equal((await call(A.owner, 'POST', `${A.base}/secrets`, { name: 'cfApiToken', value: TOKEN.A })).status, 200);
    // The platform's own secrets are not reachable through a workspace.
    assert.equal(A.rt.settings.get().dashboardPasswordHash, undefined);
    assert.equal(JSON.stringify(A.rt.settings.get()).includes(TOKEN.platform), false);
});

test('Cloudflare: every call uses the credentials of the workspace that owns the domain', async () => {
    assert.equal((await call(A.owner, 'POST', `${A.base}/config`, { enableCloudflare: true, cfZoneId: ZONE.A })).status, 200);
    assert.equal((await call(B.owner, 'POST', `${B.base}/config`, { enableCloudflare: true, cfZoneId: ZONE.B })).status, 200);
    cf.calls.length = 0;
    assert.equal((await call(A.owner, 'POST', `${A.base}/cloudflare/dns/sync`, { domain: 'a.test' })).status, 200);
    assert.equal((await call(B.owner, 'POST', `${B.base}/cloudflare/dns/sync`, { domain: 'b.test' })).status, 200);
    assert.equal((await admin(ctx, 'POST', '/api/v1/cloudflare/dns/sync', { domain: 'default.test' })).status, 200);
    assert.equal((await call(A.viewer, 'GET', `${A.base}/cloudflare/dns`)).status, 200);
    const by = (name) => cf.calls.filter((c) => c.name === name);
    assert.ok(by('a.test').length >= 2);
    assert.ok(by('a.test').every((c) => c.token === TOKEN.A && c.zone === ZONE.A), JSON.stringify(by('a.test')));
    assert.ok(by('b.test').every((c) => c.token === TOKEN.B && c.zone === ZONE.B), JSON.stringify(by('b.test')));
    assert.ok(by('default.test').every((c) => c.token === TOKEN.platform && c.zone === ZONE.platform));
    // No call mixed a token with another workspace's zone, in any direction.
    const pairs = new Set(cf.calls.map((c) => `${c.token}|${c.zone}`));
    assert.deepEqual([...pairs].sort(), [`${TOKEN.A}|${ZONE.A}`, `${TOKEN.B}|${ZONE.B}`, `${TOKEN.platform}|${ZONE.platform}`].sort());
    assert.deepEqual(cf.records.map((r) => `${r.name}@${r.zone}`).sort(), [`a.test@${ZONE.A}`, `b.test@${ZONE.B}`, `default.test@${ZONE.platform}`].sort());

    // A workspace cannot touch DNS for a domain it does not own.
    cf.calls.length = 0;
    for (const domain of ['b.test', 'default.test', 'nobody.test']) assert.equal((await call(A.owner, 'POST', `${A.base}/cloudflare/dns/sync`, { domain })).status, 404, domain);
    assert.equal(cf.calls.length, 0, 'a refused request still called Cloudflare');
    assert.equal((await call(A.editor, 'POST', `${A.base}/cloudflare/dns/sync`, { domain: 'a.test' })).status, 403);

    // Several zones in one workspace: the zone follows the domain.
    assert.equal((await admin(ctx, 'POST', `${A.base}/vhosts/add`, { domain: 'shop.other-a.test', port: upstream.port })).status, 200);
    assert.equal((await call(A.owner, 'POST', `${A.base}/config`, { cfZones: { 'other-a.test': ZONE.A2 } })).status, 200);
    cf.calls.length = 0;
    await call(A.owner, 'POST', `${A.base}/cloudflare/dns/sync`, { domain: 'shop.other-a.test' });
    assert.ok(cf.calls.length > 0 && cf.calls.every((c) => c.token === TOKEN.A && c.zone === ZONE.A2), JSON.stringify(cf.calls));
    for (const bad of [{ 'other-a.test': 'nope' }, { 'not a host': ZONE.A2 }, []]) assert.equal((await call(A.owner, 'POST', `${A.base}/config`, { cfZones: bad })).status, 400);
    // Assigning a route creates its record with the owning workspace's credentials (the admin did it, B's token paid).
    cf.calls.length = 0;
    assert.equal((await admin(ctx, 'POST', `${B.base}/vhosts/add`, { domain: 'new.b.test', port: upstream.port })).status, 200);
    await new Promise((r) => setTimeout(r, 100));
    assert.ok(cf.calls.length > 0 && cf.calls.every((c) => c.token === TOKEN.B && c.zone === ZONE.B), JSON.stringify(cf.calls));
    // Catch-all: the workspace member cannot switch it (no Cloudflare call); the
    // platform owner can, and the "*." record goes to the owning workspace's zone.
    cf.calls.length = 0;
    assert.equal((await call(A.owner, 'POST', `${A.base}/routes/upstreams`, { domain: 'a.test', catchAll: true })).status, 403);
    await new Promise((r) => setTimeout(r, 100));
    assert.equal(cf.calls.length, 0);
    assert.equal((await admin(ctx, 'POST', `${A.base}/routes/upstreams`, { domain: 'a.test', catchAll: true })).status, 200);
    for (let i = 0; i < 100 && !cf.records.some((r) => r.name === '*.a.test'); i++) await new Promise((r) => setTimeout(r, 20));
    assert.deepEqual(cf.records.filter((r) => r.name === '*.a.test').map((r) => r.zone), [ZONE.A]);
    assert.ok(cf.calls.length > 0 && cf.calls.every((c) => c.token === TOKEN.A && c.zone === ZONE.A), JSON.stringify(cf.calls));
    const wsDns = (await call(A.viewer, 'GET', `${A.base}/cloudflare/dns`)).json.routes.find((r) => r.domain === 'a.test');
    assert.equal(wsDns.wildcard.name, '*.a.test');
    cf.calls.length = 0;
    assert.equal((await admin(ctx, 'POST', `${A.base}/routes/upstreams`, { domain: 'a.test', catchAll: null })).status, 200);
    for (let i = 0; i < 100 && !cf.calls.some((c) => c.method === 'DELETE'); i++) await new Promise((r) => setTimeout(r, 20));
    assert.ok(cf.calls.some((c) => c.method === 'DELETE') && cf.calls.every((c) => c.token === TOKEN.A && c.zone === ZONE.A), JSON.stringify(cf.calls));
    // An editor allowed to edit upstreams may switch catch-all, but DNS
    // writes stay the owner's (like POST /cloudflare/dns/sync): no call.
    const wsCfg = ctx.app.settings.get().workspaces || {};
    ctx.app.settings.update({ workspaces: { ...wsCfg, usersMayEditUpstreams: true } });
    try {
        cf.calls.length = 0;
        assert.equal((await call(A.editor, 'POST', `${A.base}/routes/upstreams`, { domain: 'a.test', catchAll: true })).status, 200);
        await new Promise((r) => setTimeout(r, 150));
        assert.equal(cf.calls.length, 0, JSON.stringify(cf.calls));
        assert.equal((await admin(ctx, 'POST', `${A.base}/routes/upstreams`, { domain: 'a.test', catchAll: null })).status, 200);
        await new Promise((r) => setTimeout(r, 150));
    } finally {
        ctx.app.settings.update({ workspaces: wsCfg });
    }
    // Ban sync status and plan read the workspace's own bans with its own zone; dry run stays the default.
    assert.equal(B.rt.settings.get().cloudflareBanSync.mode, 'dry-run');
});

test('attack mode: Cloudflare "Under Attack" only for workspaces that asked, with their own credentials', async () => {
    assert.equal((await call(A.owner, 'POST', `${A.base}/config`, { attackCloudflare: true })).status, 200);
    assert.equal(B.rt.settings.get().attackCloudflare, false);
    cf.calls.length = 0;
    posts.length = 0;
    assert.equal((await admin(ctx, 'POST', '/api/v1/attack', { mode: 'on' })).status, 200);
    await new Promise((r) => setTimeout(r, 150));
    assert.equal(cf.levels.get(ZONE.A), 'under_attack');
    assert.equal(cf.levels.has(ZONE.B), false, 'a workspace that did not ask was switched');
    const level = cf.calls.filter((c) => c.what === 'settings/security_level');
    assert.ok(level.length >= 2 && level.every((c) => c.token === TOKEN.A && c.zone === ZONE.A), JSON.stringify(level));
    // Each workspace is told on its own channel; the platform on the platform's.
    const urls = posts.map((p) => p.url);
    for (const u of [HOOK.A, HOOK.B, HOOK.platform]) assert.equal(urls.filter((x) => x === u).length, 1, `${u}: ${urls.filter((x) => x === u).length}`);
    // Members cannot control attack mode; they can read the state.
    assert.ok([404, 405].includes((await call(A.owner, 'POST', `${A.base}/attack`, { mode: 'off' })).status));
    assert.equal((await call(A.owner, 'POST', '/api/v1/attack', { mode: 'off' })).status, 403);
    const state = (await call(A.viewer, 'GET', `${A.base}/attack`)).json;
    assert.equal(state.state, 'attack');
    assert.equal('history' in state || 'override' in state, false);
    // Ending the attack restores the level it had.
    assert.equal((await admin(ctx, 'POST', '/api/v1/attack', { mode: 'off' })).status, 200);
    await new Promise((r) => setTimeout(r, 150));
    assert.equal(cf.levels.get(ZONE.A), 'medium');
    await admin(ctx, 'POST', '/api/v1/attack', { mode: 'auto' });
});

test('notifications and webhooks: each workspace has its own channels and events', async () => {
    posts.length = 0;
    // Test message: goes to the caller workspace's webhook only.
    assert.equal((await call(A.editor, 'POST', `${A.base}/notify/test`, { channel: 'discord' })).status, 200);
    assert.deepEqual(posts.map((p) => p.url), [HOOK.A]);
    assert.equal((await admin(ctx, 'POST', '/api/v1/notify/test', { channel: 'discord' })).status, 200);
    assert.deepEqual(posts.map((p) => p.url), [HOOK.A, HOOK.platform]);
    // Channel URLs are not shown to viewers and tokens; the status never has them.
    assert.equal((await call(A.viewer, 'GET', `${A.base}/notify`)).text.includes('discord.com'), false);

    // Admin access to logs: the workspace owner is told, on the workspace's channel.
    posts.length = 0;
    await admin(ctx, 'GET', `${A.base}/access-logs`);
    assert.deepEqual(posts.map((p) => p.url), [HOOK.A]);
    assert.match(posts[0].body, /Platform Yöneticisi/);
    assert.equal(posts[0].body.includes('b.test') || posts[0].body.includes('Beta'), false);
    // Not for non-log pages, not for members, and not when switched off.
    await admin(ctx, 'GET', `${A.base}/bans`);
    await call(A.owner, 'GET', `${A.base}/access-logs`);
    assert.equal(posts.length, 1);
    assert.equal((await call(A.owner, 'POST', `${A.base}/config`, { notifyAdminAccess: false })).status, 200);
    await admin(ctx, 'GET', `${A.base}/decisions`);
    assert.equal(posts.length, 1);
    // ...but the trail itself is always written.
    assert.equal((await call(A.owner, 'GET', `${A.base}/admin-access`)).json.entries[0].detail.path, '/decisions');
    await call(A.owner, 'POST', `${A.base}/config`, { notifyAdminAccess: true });

    // Outbound webhooks: a workspace's hook gets that workspace's events only.
    assert.equal((await call(A.owner, 'POST', `${A.base}/config`, { webhooks: [{ id: 'alfa', url: 'https://hooks.alfa.test/in', events: ['*'] }] })).status, 200);
    assert.equal((await call(A.editor, 'POST', `${A.base}/config`, { webhooks: [] })).status, 403, 'webhooks send data out: owner only');
    hooks.length = 0;
    assert.equal((await call(A.editor, 'POST', `${A.base}/bans/add`, { target: '203.0.113.150', reason: 'alfa-hook' })).status, 200);
    assert.equal((await call(B.editor, 'POST', `${B.base}/bans/add`, { target: '203.0.113.151', reason: 'beta-hook' })).status, 200);
    assert.equal((await admin(ctx, 'POST', '/api/bans/add', { target: '203.0.113.152', reason: 'platform-hook' })).status, 200);
    await new Promise((r) => setTimeout(r, 50));
    const alfa = hooks.filter((h) => h.url.startsWith('https://hooks.alfa.test'));
    const platform = hooks.filter((h) => h.url.startsWith('https://hooks.platform.test'));
    assert.deepEqual(alfa.map((h) => [h.event, h.data.target]), [['ban.created', '203.0.113.150']]);
    assert.equal(JSON.stringify(platform).includes('203.0.113.150') || JSON.stringify(platform).includes('203.0.113.151'), false, 'a workspace event reached the platform hook');
    assert.ok(platform.some((h) => h.data.target === '203.0.113.152'));
    assert.equal(JSON.stringify(alfa).includes('203.0.113.152'), false);
    const shown = (await call(A.owner, 'GET', `${A.base}/webhooks`)).json.hooks[0].url;
    assert.ok(shown.startsWith('https://hooks.alfa.test') && !shown.includes('/in'), shown);
    await admin(ctx, 'POST', '/api/bans/remove', { target: '203.0.113.152' });
});

test('error pages: a workspace page for its own hosts, the platform page for everyone else', async () => {
    const block = (id) => ({ id, name: id, mode: 'enforce', when: { all: [{ field: 'path', op: 'eq', value: '/blocked' }] }, action: { type: 'block', status: 403 } });
    assert.equal((await call(A.editor, 'POST', `${A.base}/rules`, block('a-block'))).status, 200);
    assert.equal((await call(B.editor, 'POST', `${B.base}/rules`, block('b-block'))).status, 200);
    const page = '<!doctype html><html><body><h1>Alfa custom page</h1><p>{{requestId}} {{host}}</p></body></html>';
    assert.equal((await call(A.viewer, 'POST', `${A.base}/error-pages`, { code: 403, html: page })).status, 403);
    assert.equal((await call(A.editor, 'POST', `${A.base}/error-pages`, { code: 403, html: page })).status, 200);
    // Stored but not used until the workspace switches custom pages on.
    assert.match((await request(ctx.ports.proxy, { path: '/blocked', headers: cfHeaders('a.test') })).text, /Request ID/);
    assert.equal((await call(A.owner, 'POST', `${A.base}/config`, { customErrorPages: true })).status, 200);
    const a = await request(ctx.ports.proxy, { path: '/blocked', headers: cfHeaders('a.test', { 'user-agent': 'Mozilla/5.0 <script>x</script>' }) });
    assert.equal(a.status, 403);
    assert.match(a.text, /Alfa custom page/);
    assert.ok(a.text.includes(a.headers['x-request-id']) && a.text.includes('a.test'));
    assert.match(a.headers['content-security-policy'], /default-src 'none'/);
    // Another workspace and the default workspace still get the platform page.
    for (const host of ['b.test']) {
        const r = await request(ctx.ports.proxy, { path: '/blocked', headers: cfHeaders(host) });
        assert.equal(r.status, 403);
        assert.equal(r.text.includes('Alfa custom page'), false);
    }
    // A code without a custom page falls back to the platform's.
    assert.equal((await request(ctx.ports.proxy, { path: '/', headers: cfHeaders('nobody.a.test') })).text.includes('Alfa custom page'), false);
    // Only static HTML, only known codes, bounded size.
    for (const html of ['<script>alert(1)</script>', '<img src="https://evil.test/x.png">', '<a href="//evil.test">x</a>', '<p onclick="x()">x</p>', '<form action="/x"></form>', '<iframe></iframe>', '<a href="javascript:x">x</a>', 'x'.repeat(49 * 1024)]) {
        const r = await call(A.editor, 'POST', `${A.base}/error-pages`, { code: 404, html });
        assert.deepEqual([r.status, r.json.code], [400, 'errorPages.content'], html.slice(0, 40));
    }
    for (const c of [200, 418, '../403', 4030, null]) assert.equal((await call(A.editor, 'POST', `${A.base}/error-pages`, { code: c, html: page })).status, 400, String(c));
    assert.deepEqual((await call(A.viewer, 'GET', `${A.base}/error-pages`)).json.codes, [403]);
    assert.deepEqual(fs.readdirSync(path.join(A.rt.ctx.dir, 'error-pages')), ['403.html']);
    assert.equal((await admin(ctx, 'POST', '/api/v1/error-pages', { code: 403, html: page })).status, 409, 'the default workspace uses the platform pages');
    // Removing the page brings the platform page back.
    assert.equal((await call(A.editor, 'POST', `${A.base}/error-pages`, { code: 403 })).status, 200);
    assert.equal((await request(ctx.ports.proxy, { path: '/blocked', headers: cfHeaders('a.test') })).text.includes('Alfa custom page'), false);
});

test('status page: per workspace, on a host under its own domain, listing only its own routes', async () => {
    const sp = (extra) => ({ statusPage: { enabled: true, host: 'status.a.test', title: 'Alfa durum', routes: ['a.test'], ...extra } });
    assert.equal((await call(A.editor, 'POST', `${A.base}/config`, sp())).status, 403);
    for (const bad of [sp({ host: 'status.b.test' }), sp({ host: 'status.default.test' }), sp({ host: 'a.test' }), sp({ host: 'status.elsewhere.test' }), sp({ routes: ['b.test'] }), sp({ routes: [{ domain: 'default.test', label: 'x' }] })]) {
        const r = await call(A.owner, 'POST', `${A.base}/config`, bad);
        assert.equal(r.status, 400, JSON.stringify(bad));
    }
    assert.equal((await call(A.owner, 'POST', `${A.base}/config`, sp())).status, 200);
    // B cannot take the same host name, even though it is nobody's route.
    assert.equal((await call(B.owner, 'POST', `${B.base}/config`, { statusPage: { enabled: true, host: 'status.a.test', routes: ['b.test'] } })).status, 400);
    const page = await request(ctx.ports.proxy, { headers: cfHeaders('status.a.test') });
    assert.equal(page.status, 200);
    assert.match(page.text, /Alfa durum/);
    assert.match(page.text, /a\.test/);
    assert.equal(/b\.test|default\.test/.test(page.text), false);
    const json = (await request(ctx.ports.proxy, { path: '/status.json', headers: cfHeaders('status.a.test') })).json;
    assert.deepEqual(json.routes.map((r) => r.name), ['a.test']);
    assert.equal((await request(ctx.ports.proxy, { headers: cfHeaders('status.b.test') })).status, 404);
});

test('backup and restore cover every workspace; workspace secrets stay sealed inside', async () => {
    for (const rt of ctx.app.workspaces.list()) await rt.bans.flush();
    const out = path.join(ctx.dataDir, 'backups', 'full.json');
    const made = cmds.createBackup(ctx.dataDir, { out });
    for (const key of ['workspaces.json', 'users.json', 'vhosts.json', `workspace:${A.id}:routes`, `workspace:${A.id}:secrets`, `workspace:${A.id}:settings`, `workspace:${B.id}:routes`, `workspace:${B.id}:bans`]) assert.ok(made.files.includes(key), key);
    const raw = fs.readFileSync(out, 'utf8');
    // The workspaces' secrets are in the backup only in sealed form.
    for (const secret of [TOKEN.A, TOKEN.B, HOOK.A, HOOK.B]) assert.equal(raw.includes(secret), false, 'a workspace secret is readable in the backup');
    // With a passphrase nothing at all is readable.
    const sealed = path.join(ctx.dataDir, 'backups', 'sealed.json');
    cmds.createBackup(ctx.dataDir, { out: sealed, passphrase: 'correct horse battery staple' });
    assert.equal(/a\.test|ws_[a-f0-9]{20}|workspaces\.json/.test(fs.readFileSync(sealed, 'utf8')), false);
    // A backup cannot name a path: unknown ids and file names are refused.
    const obj = JSON.parse(raw);
    for (const key of ['workspace:../../x:routes', `workspace:${A.id}:../../config`, `workspace:${A.id}:nope`, 'workspace:default:routes', '../evil.json']) {
        const bad = path.join(ctx.dataDir, 'backups', 'bad.json');
        fs.writeFileSync(bad, JSON.stringify({ ...obj, files: { ...obj.files, [key]: '{}' } }));
        assert.throws(() => cmds.readBackup(bad), (e) => e.code === 'FORMAT', key);
    }
    // Restore into an empty data directory brings the workspaces back.
    const target = fs.mkdtempSync(path.join(require('os').tmpdir(), 'dasii-restore-'));
    try {
        const r = cmds.restoreBackup(target, out);
        assert.ok(r.restored.includes(`workspace:${B.id}:routes`));
        assert.deepEqual(Object.keys(JSON.parse(fs.readFileSync(path.join(target, 'workspaces', B.id, 'vhosts.json'), 'utf8'))).sort(), ['b.test', 'new.b.test']);
        assert.deepEqual(cmds.workspaceList(target).map((w) => w.slug).sort(), ['alfa', 'beta', 'default']);
    } finally {
        fs.rmSync(target, { recursive: true, force: true });
    }

    // Per-workspace export and import: only that workspace, routes handed back.
    // The workspace owner's export never holds secrets in plain text (a
    // co-owner could read the Cloudflare token); the platform owner's does.
    const { unseal } = require('../src/workspaces/export');
    const ownExp = (await call(A.owner, 'POST', `${A.base}/export`, { passphrase: 'correct horse battery staple' })).json.export;
    assert.deepEqual(unseal(ownExp, 'correct horse battery staple').secrets, {});
    const exp = (await admin(ctx, 'POST', `${A.base}/export`, { passphrase: 'correct horse battery staple' })).json.export;
    assert.ok(Object.keys(unseal(exp, 'correct horse battery staple').secrets).length >= 2);
    const made2 = (await admin(ctx, 'POST', '/api/v1/workspaces', { name: 'Copy' })).json.workspace;
    assert.equal((await call(A.owner, 'POST', `/api/v1/workspaces/${made2.id}/import`, { export: exp, passphrase: 'correct horse battery staple' })).status, 404);
    assert.equal((await admin(ctx, 'POST', `/api/v1/workspaces/${made2.id}/import`, { export: exp, passphrase: 'wrong passphrase 000' })).status, 400);
    const imp = await admin(ctx, 'POST', `/api/v1/workspaces/${made2.id}/import`, { export: exp, passphrase: 'correct horse battery staple' });
    assert.equal(imp.status, 200, imp.text);
    assert.ok(imp.json.restored.secrets >= 2);
    assert.ok(Object.keys(imp.json.restored.routes).includes('a.test'));
    const copy = ctx.app.workspaces.get(made2.id);
    assert.equal(copy.settings.get().cfApiToken, TOKEN.A);
    assert.equal(copy.vhosts.size(), 0, 'import must not assign hosts');
    assert.equal(ctx.app.workspaces.ownerOf('a.test'), A.id);
    assert.equal(imp.text.includes(TOKEN.A), false);
});

test('host checks hold on every way a setting can be written; error pages are allowlisted HTML', async () => {
    const { staticHtmlOk } = require('../src/workspaces/runtime');
    const foreign = { statusPage: { enabled: true, host: 'status.b.test', routes: ['b.test'] } };
    // Config document.
    const viaDoc = await call(A.owner, 'POST', `${A.base}/config/apply`, { doc: { dasiiproxy: 'workspace-config', settings: foreign } });
    assert.ok(viaDoc.status >= 400 && viaDoc.status < 500, `config apply took a foreign status host: ${viaDoc.status}`);
    // Import of an export made elsewhere (here: a hand-made one naming B's host).
    const { seal } = require('../src/workspaces/export');
    const forged = seal(JSON.stringify({ settings: foreign, secrets: {}, bans: [], rules: [], routes: {} }), 'correct horse battery staple');
    const imp = await admin(ctx, 'POST', `${A.base}/import`, { export: forged, passphrase: 'correct horse battery staple' });
    assert.equal(imp.status, 200);
    assert.equal(imp.json.restored.settings, 0, 'the import applied a status page on a foreign host');
    assert.notEqual((A.rt.settings.get().statusPage || {}).host, 'status.b.test');
    // Straight into the store.
    assert.throws(() => A.rt.settings.update(foreign), (e) => e.field === 'statusPage.host');
    assert.throws(() => A.rt.settings.update({ statusPage: { enabled: true, host: 'status.a.test', routes: ['default.test'] } }), (e) => e.field === 'statusPage.routes');
    // Even a file edited by hand does not get a page served on a host outside the workspace.
    const file = path.join(A.rt.ctx.dir, 'workspace.json');
    const keep = fs.readFileSync(file, 'utf8');
    fs.writeFileSync(file, JSON.stringify({ ...JSON.parse(keep), statusPage: { enabled: true, host: 'status.b.test', routes: ['a.test'] } }));
    A.rt.settings.load();
    assert.equal((await request(ctx.ports.proxy, { headers: cfHeaders('status.b.test') })).status, 404);
    fs.writeFileSync(file, JSON.stringify({ ...JSON.parse(keep), statusPage: { enabled: true, host: 'b.test', routes: ['a.test'] } }));
    A.rt.settings.load();
    assert.equal(JSON.parse((await request(ctx.ports.proxy, { headers: cfHeaders('b.test') })).text).headers.host, 'b.test', 'a status page took over a route of another workspace');
    fs.writeFileSync(file, keep);
    A.rt.settings.load();

    // Error pages: an allowlist of tags and attributes, not a list of bad words.
    const fine = '<!doctype html><html lang="tr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>x</title><style>body{color:red}</style></head><body><h1 class="a">Hi</h1><p>{{requestId}} 2 > 1</p><br/></body></html>';
    assert.equal(staticHtmlOk(fine), true);
    assert.equal(staticHtmlOk('plain text only'), true);
    const refused = [
        '<script>x</script>', '<SCRIPT >x</SCRIPT>', '<scr<script>ipt>x', '<img src="x">', '<a href="/x">x</a>', '<meta http-equiv="refresh" content="0;url=https://evil.test">', '<meta content="0;url=x">',
        '<meta name="referrer" content="unsafe-url">', '<p onclick="x">a</p>', '<p style="background:url(x)">a</p>', '<!-- comment -->', '<svg><circle/></svg>', '<math></math>', '<style>a{background:url(https://e.test/x)}</style>',
        '<style>@import "x";</style>', '<style>a{color:\\65xpression(1)}</style>', '<p>a < b</p>', '<link rel="stylesheet" href="x">', '<base href="x">', '<form action="x"></form>', '<iframe></iframe>', '<object></object>', '<embed>',
        '<input value="x">', '<button>x</button>', '<body background="x">', '<p id=x>unquoted</p>', '<div\nonmouseover="1">x</div>', '<p class="a" data-x="1">x</p>', '</p onclick="x">', '<video></video>', '<audio></audio>', '<details open="open">x</details>',
    ];
    for (const html of refused) assert.equal(staticHtmlOk(html), false, html);
    for (const html of refused.slice(0, 8)) assert.equal((await call(A.editor, 'POST', `${A.base}/error-pages`, { code: 404, html })).status, 400, html);
    // A page file dropped in by hand that fails the check is not served.
    const dir = path.join(A.rt.ctx.dir, 'error-pages');
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(path.join(dir, '403.html'), '<h1>by hand</h1><script>alert(1)</script>');
    A.rt.loadFiles();
    assert.deepEqual((await call(A.viewer, 'GET', `${A.base}/error-pages`)).json.codes, []);
    assert.equal((await request(ctx.ports.proxy, { path: '/blocked', headers: cfHeaders('a.test') })).text.includes('by hand'), false);
    fs.rmSync(path.join(dir, '403.html'));
    A.rt.loadFiles();
});
