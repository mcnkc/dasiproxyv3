'use strict';

// Certificate expiry alerts: thresholds fire once per certificate, the
// state survives a restart, a renewed certificate starts over, the message
// goes through the notifier, thresholds are a setting, and only the
// cluster leader checks.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { createExpiryAlerts, levelOf } = require('../src/tls/expiry');
const { createNotifier } = require('../src/integrations/notifier');
const { createCertStore } = require('../src/tls/certs');
const { createSettings } = require('../src/config/settings');
const { selfSigned } = require('../src/tls/der');
const { startApp, makeDataDir, admin } = require('./helpers');

const quiet = { info() {}, error() {}, warn() {} };
const DAY = 86400000;
const T0 = Date.UTC(2026, 0, 1, 12);
const DISCORD = 'https://discord.com/api/webhooks/1/x';

function tmpDir() {
    return fs.mkdtempSync(path.join(os.tmpdir(), 'dasiiproxy-expiry-'));
}

// A fake certificate store entry (the shape of certStore.list()).
const cert = (name, validTo, fp = `fp-${name}`) => ({ name, names: [`${name}.test`], validTo, fingerprint256: fp });

function harness({ certs, days, result = () => true, dir = tmpDir() }) {
    const clock = { t: T0 };
    const calls = [];
    const file = path.join(dir, 'cert-alerts.json');
    const make = () =>
        createExpiryAlerts({
            file,
            listCerts: () => certs,
            notify: (event, domain, detail) => (calls.push({ event, domain, detail }), result(event, domain)),
            getDays: () => days,
            now: () => clock.t,
            log: quiet,
        });
    return { alerts: make(), make, clock, calls, file, dir };
}

test('levelOf: most urgent threshold reached, expired below every threshold', () => {
    const days = [14, 7, 1];
    assert.equal(levelOf(T0 + 20 * DAY, days, T0), null);
    assert.equal(levelOf(T0 + 14 * DAY, days, T0), 14);
    assert.equal(levelOf(T0 + 10 * DAY, days, T0), 14);
    assert.equal(levelOf(T0 + 5 * DAY, days, T0), 7);
    assert.equal(levelOf(T0 + 3600000, days, T0), 1);
    assert.equal(levelOf(T0, days, T0), -1);
    assert.equal(levelOf(T0 - DAY, [], T0), -1);
    assert.equal(levelOf(T0 + DAY, [], T0), null);
});

test('each threshold fires once per certificate, expired fires once more', () => {
    const certs = [cert('main', T0 + 20 * DAY)];
    const h = harness({ certs, days: [14, 7, 1] });
    const step = (days) => {
        h.clock.t = T0 + days * DAY;
        return h.alerts.check();
    };
    assert.deepEqual(step(0), []); // 20 days left
    assert.deepEqual(step(6), [{ name: 'main', level: 14 }]); // 14 left
    assert.deepEqual(step(6.5), []);
    assert.deepEqual(step(10), []); // 10 left: still the 14-day level
    assert.deepEqual(step(13), [{ name: 'main', level: 7 }]);
    assert.deepEqual(step(13.9), []);
    assert.deepEqual(step(19.5), [{ name: 'main', level: 1 }]);
    assert.deepEqual(step(20), [{ name: 'main', level: 'expired' }]);
    assert.deepEqual(step(25), []);
    assert.deepEqual(
        h.calls.map((c) => [c.event, c.domain, c.detail.daysLeft]),
        [
            ['certs.expiring', 'main', 14],
            ['certs.expiring', 'main', 7],
            ['certs.expiring', 'main', 1],
            ['certs.expired', 'main', undefined],
        ]
    );
    assert.equal(h.calls[0].detail.names, 'main.test');
    assert.equal(h.calls[0].detail.validTo, new Date(T0 + 20 * DAY).toISOString().slice(0, 10));
});

test('a certificate first seen close to expiry gets only its most urgent level', () => {
    const h = harness({ certs: [cert('late', T0 + 5 * DAY), cert('gone', T0 - DAY), cert('fine', T0 + 90 * DAY)], days: [14, 7, 1] });
    assert.deepEqual(h.alerts.check(), [
        { name: 'late', level: 7 },
        { name: 'gone', level: 'expired' },
    ]);
    assert.deepEqual(h.alerts.check(), []);
});

test('sent levels survive a restart; renewal and removal reset them', () => {
    const certs = [cert('main', T0 + 10 * DAY), cert('other', T0 + 3 * DAY)];
    const h = harness({ certs, days: [14, 7, 1] });
    assert.equal(h.alerts.check().length, 2);
    assert.deepEqual(JSON.parse(fs.readFileSync(h.file, 'utf8')), { main: { fp: 'fp-main', level: 14 }, other: { fp: 'fp-other', level: 7 } });
    // Restart: a new instance reads the file and stays silent.
    const again = h.make();
    assert.deepEqual(again.check(), []);
    // Renewed with a new fingerprint (still close to expiry): alerts start over.
    certs[0] = cert('main', T0 + 12 * DAY, 'fp-renewed');
    assert.deepEqual(again.check(), [{ name: 'main', level: 14 }]);
    // Renewed far ahead: the record is dropped, nothing is sent.
    certs[0] = cert('main', T0 + 90 * DAY, 'fp-new');
    assert.deepEqual(again.check(), []);
    assert.deepEqual(Object.keys(again.state()), ['other']);
    // Removed certificates are forgotten.
    certs.length = 0;
    again.check();
    assert.deepEqual(JSON.parse(fs.readFileSync(h.file, 'utf8')), {});
});

test('an alert that was not delivered is retried on the next check', () => {
    let deliver = false;
    const h = harness({ certs: [cert('main', T0 + 5 * DAY)], days: [14, 7, 1], result: () => deliver });
    assert.deepEqual(h.alerts.check(), []);
    assert.equal(fs.existsSync(h.file), false);
    deliver = true;
    assert.deepEqual(h.alerts.check(), [{ name: 'main', level: 7 }]);
    assert.equal(h.calls.length, 2);
});

test('custom thresholds; an empty list turns the alerts off', () => {
    const certs = [cert('main', T0 + 25 * DAY), cert('dead', T0 - DAY)];
    const off = harness({ certs, days: [] });
    assert.deepEqual(off.alerts.check(), []);
    assert.equal(off.calls.length, 0);
    const custom = harness({ certs, days: [30, 3] });
    assert.deepEqual(custom.alerts.check(), [
        { name: 'main', level: 30 },
        { name: 'dead', level: 'expired' },
    ]);
});

test('real certificates through the notifier: Turkish warning, critical expired alert', () => {
    const dir = tmpDir();
    const clock = { t: Date.now() };
    const store = createCertStore({ dir: path.join(dir, 'certs'), log: quiet, now: () => clock.t });
    const soon = selfSigned(['soon.test', 'www.soon.test'], { now: clock.t, days: 6.5 });
    store.put('soon', soon.cert, soon.key);
    const sent = [];
    const config = { discordWebhook: DISCORD, notifications: { channels: [{ id: 'discord', type: 'discord', events: ['certs.*'] }] } };
    const notifier = createNotifier({ getConfig: () => config, log: quiet, now: () => clock.t, timeZone: () => 'UTC', post: (url, body) => sent.push({ url, body }) });
    const alerts = createExpiryAlerts({ file: path.join(dir, 'cert-alerts.json'), listCerts: () => store.list(), notify: notifier.notify, now: () => clock.t, log: quiet });
    assert.deepEqual(alerts.check(), [{ name: 'soon', level: 7 }]);
    assert.equal(sent.length, 1);
    const embed = sent[0].body.embeds[0];
    assert.equal(embed.title, 'Sertifika süresi doluyor');
    assert.match(embed.description, /soon/);
    assert.equal(sent[0].body.content, undefined); // warning: no @here
    const fields = Object.fromEntries(embed.fields.map((f) => [f.name, f.value]));
    assert.equal(fields['Kalan gün'], '`7`'); // 6.5 days: the 7th day has begun
    assert.equal(fields['Alan adları'], '`soon.test, www.soon.test`');
    // Seven days later the certificate has expired: a critical alert.
    clock.t += 7 * DAY;
    store.load();
    assert.deepEqual(alerts.check(), [{ name: 'soon', level: 'expired' }]);
    assert.equal(sent[1].body.embeds[0].title, 'Sertifikanın süresi doldu');
    assert.equal(sent[1].body.content, '@here');
    assert.deepEqual(alerts.check(), []);
    fs.rmSync(dir, { recursive: true, force: true });
});

test('https.expiryAlertDays is validated, de-duplicated and sorted', () => {
    const dir = makeDataDir();
    try {
        const s = createSettings({ dataDir: dir, env: {}, log: quiet });
        s.update({ https: { enabled: false, expiryAlertDays: [1, 14, 7, 14] } });
        assert.deepEqual(s.get().https.expiryAlertDays, [14, 7, 1]);
        s.update({ https: { expiryAlertDays: [] } });
        assert.deepEqual(s.get().https.expiryAlertDays, []);
        for (const bad of [[0], [366], [1.5], ['7'], 7, Array.from({ length: 11 }, (_, i) => i + 1)]) {
            assert.throws(() => s.update({ https: { expiryAlertDays: bad } }), /https\.expiryAlertDays/, JSON.stringify(bad));
        }
    } finally {
        fs.rmSync(dir, { recursive: true, force: true });
    }
});

test('app: the leader checks every stored certificate and keeps the state in the data dir', async () => {
    const posts = [];
    const ctx = await startApp({ config: { discordWebhook: DISCORD, https: { expiryAlertDays: [10, 2] } }, appOptions: { healthChecks: false, notifierPost: (url, body) => posts.push({ url, body }) } });
    try {
        const near = selfSigned(['near.test'], { days: 8 });
        ctx.app.tls.store.put('near', near.cert, near.key);
        const far = selfSigned(['far.test'], { days: 200 });
        ctx.app.tls.store.put('far', far.cert, far.key);
        assert.deepEqual(ctx.app.certAlerts.check(), [{ name: 'near', level: 10 }]);
        assert.equal(posts.filter((p) => p.url === DISCORD).length, 1);
        assert.deepEqual(Object.keys(JSON.parse(fs.readFileSync(path.join(ctx.dataDir, 'cert-alerts.json'), 'utf8'))), ['near']);
        assert.deepEqual(ctx.app.certAlerts.check(), []);
    } finally {
        await ctx.close();
    }
});

test('app: a cluster follower does not check certificates', async () => {
    const role = { role: 'follower', slot: 2, send() {}, onMessage() {} };
    const ctx = await startApp({ appOptions: { healthChecks: false, cluster: role } });
    try {
        assert.equal(ctx.app.certAlerts, null);
    } finally {
        await ctx.close();
    }
});

test('app: a workspace certificate alerts that workspace; quiet hours keep a warning for later, not for the digest', async () => {
    const ctx = await startApp({ config: { multiUser: { enabled: true, forcePasswordChange: false }, https: { expiryAlertDays: [10] } }, appOptions: { healthChecks: false, notifierPost: () => {} } });
    try {
        const id = (await admin(ctx, 'POST', '/api/v1/workspaces', { name: 'Alfa' })).json.workspace.id;
        assert.equal((await admin(ctx, 'POST', `/api/v1/workspaces/${id}/vhosts/add`, { domain: 'ws.test', port: 3000 })).status, 200);
        const rt = ctx.app.workspaces.get(id);
        const got = { ws: [], platform: [] };
        rt.notifier.notify = (event, domain) => (got.ws.push([event, domain]), true);
        let quiet = true;
        rt.notifier.isQuiet = () => quiet;
        const mine = selfSigned(['ws.test'], { days: 8 });
        ctx.app.tls.store.put('ws', mine.cert, mine.key);
        // Quiet hours in the workspace: nothing handed over, nothing remembered.
        assert.deepEqual(ctx.app.certAlerts.check(), []);
        assert.deepEqual(got.ws, []);
        quiet = false;
        assert.deepEqual(ctx.app.certAlerts.check(), [{ name: 'ws', level: 10 }]);
        assert.deepEqual(got.ws, [['certs.expiring', 'ws']]);
        // A certificate with a name outside the workspace stays with the platform.
        const mixed = selfSigned(['ws.test', 'other.test'], { days: 8 });
        ctx.app.tls.store.put('mixed', mixed.cert, mixed.key);
        ctx.app.certAlerts.check();
        assert.deepEqual(got.ws, [['certs.expiring', 'ws']]);
        assert.ok(ctx.app.certAlerts.state().mixed === undefined || ctx.app.certAlerts.state().mixed.level === 10);
    } finally {
        await ctx.close();
    }
});
