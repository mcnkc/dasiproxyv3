'use strict';

// Operations behind the CLI: status, routes, bans, backup/restore and the
// v2 -> v3 migration. They work on the data directory directly; a running
// server picks file changes up through hot reload or `systemctl reload`.

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const http = require('http');
const { createSettings } = require('../config/settings');
const { createVhostStore, normalizeHost, parsePort } = require('../config/vhosts');
const { parseTarget, cleanUpstream } = require('../proxy/upstreams');
const { createBanStore, normalizeTarget } = require('../security/bans');
const transfer = require('../security/ban-transfer');
const { hashPasswordSync } = require('../admin/password');
const { writeFileAtomicSync } = require('../util/atomic-write');
const { createLogger } = require('../logging/logger');
const { version } = require('../../package.json');
const { migrateWorkspaces } = require('../workspaces/migrate');
const { createRegistry, DEFAULT_ROLES } = require('../workspaces/registry');
const { createRepository } = require('../workspaces/repository');
const { generatePassword } = require('../workspaces/accounts');

const quiet = createLogger({ silent: true });

// Files that make up an install's state. secrets.json is included in
// backups, so backup files are written with mode 0600.
const STATE_FILES = ['config.json', 'secrets.json', 'vhosts.json', 'blacklist.json', 'dpsessions.json', 'rules.json', 'workspaces.json', 'users.json'];
// Files of every other workspace, stored in a backup as "workspace:<id>:<name>".
// Workspace secrets stay sealed inside it (the key is in secrets.json).
const WORKSPACE_FILES = ['routes', 'bans', 'rules', 'settings', 'secrets', 'tokens'];
const WORKSPACE_KEY = /^workspace:(ws_[a-f0-9]{20}):([a-z]+)$/;
const V2_DROPPED = ['visit_stats.json']; // v2 visit counters; dasiiATR 2 does not use them

const BACKUP_MAGIC = 'dasiiproxy-backup';

function settingsFor(dataDir) {
    const s = createSettings({ dataDir, hashLegacyPassword: hashPasswordSync, log: quiet });
    s.load();
    return s;
}

function readJsonFile(file) {
    try {
        return JSON.parse(fs.readFileSync(file, 'utf8'));
    } catch (e) {
        if (e.code === 'ENOENT') return undefined;
        throw new Error(`${path.basename(file)}: ${e.message}`);
    }
}

function probe(port) {
    return new Promise((resolve) => {
        const req = http.get({ host: '127.0.0.1', port, path: '/healthz', timeout: 1500 }, (res) => {
            res.resume();
            resolve(res.statusCode === 200);
        });
        req.on('timeout', () => req.destroy());
        req.on('error', () => resolve(false));
    });
}

async function status(dataDir) {
    const settings = settingsFor(dataDir);
    const c = settings.get();
    const vhosts = createVhostStore({ file: path.join(dataDir, 'vhosts.json'), log: quiet });
    vhosts.load();
    const bans = createBanStore({ file: path.join(dataDir, 'blacklist.json'), log: quiet });
    bans.load();
    return {
        version,
        dataDir: path.resolve(dataDir),
        running: await probe(c.dashboardPort),
        dashboard: `${c.dashboardHost}:${c.dashboardPort}`,
        routes: vhosts.size(),
        bans: bans.size(),
        passwordSet: Boolean(c.dashboardPasswordHash),
        twoFactor: Boolean(c.totpSecret),
        requireCloudflare: c.requireCloudflare !== false,
        wafMode: c.wafMode,
    };
}

// ---- workspaces (--workspace <id|slug> on the commands below) ----
// The files of one workspace, found through the repository layer. Without a
// name it is the default workspace (the v3.1 files).
function scope(dataDir, workspace) {
    const registry = createRegistry({ dataDir, log: quiet });
    registry.load();
    const repo = createRepository({ dataDir });
    const ws = workspace === undefined || workspace === null || workspace === '' ? registry.getWorkspace('default') : registry.findWorkspace(String(workspace));
    if (!ws) throw Object.assign(new Error('workspace.notFound'), { code: 'workspace.notFound' });
    const ctx = repo.context(ws.id);
    return { registry, repo, ws, ctx, routesFile: repo.file(ctx, 'routes'), bansFile: repo.file(ctx, 'bans') };
}

function routeStore(file) {
    const store = createVhostStore({ file, log: quiet });
    store.load();
    return store;
}

// The workspace that already has this host, or null.
function hostOwner(sc, host) {
    for (const w of sc.registry.listWorkspaces()) {
        if (w.id === sc.ws.id) continue;
        const f = sc.repo.file(sc.repo.context(w.id), 'routes');
        if (fs.existsSync(f) && routeStore(f).get(host)) return w.id;
    }
    return null;
}

function addRoute(dataDir, domain, port, { workspace } = {}) {
    const sc = scope(dataDir, workspace);
    if (!sc.ctx.isDefault) sc.repo.ensure(sc.ctx);
    const store = routeStore(sc.routesFile);
    const r = store.set(domain, port);
    if (!r.ok) return r;
    // A host name belongs to one workspace.
    if (hostOwner(sc, r.host)) return { ok: false, error: 'taken' };
    if (!store.get(r.host) || store.size() > sc.ws.quotas.maxRoutes) return { ok: false, error: 'quota' };
    store.save();
    return r;
}

function removeRoute(dataDir, domain, { workspace } = {}) {
    const store = routeStore(scope(dataDir, workspace).routesFile);
    const ok = store.remove(domain);
    if (ok) store.save();
    return ok;
}

async function ban(dataDir, target, { minutes = 0, reason = 'manual', workspace } = {}) {
    const sc = scope(dataDir, workspace);
    if (!sc.ctx.isDefault) sc.repo.ensure(sc.ctx);
    const store = createBanStore({ file: sc.bansFile, log: quiet });
    store.load();
    const entry = store.ban(target, { source: 'manual', reason, durationMs: minutes > 0 ? minutes * 60000 : null });
    await store.flush();
    return entry;
}

async function unban(dataDir, target, { workspace } = {}) {
    const store = createBanStore({ file: scope(dataDir, workspace).bansFile, log: quiet });
    store.load();
    const ok = store.remove(target);
    await store.flush();
    return ok;
}

// ---- bulk ban export and import (src/security/ban-transfer.js), the same
// checks and limits as the API. Throws TransferError for a bad file.
function bansExport(dataDir, { format = 'json', workspace } = {}) {
    if (format !== 'json' && format !== 'csv') throw new transfer.TransferError('ban.import.format');
    const store = createBanStore({ file: scope(dataDir, workspace).bansFile, log: quiet });
    store.load();
    const now = Date.now();
    const list = store.list();
    return { text: format === 'csv' ? transfer.exportCsv(list, { now }) : transfer.exportJson(list, { now }), count: list.filter((e) => e.expiresAt === null || e.expiresAt > now).length };
}

// Reads at most max bytes of a file through one descriptor (no stat, then
// open: the file could change in between). null when it is larger.
function readCapped(file, max) {
    const fd = fs.openSync(file, 'r');
    try {
        const buf = Buffer.alloc(max + 1);
        let n = 0;
        for (let r; n < buf.length && (r = fs.readSync(fd, buf, n, buf.length - n, null)) > 0; ) n += r;
        return n > max ? null : buf.subarray(0, n);
    } finally {
        fs.closeSync(fd);
    }
}

// file: a path, or { text } (stdin). force: apply a replace the plan marks
// unsafe (see planImport); without it that throws replaceUnsafe.
async function bansImport(dataDir, file, { format, mode = 'merge', dryRun = false, force = false, workspace } = {}) {
    const sc = scope(dataDir, workspace);
    let text;
    if (typeof file === 'string') {
        text = readCapped(file, transfer.MAX_IMPORT_BYTES);
        if (!text) throw new transfer.TransferError('ban.import.tooLarge', 413);
    } else text = Buffer.from(file.text, 'utf8');
    // Spreadsheet "Unicode text" exports are UTF-16: say so instead of a confusing header error.
    if (text.length >= 2 && ((text[0] === 0xff && text[1] === 0xfe) || (text[0] === 0xfe && text[1] === 0xff))) throw new transfer.TransferError('ban.import.encoding');
    const read = transfer.readImport(text.toString('utf8'), format);
    const store = createBanStore({ file: sc.bansFile, log: quiet });
    store.load();
    const plan = transfer.planImport(read.rows, store.list(), { mode });
    const out = { format: read.format, mode, dryRun, ...plan.counts, errors: plan.errors, unsafe: plan.unsafe };
    if (dryRun) return out;
    if (plan.unsafe && !force) throw new transfer.TransferError('ban.import.replaceUnsafe', 409);
    if (!sc.ctx.isDefault) sc.repo.ensure(sc.ctx);
    const done = store.importEntries(plan.entries, { replace: mode === 'replace' });
    await store.flush();
    return { ...out, added: done.added, removed: done.removed.length };
}

function workspaceCreate(dataDir, name) {
    const sc = scope(dataDir);
    migrateWorkspaces(dataDir, { settings: settingsFor(dataDir) });
    sc.registry.load();
    const ws = sc.registry.createWorkspace({ name });
    sc.repo.ensure(sc.repo.context(ws.id));
    return ws;
}

function workspaceList(dataDir) {
    const sc = scope(dataDir);
    return sc.registry.listWorkspaces().map((w) => {
        const f = sc.repo.file(sc.repo.context(w.id), 'routes');
        return { id: w.id, slug: w.slug, name: w.name, status: w.status, routes: fs.existsSync(f) ? routeStore(f).size() : 0, members: sc.registry.membersOf(w.id).length };
    });
}

// Only an empty workspace can be deleted (move or remove its routes first).
function workspaceDelete(dataDir, idOrSlug) {
    const sc = scope(dataDir, idOrSlug);
    if (sc.ctx.isDefault) throw Object.assign(new Error('workspace.default'), { code: 'workspace.default' });
    if (fs.existsSync(sc.routesFile) && routeStore(sc.routesFile).size() > 0) throw Object.assign(new Error('workspace.hasRoutes'), { code: 'workspace.hasRoutes' });
    sc.registry.removeWorkspace(sc.ws.id);
    sc.repo.remove(sc.ctx);
    return sc.ws;
}

// No browser here, so the one-time password is generated on the server
// (crypto.randomBytes, rejection sampling) and returned to be printed once.
function userCreate(dataDir, username, { workspace, role = 'viewer' } = {}) {
    const sc = scope(dataDir, workspace);
    migrateWorkspaces(dataDir, { settings: settingsFor(dataDir) });
    sc.registry.load();
    // The default workspace takes editors and viewers only; checked before the account is made.
    if (workspace !== undefined && sc.ctx.isDefault && !DEFAULT_ROLES.includes(role)) throw Object.assign(new Error('workspace.default.role'), { code: 'workspace.default.role' });
    const password = generatePassword();
    const user = sc.registry.createUser({ username, passwordHash: hashPasswordSync(password), mustChangePassword: true });
    if (workspace !== undefined) sc.registry.setMembership(user.id, sc.ws.id, role);
    return { username: user.username, password, workspace: workspace !== undefined ? sc.ws.slug : null, role: workspace !== undefined ? role : null };
}

function userByName(sc, username) {
    const user = sc.registry.findUser(String(username || ''));
    if (!user) throw Object.assign(new Error('user.notFound'), { code: 'user.notFound' });
    return user;
}

function userDisable(dataDir, username, { enable = false } = {}) {
    const sc = scope(dataDir);
    const user = userByName(sc, username);
    sc.registry.setStatus(user.id, enable ? 'active' : 'disabled');
    return { username: user.username, status: enable ? 'active' : 'disabled' };
}

function userResetPassword(dataDir, username) {
    const sc = scope(dataDir);
    const user = userByName(sc, username);
    const password = generatePassword();
    sc.registry.setPassword(user.id, hashPasswordSync(password), { mustChangePassword: true });
    return { username: user.username, password };
}

// ---- backup / restore ----
// Format: { magic, version, createdAt, files: { name: content } } as JSON.
// With a passphrase the JSON is sealed with AES-256-GCM, key from scrypt.

function seal(plain, passphrase) {
    const salt = crypto.randomBytes(16);
    const iv = crypto.randomBytes(12);
    const key = crypto.scryptSync(passphrase, salt, 32, { N: 2 ** 15, r: 8, p: 1, maxmem: 64 * 1024 * 1024 });
    const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
    const data = Buffer.concat([cipher.update(plain, 'utf8'), cipher.final()]);
    return JSON.stringify({
        magic: BACKUP_MAGIC,
        encrypted: true,
        kdf: 'scrypt',
        salt: salt.toString('base64'),
        iv: iv.toString('base64'),
        tag: cipher.getAuthTag().toString('base64'),
        data: data.toString('base64'),
    });
}

function unseal(obj, passphrase) {
    if (!passphrase) throw Object.assign(new Error('passphrase required'), { code: 'PASSPHRASE' });
    const key = crypto.scryptSync(passphrase, Buffer.from(obj.salt, 'base64'), 32, { N: 2 ** 15, r: 8, p: 1, maxmem: 64 * 1024 * 1024 });
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(obj.iv, 'base64'));
    decipher.setAuthTag(Buffer.from(obj.tag, 'base64'));
    try {
        return Buffer.concat([decipher.update(Buffer.from(obj.data, 'base64')), decipher.final()]).toString('utf8');
    } catch {
        throw Object.assign(new Error('wrong passphrase or damaged file'), { code: 'DECRYPT' });
    }
}

function stamp(d = new Date()) {
    return d.toISOString().replace(/[-:]/g, '').replace('T', '-').slice(0, 15);
}

function createBackup(dataDir, { out, passphrase } = {}) {
    const files = {};
    for (const name of STATE_FILES) {
        const p = path.join(dataDir, name);
        if (fs.existsSync(p)) files[name] = fs.readFileSync(p, 'utf8');
    }
    const repo = createRepository({ dataDir });
    for (const id of repo.listIds()) {
        const ctx = repo.context(id);
        for (const name of WORKSPACE_FILES) {
            const p = repo.file(ctx, name);
            if (fs.existsSync(p)) files[`workspace:${id}:${name}`] = fs.readFileSync(p, 'utf8');
        }
    }
    const plain = JSON.stringify({ magic: BACKUP_MAGIC, version, createdAt: new Date().toISOString(), files });
    const target = out || path.join(dataDir, 'backups', `dasiiproxy-${stamp()}.json`);
    fs.mkdirSync(path.dirname(target), { recursive: true });
    writeFileAtomicSync(target, passphrase ? seal(plain, passphrase) : plain, { mode: 0o600 });
    return { file: target, files: Object.keys(files), encrypted: Boolean(passphrase) };
}

function readBackup(file, passphrase) {
    let obj = JSON.parse(fs.readFileSync(file, 'utf8'));
    if (!obj || obj.magic !== BACKUP_MAGIC) throw Object.assign(new Error('not a dasiiproxy backup'), { code: 'FORMAT' });
    if (obj.encrypted) obj = JSON.parse(unseal(obj, passphrase));
    if (!obj.files || typeof obj.files !== 'object') throw Object.assign(new Error('not a dasiiproxy backup'), { code: 'FORMAT' });
    for (const [name, content] of Object.entries(obj.files)) {
        const w = WORKSPACE_KEY.exec(name);
        if ((!STATE_FILES.includes(name) && !(w && WORKSPACE_FILES.includes(w[2]))) || typeof content !== 'string') {
            throw Object.assign(new Error(`unexpected file in backup: ${name}`), { code: 'FORMAT' });
        }
        JSON.parse(content); // every state file must be valid JSON
    }
    return obj;
}

// Restores a backup; the current state is backed up first.
function restoreBackup(dataDir, file, { passphrase } = {}) {
    const obj = readBackup(file, passphrase);
    const safety = createBackup(dataDir, { out: path.join(dataDir, 'backups', `before-restore-${stamp()}.json`) });
    const repo = createRepository({ dataDir });
    for (const [name, content] of Object.entries(obj.files)) {
        const w = WORKSPACE_KEY.exec(name);
        if (w) {
            // Through the repository: the id and the file name are checked there.
            const ctx = repo.context(w[1]);
            repo.ensure(ctx);
            writeFileAtomicSync(repo.file(ctx, w[2]), content, { mode: 0o600 });
        } else writeFileAtomicSync(path.join(dataDir, name), content, { mode: 0o600 });
    }
    return { restored: Object.keys(obj.files), safetyBackup: safety.file, from: obj.version };
}

// ---- v2 -> v3 migration ----
// Reads v2 files from `from` (default: the data dir itself), converts them
// and writes v3 files into the data dir. Always backs up first; --dry-run
// only reports. Returns a report object (also written as JSON).
function migrate(dataDir, { from = dataDir, dryRun = false } = {}) {
    const report = { from: path.resolve(from), to: path.resolve(dataDir), dryRun, version, steps: [], warnings: [] };
    const step = (file, action, detail) => report.steps.push({ file, action, ...detail });

    const v2config = readJsonFile(path.join(from, 'config.json'));
    const v2vhosts = readJsonFile(path.join(from, 'vhosts.json'));
    const v2bans = readJsonFile(path.join(from, 'blacklist.json'));
    const v2sessions = readJsonFile(path.join(from, 'dpsessions.json'));

    // vhosts: validate every entry; keep the valid ones.
    const vhosts = {};
    let badRoutes = 0;
    if (v2vhosts && typeof v2vhosts === 'object') {
        for (const [domain, value] of Object.entries(v2vhosts)) {
            const host = normalizeHost(domain);
            const port = value && typeof value === 'object' ? parsePort(value.port) : parsePort(value);
            if (!host || port === null) {
                badRoutes++;
                report.warnings.push({ code: 'route.invalid', domain: String(domain).slice(0, 253) });
                continue;
            }
            vhosts[host] = value && typeof value === 'object' ? value : String(port);
        }
    }
    step('vhosts.json', v2vhosts === undefined ? 'missing' : 'converted', { kept: Object.keys(vhosts).length, dropped: badRoutes });

    // blacklist: plain v2 IP list or v3 entries.
    const bans = [];
    let badBans = 0;
    if (Array.isArray(v2bans)) {
        for (const item of v2bans) {
            const target = normalizeTarget(typeof item === 'string' ? item : item && item.target);
            if (!target) {
                badBans++;
                continue;
            }
            bans.push(typeof item === 'object' ? { ...item, target } : { target, reason: 'v2 import', source: 'manual', createdAt: Date.now(), expiresAt: null });
        }
    }
    step('blacklist.json', v2bans === undefined ? 'missing' : 'converted', { kept: bans.length, dropped: badBans });

    let sessions = 0;
    if (v2sessions && typeof v2sessions === 'object' && !Array.isArray(v2sessions)) sessions = Object.keys(v2sessions).length;
    step('dpsessions.json', v2sessions === undefined ? 'missing' : 'copied', { count: sessions });

    if (v2config && typeof v2config === 'object') {
        const secretKeys = ['dashboardPassword', 'dpSessionApiKey', 'cfApiToken', 'discordWebhook'].filter((k) => v2config[k]);
        step('config.json', 'converted', { secretsMoved: secretKeys, passwordHashed: Boolean(v2config.dashboardPassword) });
        const atr = ['enablePriorityByTraffic', 'priorityEvaluateIntervalDays', 'priorityTopCount', 'highTrafficThresholdRequestsPerWindow'].filter((k) => k in v2config);
        if (atr.length) report.warnings.push({ code: 'atr.removed', keys: atr });
    } else step('config.json', 'missing', {});

    // v2 ATR priority list: those routes become "critical" in dasiiATR 2.
    const priority = readJsonFile(path.join(from, 'priority_sites.json'));
    const critical = [];
    if (Array.isArray(priority)) {
        for (const domain of priority) {
            const host = normalizeHost(domain);
            if (!host || vhosts[host] === undefined) continue;
            const v = vhosts[host];
            if (v === 'maintenance' || (v && typeof v === 'object' && v.port === 'maintenance')) continue;
            vhosts[host] = v && typeof v === 'object' ? { ...v, priority: 'critical' } : { port: Number(v), priority: 'critical' };
            critical.push(host);
        }
        step('priority_sites.json', 'converted', { critical });
    }
    if (fs.existsSync(path.join(from, 'visit_stats.json'))) step('visit_stats.json', 'dropped', { reason: 'atr.removed' });

    // 3.2: the workspace model (default workspace, platform owner).
    report.workspaces = migrateWorkspaces(dataDir, { dryRun: true });
    step('workspaces.json', report.workspaces.action, { workspaces: report.workspaces.workspaces, users: report.workspaces.users, owner: report.workspaces.owner });
    if (dryRun) return report;

    report.backup = createBackup(dataDir, { out: path.join(dataDir, 'backups', `before-migrate-${stamp()}.json`) }).file;
    fs.mkdirSync(dataDir, { recursive: true });
    if (v2config && path.resolve(from) !== path.resolve(dataDir)) {
        writeFileAtomicSync(path.join(dataDir, 'config.json'), JSON.stringify(v2config, null, 2), { mode: 0o600 });
    }
    // Loading settings performs the config migration: secrets move to
    // secrets.json (0600) and a plaintext password becomes a scrypt hash.
    settingsFor(dataDir);
    if (v2vhosts !== undefined) writeFileAtomicSync(path.join(dataDir, 'vhosts.json'), JSON.stringify(vhosts, null, 2));
    if (v2bans !== undefined) writeFileAtomicSync(path.join(dataDir, 'blacklist.json'), JSON.stringify(bans, null, 2));
    if (v2sessions !== undefined && path.resolve(from) !== path.resolve(dataDir)) {
        writeFileAtomicSync(path.join(dataDir, 'dpsessions.json'), JSON.stringify(v2sessions));
    }
    report.workspaces = migrateWorkspaces(dataDir, { settings: settingsFor(dataDir) });
    const reportFile = path.join(dataDir, `migration-report-${stamp()}.json`);
    writeFileAtomicSync(reportFile, JSON.stringify(report, null, 2));
    report.reportFile = reportFile;
    return report;
}

// ---- multi-user mode ----
// Switches multiUser.enabled. Enabling also writes the workspace model if it
// is not there yet. Disabling deletes nothing: routes keep being served and
// every file stays; only other users' logins and the multi-user API stop.
function multiUser(dataDir, action) {
    const settings = settingsFor(dataDir);
    const current = settings.get().multiUser || {};
    if (action === 'enable' || action === 'disable') {
        if (action === 'enable') migrateWorkspaces(dataDir, { settings });
        settings.update({ multiUser: { ...current, enabled: action === 'enable' } });
    }
    const registry = createRegistry({ dataDir, log: quiet, readOnly: true });
    registry.load();
    return { enabled: settings.get().multiUser.enabled === true, workspaces: registry.listWorkspaces().length, users: registry.listUsers().length };
}

// ---- upstreams ----
// add: turns a single-port route into an upstream list on first use.
// Returns { ok, error? } with error 'domain' | 'target' | 'notFound' | 'last'.
function upstreamChange(dataDir, domain, op, targetText, { weight, backup, https: tls, insecure, undrain } = {}) {
    const store = createVhostStore({ file: path.join(dataDir, 'vhosts.json'), log: quiet });
    store.load();
    const route = store.get(normalizeHost(domain));
    if (!route || route.maintenance) return { ok: false, error: 'domain' };
    const target = parseTarget(targetText);
    if (!target) return { ok: false, error: 'target' };
    const strip = (u) => {
        const { key, label, canary, ...rest } = u;
        void key;
        void label;
        void canary;
        return rest;
    };
    const list = route.upstreams.map(strip);
    const same = (u) => (u.socket ? u.socket === target.socket : u.host === target.host && u.port === target.port);
    const i = list.findIndex(same);
    if (op === 'add') {
        const u = cleanUpstream({ ...target, weight: weight || 1, ...(backup ? { backup: true } : {}), ...(tls ? { protocol: 'https' } : {}), ...(tls && insecure ? { rejectUnauthorized: false } : {}) });
        if (!u) return { ok: false, error: 'target' };
        if (i >= 0) list[i] = u;
        else list.push(u);
    } else if (op === 'remove') {
        if (i < 0) return { ok: false, error: 'notFound' };
        list.splice(i, 1);
        if (!list.some((u) => !u.backup)) return { ok: false, error: 'last' };
    } else if (op === 'drain') {
        if (i < 0) return { ok: false, error: 'notFound' };
        if (undrain) delete list[i].drain;
        else list[i].drain = true;
    }
    const r = store.setOptions(domain, { ...route.options, upstreams: list });
    if (!r.ok) return { ok: false, error: 'target' };
    store.save();
    return { ok: true, upstreams: list.length };
}

// ---- attack mode control ----
// The running server owns the state machine; the CLI asks for a change by
// writing attack-control.json (picked up by hot reload or SIGHUP) and reads
// the state the server writes to attack-state.json.
function attackRequest(dataDir, mode) {
    if (!['on', 'off', 'auto'].includes(mode)) return false;
    writeFileAtomicSync(path.join(dataDir, 'attack-control.json'), JSON.stringify({ mode, at: new Date().toISOString() }), { mode: 0o600 });
    return true;
}
function attackStatus(dataDir) {
    const st = readJsonFile(path.join(dataDir, 'attack-state.json'));
    return st && typeof st === 'object' ? st : null;
}

// Moves sessions and statistics between storage backends and records the
// choice in config.json. The server must be stopped.
function migrateStorageCmd(dataDir, to) {
    const { migrateStorage } = require('../storage');
    // Every workspace's sessions and statistics move with the default ones.
    const repo = createRepository({ dataDir });
    const workspaces = repo.listIds().map((id) => {
        const ctx = repo.context(id);
        return { id, fileOf: (name) => repo.file(ctx, name === 'dpsessions' ? 'sessions' : 'stats') };
    });
    const r = migrateStorage({ dataDir, to, workspaces });
    settingsFor(dataDir).update({ storage: to });
    return r;
}

// Config as code on the data directory (src/config/ascode.js).
function ascodeStores(dataDir) {
    const { createRuleStore } = require('../rules/store');
    const { loadLocale } = require('../i18n');
    const settings = settingsFor(dataDir);
    const ruleStore = createRuleStore({
        file: path.join(dataDir, 'rules.json'),
        historyFile: path.join(dataDir, 'rules-history.json'),
        log: quiet,
        validateOptions: () => ({ messageKeys: Object.keys(loadLocale('tr').proxy.ruleMessages || {}), normalizeHost }),
    });
    ruleStore.load();
    return { settings, ruleStore, vhostsFile: path.join(dataDir, 'vhosts.json') };
}
function currentDoc(stores) {
    return require('../config/ascode').exportDoc(stores);
}
function configExport(dataDir) {
    return currentDoc(ascodeStores(dataDir));
}
// Reads and checks a document; returns { doc, check, stores } or { error }.
function configCheck(dataDir, file) {
    let doc;
    try {
        doc = JSON.parse(fs.readFileSync(file, 'utf8'));
    } catch (e) {
        return { error: e.code === 'ENOENT' ? 'ascode.missing' : 'ascode.json' };
    }
    const stores = ascodeStores(dataDir);
    return { doc, stores, check: require('../config/ascode').validateDoc(doc, stores) };
}
function configDiff(dataDir, file) {
    const r = configCheck(dataDir, file);
    if (r.error || !r.check.ok) return r;
    return { ...r, changes: require('../config/ascode').diffDoc(currentDoc(r.stores), r.check.clean) };
}
function configApply(dataDir, file, { dryRun = false } = {}) {
    const r = configDiff(dataDir, file);
    if (r.error || !r.check.ok || dryRun) return r;
    const done = require('../config/ascode').apply({ clean: r.check.clean, ...r.stores, dataDir, author: 'cli' });
    return { ...r, ...done };
}

module.exports = { workspaceCreate, workspaceList, workspaceDelete, userCreate, userDisable, userResetPassword, multiUser, migrateStorageCmd, configExport, configCheck, configDiff, configApply, status, addRoute, removeRoute, ban, unban, bansExport, bansImport, createBackup, readBackup, restoreBackup, migrate, attackRequest, attackStatus, upstreamChange, STATE_FILES };
