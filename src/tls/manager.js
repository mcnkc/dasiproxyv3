'use strict';

// TLS for the HTTPS listener: certificate store with SNI and hot reload,
// a self-signed fallback so the listener always starts, Cloudflare
// Authenticated Origin Pulls (mTLS) and ACME HTTP-01 issuance/renewal.
//
// Settings (all off by default):
//   https: { enabled, port, host, minVersion, defaultCert, originPull, expiryAlertDays }
//   acme:  { enabled, directoryUrl, email, domains, renewDays }

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { createCertStore } = require('./certs');
const { createAcmeClient } = require('./acme');
const { selfSigned } = require('./der');
const { writeFileAtomicSync } = require('../util/atomic-write');

const HTTPS_DEFAULTS = { enabled: false, port: 443, host: '0.0.0.0', minVersion: 'TLSv1.2', defaultCert: '', originPull: false, expiryAlertDays: [14, 7, 1] };
const ACME_DEFAULTS = { enabled: false, directoryUrl: 'https://acme-v02.api.letsencrypt.org/directory', email: '', domains: [], renewDays: 30 };
const ORIGIN_PULL_CA = 'origin-pull-ca.pem';
const ACME_ACCOUNT_KEY = 'acme-account.key';
const CHALLENGE_PREFIX = '/.well-known/acme-challenge/';
const TOKEN_RE = /^[A-Za-z0-9_-]{8,256}$/;

function createTlsManager({ dataDir, getConfig, log, broadcast = () => {}, fetchImpl, now = () => Date.now(), acmePollMs }) {
    const dir = path.join(dataDir, 'certs');
    const httpsSettings = () => ({ ...HTTPS_DEFAULTS, ...(getConfig().https || {}) });
    const acmeSettings = () => ({ ...ACME_DEFAULTS, ...(getConfig().acme || {}) });
    // With origin pulls every SNI context carries the CA: the client
    // certificate is checked against the context SNI selected.
    const store = createCertStore({ dir, log, now, getDefaultName: () => httpsSettings().defaultCert || null, contextExtras: () => (httpsSettings().originPull ? { ca: originPullCa() || undefined } : {}) });
    store.load();

    // Pending HTTP-01 answers (token -> key authorization). Changes are
    // broadcast so every cluster worker can answer the CA.
    const challenges = new Map();
    const challengeApi = {
        set(token, value) {
            challenges.set(token, value);
            broadcast({ type: 'acme', token, value });
        },
        delete(token) {
            challenges.delete(token);
            broadcast({ type: 'acme', token, value: null });
        },
    };
    function applyRemoteChallenge(msg) {
        if (!msg || typeof msg.token !== 'string' || !TOKEN_RE.test(msg.token)) return;
        if (typeof msg.value === 'string' && msg.value.length <= 512) challenges.set(msg.token, msg.value);
        else challenges.delete(msg.token);
    }
    // Answers an ACME challenge request; false when it is not one.
    function answerChallenge(req, res) {
        if (!challenges.size || req.method !== 'GET' || !req.url.startsWith(CHALLENGE_PREFIX)) return false;
        const value = challenges.get(req.url.slice(CHALLENGE_PREFIX.length));
        if (value === undefined) return false;
        res.writeHead(200, { 'Content-Type': 'text/plain', 'Cache-Control': 'no-store' });
        res.end(value);
        return true;
    }

    let fallback = null;
    function defaultPair() {
        const e = store.defaultEntry();
        if (e) return { cert: e.cert, key: e.key };
        // No certificate yet: a self-signed one (Cloudflare "Full" accepts it).
        if (!fallback) fallback = selfSigned(['localhost'], { now: now() });
        return fallback;
    }

    function originPullCa() {
        try {
            return fs.readFileSync(path.join(dir, ORIGIN_PULL_CA), 'utf8');
        } catch {
            return null;
        }
    }
    function putOriginPullCa(pem) {
        let x509;
        try {
            x509 = new crypto.X509Certificate(String(pem));
        } catch {
            throw Object.assign(new Error('certs.badCert'), { code: 'certs.badCert' });
        }
        if (!x509.ca) throw Object.assign(new Error('certs.notCa'), { code: 'certs.notCa' });
        if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
        writeFileAtomicSync(path.join(dir, ORIGIN_PULL_CA), String(pem), { mode: 0o644 });
        reload();
        return { subject: x509.subject, validTo: Date.parse(x509.validTo) };
    }

    // Defense in depth for origin pulls: a request on a TLS socket whose
    // client certificate was not verified is dropped.
    function clientRejected(socket) {
        return Boolean(socket && socket.encrypted && httpsSettings().originPull && !socket.authorized);
    }

    // Options for https.createServer. Throws 'certs.originPullCa' when origin
    // pulls are on but no CA is stored (fail closed: no listener).
    function serverOptions() {
        const s = httpsSettings();
        const pair = defaultPair();
        const opts = { ...pair, minVersion: s.minVersion, SNICallback: (name, cb) => (store.match(name) ? store.sniCallback(name, cb) : cb(null, null)) };
        if (s.originPull) {
            const ca = originPullCa();
            if (!ca) throw Object.assign(new Error('certs.originPullCa'), { code: 'certs.originPullCa' });
            Object.assign(opts, { requestCert: true, rejectUnauthorized: true, ca });
        }
        return opts;
    }

    // Keeps the listener's default certificate current after a reload.
    let server = null;
    function attach(s) {
        server = s;
    }
    function reload() {
        const n = store.load();
        if (server) {
            try {
                server.setSecureContext(serverOptions());
            } catch (e) {
                log.error('[TLS] reload failed:', e.code || e.message);
            }
        }
        return n;
    }
    let watcher = null;
    function watch() {
        if (watcher) return;
        if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
        let timer = null;
        try {
            const w = fs.watch(dir, () => {
                clearTimeout(timer);
                timer = setTimeout(() => log.info('[TLS] certificates reloaded:', reload()), 300);
            });
            w.on('error', (e) => log.error('[TLS] watch error:', e.message));
            watcher = { close: () => (clearTimeout(timer), w.close()) };
        } catch (e) {
            log.error('[TLS] watch error:', e.message);
        }
    }

    // ---- ACME ----
    const acmeState = { running: false, lastRun: null, lastError: null, lastIssued: null };
    function accountKey() {
        const file = path.join(dir, ACME_ACCOUNT_KEY);
        try {
            return crypto.createPrivateKey(fs.readFileSync(file, 'utf8'));
        } catch {
            const { privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
            if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
            writeFileAtomicSync(file, privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
            return privateKey;
        }
    }
    const certName = (domains) => `acme-${domains[0].replace(/^\*\./, '_wildcard.')}`;
    function needsRenewal(s) {
        const e = store.get(certName(s.domains));
        if (!e) return true;
        return e.info.validTo - now() < s.renewDays * 86400000;
    }
    async function issueNow({ force = false } = {}) {
        const s = acmeSettings();
        if (!s.enabled || !s.domains.length) throw Object.assign(new Error('acme.disabled'), { code: 'acme.disabled' });
        if (acmeState.running) return acmeState;
        if (!force && !needsRenewal(s)) return acmeState;
        acmeState.running = true;
        acmeState.lastRun = now();
        try {
            const client = createAcmeClient({ directoryUrl: s.directoryUrl, accountKey: accountKey(), email: s.email, challenges: challengeApi, ...(fetchImpl ? { fetchImpl } : {}), ...(acmePollMs !== undefined ? { pollMs: acmePollMs } : {}) });
            const { cert, key } = await client.issue(s.domains);
            store.put(certName(s.domains), cert, key);
            reload();
            acmeState.lastIssued = now();
            acmeState.lastError = null;
            log.info('[ACME] certificate issued for', s.domains.join(','));
        } catch (e) {
            acmeState.lastError = e.code || e.message;
            log.error('[ACME] issuance failed:', e.message);
        } finally {
            acmeState.running = false;
        }
        return acmeState;
    }
    function acmeStatus() {
        const s = acmeSettings();
        const e = s.domains.length ? store.get(certName(s.domains)) : null;
        return { enabled: s.enabled, domains: s.domains, ...acmeState, certificate: e ? e.name : null, validTo: e ? e.info.validTo : null };
    }
    // Daily check (leader only): renews when due.
    function renewTick() {
        const s = acmeSettings();
        if (s.enabled && s.domains.length && needsRenewal(s)) issueNow().catch(() => {});
    }

    function status() {
        const s = httpsSettings();
        return { https: { enabled: s.enabled, port: s.port, originPull: s.originPull, defaultCert: s.defaultCert, listening: Boolean(server && server.listening) }, certs: store.list(), originPullCa: Boolean(originPullCa()), acme: acmeStatus() };
    }

    function close() {
        if (watcher) watcher.close();
        watcher = null;
    }

    return { store, clientRejected, httpsSettings, serverOptions, attach, reload, watch, close, answerChallenge, applyRemoteChallenge, putOriginPullCa, issueNow, renewTick, acmeStatus, status, challenges };
}

module.exports = { createTlsManager, HTTPS_DEFAULTS, ACME_DEFAULTS };
