'use strict';

// dasiiproxy API client. No dependencies; Node 18+ (global fetch) or any
// runtime with fetch. Authenticate with a scoped API token created on the
// Ayarlar page (Settings) or POST /api/v1/tokens.
//
//   const { DasiiClient } = require('./sdk/dasiiproxy');
//   const api = new DasiiClient({ baseUrl: 'http://127.0.0.1:8081', token: process.env.DASII_TOKEN });
//   await api.bans.add('203.0.113.9', { minutes: 60, reason: 'scanner' });
//
// Every method resolves the JSON body; non-2xx answers reject with a
// DasiiError carrying status, code and details.

class DasiiError extends Error {
    constructor(status, body) {
        super((body && body.error) || `HTTP ${status}`);
        this.name = 'DasiiError';
        this.status = status;
        this.code = body && body.code;
        this.details = body && body.details;
    }
}

class DasiiClient {
    constructor({ baseUrl, token, fetchImpl = globalThis.fetch, timeoutMs = 15000 } = {}) {
        if (!baseUrl) throw new Error('baseUrl is required');
        if (!token) throw new Error('token is required');
        if (typeof fetchImpl !== 'function') throw new Error('fetch is not available');
        this.baseUrl = String(baseUrl).replace(/\/$/, '');
        this.token = token;
        this.fetch = fetchImpl;
        this.timeoutMs = timeoutMs;

        const get = (p) => this.request('GET', p);
        const post = (p, body) => this.request('POST', p, body || {});
        this.status = () => get('/api/status');
        this.bans = {
            // No options: every ban (an array). { page, pageSize, search }:
            // one page, newest first: { items, total, page, pageSize, totalPages }.
            list: ({ page, pageSize, search } = {}) => {
                const q = new URLSearchParams();
                if (page !== undefined) q.set('page', String(page));
                if (pageSize !== undefined) q.set('pageSize', String(pageSize));
                if (search) q.set('search', String(search));
                const qs = q.toString();
                return get(qs ? `/api/bans?${qs}` : '/api/bans');
            },
            add: (target, { minutes = 0, reason = '' } = {}) => post('/api/bans/add', { target, durationMinutes: minutes, reason }),
            remove: (target) => post('/api/bans/remove', { target }),
            // Bulk transfer: the JSON export document, and an import of a JSON
            // or CSV file's text ({ format, mode: 'merge' | 'replace' }).
            exportJson: () => get('/api/bans/export?format=json'),
            previewImport: (content, { format, mode = 'merge' } = {}) => post('/api/bans/import/preview', { content, format, mode }),
            import: (content, { format, mode = 'merge' } = {}) => post('/api/bans/import', { content, format, mode }),
        };
        this.routes = {
            list: () => get('/api/v1/routes'),
            add: (domain, port) => post('/api/vhosts/add', { domain, port: String(port) }),
            remove: (domain) => post('/api/vhosts/delete', { domain }),
            setOptions: (domain, options) => post('/api/v1/routes/upstreams', { domain, ...options }),
        };
        this.rules = {
            list: () => get('/api/v1/rules'),
            create: (rule) => post('/api/v1/rules', rule),
            update: (id, rule) => post('/api/v1/rules/update', { ...rule, id }),
            remove: (id) => post('/api/v1/rules/delete', { id }),
            toggle: (id, enabled) => post('/api/v1/rules/toggle', { id, enabled }),
        };
        this.cache = { stats: () => get('/api/v1/cache'), purge: (domain, prefix) => post('/api/v1/cache/purge', { domain, prefix }) };
        this.attack = { status: () => get('/api/v1/attack'), set: (mode) => post('/api/v1/attack', { mode }) };
        this.config = {
            export: () => get('/api/v1/config/export'),
            validate: (doc) => post('/api/v1/config/validate', { doc }),
            apply: (doc, { dryRun = false } = {}) => post('/api/v1/config/apply', { doc, dryRun }),
        };
        this.metrics = () => get('/api/metrics');
    }

    async request(method, path, body) {
        const ctrl = new AbortController();
        const timer = setTimeout(() => ctrl.abort(), this.timeoutMs);
        try {
            const res = await this.fetch(this.baseUrl + path, {
                method,
                headers: { authorization: `Bearer ${this.token}`, ...(body !== undefined ? { 'content-type': 'application/json' } : {}) },
                body: body !== undefined ? JSON.stringify(body) : undefined,
                signal: ctrl.signal,
            });
            const text = await res.text();
            let json = null;
            try {
                json = text ? JSON.parse(text) : null;
            } catch {
                json = { error: text.slice(0, 200) };
            }
            if (!res.ok) throw new DasiiError(res.status, json);
            return json;
        } finally {
            clearTimeout(timer);
        }
    }
}

module.exports = { DasiiClient, DasiiError };
