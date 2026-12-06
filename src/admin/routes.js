'use strict';

// The route table of the admin API: every route, who may call it, and what
// it is recorded as. Authorization is decided from this table before a
// handler runs; docs/openapi.yaml and the leak test suite are checked
// against it.
//
// level
//   public     no login (setup, session, login)
//   account    any signed-in user, about their own account
//   workspace  works on one workspace's data. Reached as
//              /api/v1/workspaces/{id}<wsPath> with the role below, and on
//              its legacy path (/api/...) for the default workspace, which
//              is the platform owner's
//   platform   platform owner only, legacy path only (machine-wide things)
//   manage     multi-user management (exists only while the mode is on);
//              role 'platform' = platform owner, otherwise the workspace
//              role needed on the workspace named in the path
//
// role (workspace and manage): viewer < editor < owner < platform.
// 'platform' on a workspace route means only the platform owner may do it,
// in any workspace (creating and deleting routes, decision 2).
//
// Tokens: a token needs the scope scopeFor() gives the route (null: never by
// token) and, in a workspace, a token role at least the route's role.

const { scopeFor } = require('./tokens');

const R = (key, level, role, audit) => ({ key, level, role: role || null, audit: audit || null });

const TABLE = [
    // ---- public
    R('GET /api/setup', 'public'),
    R('POST /api/setup', 'public', null, 'setup.completed'),
    R('GET /api/session', 'public'),
    R('POST /api/login', 'public', null, 'auth.login'),

    // ---- account
    R('POST /api/logout', 'account', null, 'auth.logout'),
    R('POST /api/password', 'account', null, 'auth.password.changed'),
    R('POST /api/2fa/setup', 'account'),
    R('POST /api/2fa/enable', 'account', null, 'auth.2fa.enabled'),
    R('POST /api/2fa/disable', 'account', null, 'auth.2fa.disabled'),

    // ---- workspace: read
    R('GET /api/status', 'workspace', 'viewer'),
    R('GET /api/metrics', 'workspace', 'viewer'),
    R('GET /api/metrics/history', 'workspace', 'viewer'),
    R('GET /api/metrics/countries', 'workspace', 'viewer'),
    R('GET /api/decisions', 'workspace', 'viewer'),
    R('GET /api/decision', 'workspace', 'viewer'),
    R('POST /api/decisions/test', 'workspace', 'viewer'),
    R('GET /api/config', 'workspace', 'viewer'),
    R('GET /api/whitelist', 'workspace', 'viewer'),
    R('GET /api/blacklist', 'workspace', 'viewer'),
    R('GET /api/bans', 'workspace', 'viewer'),
    R('GET /api/bans/export', 'workspace', 'viewer'),
    R('GET /api/v1/attack', 'workspace', 'viewer'),
    R('GET /api/v1/score', 'workspace', 'viewer'),
    R('GET /api/v1/score/top', 'workspace', 'viewer'),
    R('GET /api/v1/rules', 'workspace', 'viewer'),
    R('GET /api/v1/rules/versions', 'workspace', 'viewer'),
    R('GET /api/v1/rules/version', 'workspace', 'viewer'),
    R('POST /api/v1/rules/test', 'workspace', 'viewer'),
    R('POST /api/v1/rules/dry-run', 'workspace', 'viewer'),
    R('GET /api/posture', 'workspace', 'viewer'),
    R('GET /api/summary', 'workspace', 'viewer'),
    R('GET /api/events', 'workspace', 'viewer'),
    R('GET /api/vhosts', 'workspace', 'viewer'),
    R('GET /api/v1/routes', 'workspace', 'viewer'),
    R('GET /api/v1/cache', 'workspace', 'viewer'),
    R('GET /api/v1/cloudflare/bans', 'workspace', 'viewer'),
    R('GET /api/v1/cloudflare/dns', 'workspace', 'viewer'),
    R('GET /api/v1/notify', 'workspace', 'viewer'),
    R('GET /api/v1/certs', 'workspace', 'viewer'),
    R('GET /api/access-logs', 'workspace', 'viewer'),
    R('GET /api/sessions', 'workspace', 'viewer'),
    R('GET /api/sessions/logs', 'workspace', 'viewer'),
    R('GET /api/sessions/list', 'workspace', 'viewer'),
    R('GET /api/v1/metrics/prometheus', 'workspace', 'viewer'),
    R('GET /api/v1/error-pages', 'workspace', 'viewer'),

    // ---- workspace: editor
    R('POST /api/config', 'workspace', 'editor', 'config.updated'),
    R('POST /api/whitelist/add', 'workspace', 'editor', 'whitelist.added'),
    R('POST /api/whitelist/delete', 'workspace', 'editor', 'whitelist.removed'),
    R('POST /api/bans/add', 'workspace', 'editor', 'ban.created'),
    R('POST /api/bans/remove', 'workspace', 'editor', 'ban.removed'),
    // Bulk import: the same role as adding a ban; the preview changes nothing.
    R('POST /api/bans/import/preview', 'workspace', 'editor'),
    R('POST /api/bans/import', 'workspace', 'editor', 'ban.imported'),
    R('POST /api/sessions/ban', 'workspace', 'editor', 'ban.created'),
    R('POST /api/sessions/unban', 'workspace', 'editor', 'ban.removed'),
    R('POST /api/v1/rules', 'workspace', 'editor', 'rule.created'),
    R('POST /api/v1/rules/update', 'workspace', 'editor', 'rule.updated'),
    R('POST /api/v1/rules/delete', 'workspace', 'editor', 'rule.deleted'),
    R('POST /api/v1/rules/toggle', 'workspace', 'editor', 'rule.toggled'),
    R('POST /api/v1/rules/reorder', 'workspace', 'editor', 'rule.reordered'),
    R('POST /api/v1/rules/rollback', 'workspace', 'editor', 'rule.rolledBack'),
    R('POST /api/v1/cache/purge', 'workspace', 'editor', 'cache.purged'),
    R('POST /api/v1/notify/test', 'workspace', 'editor', 'notify.tested'),
    R('POST /api/v1/routes/options', 'workspace', 'editor', 'vhost.options'),
    // Upstream targets inside these two are refused for members (handler).
    R('POST /api/v1/routes/upstreams', 'workspace', 'editor', 'vhost.upstreams'),
    R('POST /api/v1/routes/canary', 'workspace', 'editor', 'vhost.canary'),
    R('POST /api/v1/config/validate', 'workspace', 'editor'),
    R('POST /api/v1/error-pages', 'workspace', 'editor', 'errorPage.updated'),

    // ---- workspace: owner
    R('GET /api/audit', 'workspace', 'owner'),
    R('GET /api/v1/config/export', 'workspace', 'owner'),
    R('POST /api/v1/config/apply', 'workspace', 'owner', 'config.applied'),
    R('GET /api/v1/tokens', 'workspace', 'owner'),
    R('POST /api/v1/tokens', 'workspace', 'owner', 'tokens.created'),
    R('POST /api/v1/tokens/revoke', 'workspace', 'owner', 'tokens.revoked'),
    R('POST /api/v1/cloudflare/bans/sync', 'workspace', 'owner', 'cloudflare.banSync'),
    R('POST /api/v1/cloudflare/dns/sync', 'workspace', 'owner', 'cloudflare.dnsSync'),
    R('POST /api/v1/certs', 'workspace', 'owner', 'certs.imported'),
    R('POST /api/v1/certs/delete', 'workspace', 'owner', 'certs.deleted'),
    R('GET /api/v1/webhooks', 'workspace', 'owner'),
    R('POST /api/v1/secrets', 'workspace', 'owner', 'secret.updated'),

    // ---- workspace: platform owner only (routes and domains, decision 2)
    R('POST /api/vhosts/add', 'workspace', 'platform', 'vhost.added'),
    R('POST /api/vhosts/delete', 'workspace', 'platform', 'vhost.removed'),

    // ---- platform (machine-wide; legacy path only)
    R('POST /api/reload', 'platform', 'platform', 'config.reloaded'),
    R('POST /api/v1/attack', 'platform', 'platform', 'attack.override'),
    R('POST /api/v1/score/reset', 'platform', 'platform', 'score.reset'),
    R('GET /api/v1/atr', 'platform', 'platform'),
    R('GET /api/v1/plugins', 'platform', 'platform'),
    R('GET /api/v1/workers', 'platform', 'platform'),
    R('POST /api/v1/workers/restart', 'platform', 'platform', 'workers.restarted'),
    R('POST /api/v1/certs/origin-pull-ca', 'platform', 'platform', 'certs.originPullCa'),
    R('POST /api/v1/certs/acme', 'platform', 'platform', 'certs.acmeRequested'),
    R('POST /api/dpsession/key', 'platform', 'platform', 'dpsession.key.rotated'),
    R('GET /api/logs', 'platform', 'platform'),
    // Version updates page: GitHub releases and the update agent.
    R('GET /api/v1/updates', 'platform', 'platform'),
    R('POST /api/v1/updates/check', 'platform', 'platform'),
    R('POST /api/v1/updates/install', 'platform', 'platform', 'update.requested'),
    R('POST /api/v1/updates/cancel', 'platform', 'platform', 'update.cancelled'),
    R('POST /api/v1/updates/settings', 'platform', 'platform', 'update.settings'),

    // ---- multi-user management (404 while the mode is off)
    R('GET /api/v1/me', 'manage', 'account'),
    R('GET /api/v1/me/sessions', 'manage', 'account'),
    R('POST /api/v1/me/logout-all', 'manage', 'account', 'auth.logoutAll'),
    R('POST /api/v1/me/avatar', 'manage', 'account', 'user.avatarChanged'),
    R('GET /api/v1/workspaces', 'manage', 'account'),
    R('POST /api/v1/workspaces', 'manage', 'platform', 'workspace.created'),
    R('GET /api/v1/workspaces/{id}', 'manage', 'viewer'),
    R('POST /api/v1/workspaces/{id}/update', 'manage', 'platform', 'workspace.updated'),
    R('POST /api/v1/workspaces/{id}/delete', 'manage', 'platform', 'workspace.deleted'),
    R('POST /api/v1/workspaces/{id}/export', 'manage', 'owner', 'workspace.exported'),
    R('POST /api/v1/workspaces/{id}/import', 'manage', 'platform', 'workspace.imported'),
    R('GET /api/v1/workspaces/{id}/members', 'manage', 'owner'),
    R('POST /api/v1/workspaces/{id}/members/set', 'manage', 'owner', 'member.set'),
    R('POST /api/v1/workspaces/{id}/members/remove', 'manage', 'owner', 'member.removed'),
    R('GET /api/v1/workspaces/{id}/admin-access', 'manage', 'owner'),
    R('GET /api/v1/users', 'manage', 'platform'),
    R('GET /api/v1/users/check', 'manage', 'platform'),
    R('POST /api/v1/users', 'manage', 'platform', 'user.created'),
    R('POST /api/v1/users/status', 'manage', 'platform', 'user.status'),
    R('POST /api/v1/users/reset-password', 'manage', 'platform', 'user.passwordReset'),
    R('POST /api/v1/users/delete', 'manage', 'platform', 'user.deleted'),
    R('GET /api/v1/platform/audit', 'manage', 'platform'),
];

// Workspace routes that extra members of the default workspace (editors and
// viewers, v3.2.1) may not call whatever their role. In the default
// workspace these stores are the platform's and act on every workspace's
// traffic: the whitelist and bans are global, rules without a host scope
// apply everywhere, the settings are config.json; notification channels,
// certificates, Cloudflare, error pages and the attack history are the
// platform's too. What stays: reads of the default workspace's data, route
// options and cache of its own routes, tests and dry runs.
const DEFAULT_MEMBER_DENIED = new Set([
    'POST /api/config',
    'POST /api/whitelist/add',
    'POST /api/whitelist/delete',
    'POST /api/bans/add',
    'POST /api/bans/remove',
    'POST /api/bans/import/preview',
    'POST /api/bans/import',
    'POST /api/sessions/ban',
    'POST /api/sessions/unban',
    'POST /api/v1/rules',
    'POST /api/v1/rules/update',
    'POST /api/v1/rules/delete',
    'POST /api/v1/rules/toggle',
    'POST /api/v1/rules/reorder',
    'POST /api/v1/rules/rollback',
    'POST /api/v1/notify/test',
    'POST /api/v1/error-pages',
    'GET /api/v1/notify',
    'GET /api/v1/certs',
    'GET /api/v1/cloudflare/bans',
    'GET /api/v1/cloudflare/dns',
    'GET /api/v1/error-pages',
    'GET /api/v1/attack',
]);

// '/api/bans/add' and '/api/v1/rules' -> '/bans/add' and '/rules': the path
// of a workspace route under /api/v1/workspaces/{id}.
const wsPathOf = (key) => key.split(' ')[1].replace(/^\/api(\/v1)?/, '');

const byKey = new Map();
const byWsKey = new Map(); // 'METHOD /wsPath' -> entry
for (const e of TABLE) {
    if (byKey.has(e.key)) throw new Error(`duplicate route: ${e.key}`);
    e.method = e.key.split(' ')[0];
    e.path = e.key.split(' ')[1];
    // What a token needs: the scope and whether tokens may call it at all.
    e.scope = e.level === 'public' || e.level === 'account' || e.level === 'manage' ? null : scopeFor(e.key);
    byKey.set(e.key, e);
    if (e.level === 'workspace') {
        e.wsPath = wsPathOf(e.key);
        const wk = `${e.method} ${e.wsPath}`;
        if (byWsKey.has(wk)) throw new Error(`workspace path collision: ${wk}`);
        byWsKey.set(wk, e);
    }
    Object.freeze(e);
}

const WORKSPACE_PREFIX = '/api/v1/workspaces/';
// Management routes below a workspace id, by 'METHOD suffix'.
const manageById = new Map(TABLE.filter((e) => e.path.startsWith(`${WORKSPACE_PREFIX}{id}`)).map((e) => [`${e.method} ${e.path.slice(`${WORKSPACE_PREFIX}{id}`.length)}`, e]));

// Resolves a request to { entry, workspaceId, scoped } or null.
//   scoped: true when the path names a workspace (/api/v1/workspaces/{id}/...)
function resolve(method, pathname) {
    if (pathname.startsWith(WORKSPACE_PREFIX)) {
        const rest = pathname.slice(WORKSPACE_PREFIX.length);
        const slash = rest.indexOf('/');
        const id = slash === -1 ? rest : rest.slice(0, slash);
        const sub = slash === -1 ? '' : rest.slice(slash);
        const entry = manageById.get(`${method} ${sub}`) || byWsKey.get(`${method} ${sub}`);
        return entry ? { entry, workspaceId: id, scoped: true } : null;
    }
    const entry = byKey.get(`${method} ${pathname}`);
    if (!entry || entry.path.includes('{id}')) return null;
    return { entry, workspaceId: null, scoped: false };
}

// Does any method exist for this path? (405 instead of 404)
function pathKnown(pathname) {
    return ['GET', 'POST'].some((m) => resolve(m, pathname));
}

for (const k of DEFAULT_MEMBER_DENIED) if (!byKey.has(k) || byKey.get(k).level !== 'workspace') throw new Error(`DEFAULT_MEMBER_DENIED: not a workspace route: ${k}`);

module.exports = { TABLE, resolve, pathKnown, wsPathOf, WORKSPACE_PREFIX, DEFAULT_MEMBER_DENIED };
