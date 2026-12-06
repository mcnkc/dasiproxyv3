'use strict';

// Optional server-side paging for list endpoints (GET /api/bans,
// /api/decisions, /api/access-logs, /api/logs).
//
// Without ?page and ?pageSize an endpoint answers as it always did (a plain
// array), so existing API clients, the CLI and the SDK keep working. With
// either one it answers one page:
//   { items, total, page, pageSize, totalPages }
// `page` is clamped to the last page (a page past the end after a delete
// shows the last one instead of nothing).

const { t } = require('../i18n');
const { HttpError } = require('./http');

const MAX_PAGE_SIZE = 200;
const MAX_PAGE = 1000000;
const MAX_SEARCH = 200;

const strictInt = (s) => (/^\d{1,7}$/.test(s) ? Number(s) : NaN);

// { page, pageSize } from the query, null when the caller asked for no
// paging, 400 page.invalid when a value is not a whole number in range.
function pageParams(url, defaultSize = 25) {
    const q = url.searchParams;
    if (!q.has('page') && !q.has('pageSize')) return null;
    const page = q.has('page') ? strictInt(q.get('page')) : 1;
    const pageSize = q.has('pageSize') ? strictInt(q.get('pageSize')) : defaultSize;
    if (!(page >= 1 && page <= MAX_PAGE) || !(pageSize >= 1 && pageSize <= MAX_PAGE_SIZE)) {
        throw new HttpError(400, 'page.invalid', t('errors.pageInvalid', { max: MAX_PAGE_SIZE }));
    }
    return { page, pageSize };
}

// Text folded for searching, the same on every page: lower case, and the
// Turkish dotless and dotted i both as "i", so "ip" finds "IP" and a capital
// dotted I (U+0130) finds "i" (tr-TR lower-casing turns I into the dotless i).
const fold = (s) => String(s).toLowerCase().replace(/\u0131/g, 'i').replace(/\u0307/g, '');

// The folded ?search text ('' when absent), at most 200 characters.
const searchParam = (url) => fold(String(url.searchParams.get('search') || '').trim().slice(0, MAX_SEARCH));

// Does any of the values contain the (folded) search text?
const matches = (q, values) => !q || values.some((v) => v !== null && v !== undefined && fold(v).includes(q));

// One page of an already filtered and ordered list.
function pageOf(list, { page, pageSize }) {
    const total = list.length;
    const totalPages = Math.max(1, Math.ceil(total / pageSize));
    const p = Math.min(page, totalPages);
    return { items: list.slice((p - 1) * pageSize, p * pageSize), total, page: p, pageSize, totalPages };
}

module.exports = { pageParams, searchParam, matches, pageOf, fold, strictInt, MAX_PAGE_SIZE, MAX_PAGE };
