'use strict';

// Ban list import and export (JSON, CSV), for moving bans between servers.
// Pure functions: the API, the dashboard and the CLI share them, and the
// ban store applies the result in one batch (bans.js importEntries).
//
// Export
//   JSON  { dasiiproxy: 'bans', version: 1, exportedAt, count, bans: [
//           { target, reason, source, createdAt, expiresAt } ] }
//         times in epoch ms like blacklist.json; expiresAt null = permanent;
//         one compact ban per line, so MAX_IMPORT_ROWS bans fit in
//         MAX_IMPORT_BYTES and an export can always be imported again
//   CSV   target,reason,source,created_at,expires_at (ISO 8601, empty
//         expires_at = permanent), RFC 4180 quoting, UTF-8 with a BOM.
//         A cell starting with = + - @ tab or CR gets a leading ' so a
//         spreadsheet never runs it as a formula; import removes it again.
// Import
//   JSON: the export document, or a bare array (blacklist.json v2 strings
//   or v3 objects). CSV: a header row naming the columns (target or ip is
//   required; the others are optional), in any order.
//   Every row is checked on its own: an invalid row is reported and
//   skipped, an expired one is skipped, a target seen before (in the file,
//   or already banned at least as long when merging) is a duplicate; a
//   merge extends a live ban the file holds for longer, like ban() does.
//   Refused rows: ranges wider than /8 (IPv4) or /16 (IPv6) and loopback,
//   which would take every site down; a source outside SOURCES.
//   Times: epoch ms, epoch seconds (below 1e11), or ISO 8601 (a time
//   without a zone is UTC, so every server reads the same instant).
//   A replace that would drop bans while the file has invalid rows or adds
//   nothing is refused (replaceUnsafe) unless forced: a broken file must
//   not empty the list. A malformed CSV (an unclosed quote) rejects the
//   whole file. Whole-file limits: MAX_IMPORT_BYTES and MAX_IMPORT_ROWS.

const { t } = require('../i18n');
const { normalizeTarget } = require('./bans');
const { parseCidr } = require('./ip');

const MAX_IMPORT_BYTES = 4 * 1024 * 1024;
const MAX_IMPORT_ROWS = 10000;
// Row errors returned to the caller; the counts are always complete.
const MAX_ROW_ERRORS = 100;
const MAX_REASON = 200;
const MAX_TIME = 8.64e15; // the largest valid Date
// The ban sources a store writes (bans.js callers); anything else is not ours.
const SOURCES = new Set(['manual', 'rateLimit', 'honeypot', 'dpsession', 'score']);
const MIN_PREFIX = { ipv4: 8, ipv6: 16 };
const FORMULA_START = /^[=+\-@\t\r]/;
const CSV_COLUMNS = ['target', 'reason', 'source', 'created_at', 'expires_at'];
const HEADER_ALIASES = {
    target: 'target',
    ip: 'target',
    cidr: 'target',
    reason: 'reason',
    source: 'source',
    created: 'createdAt',
    createdat: 'createdAt',
    created_at: 'createdAt',
    expires: 'expiresAt',
    expiresat: 'expiresAt',
    expires_at: 'expiresAt',
};

// code: 'ban.import.*'; status: the HTTP answer for the API.
class TransferError extends Error {
    constructor(code, status = 400) {
        super(code);
        this.code = code;
        this.status = status;
    }
}

// 'ban.import.tooManyRows' -> the Turkish text (errors.banImport.*).
const describe = (code) => t(`errors.banImport.${String(code).split('.').pop()}`, { maxRows: MAX_IMPORT_ROWS, maxMb: MAX_IMPORT_BYTES / 1048576 });

const active = (e, t0) => e.expiresAt === null || e.expiresAt === undefined || e.expiresAt > t0;
const byCreated = (a, z) => (a.createdAt || 0) - (z.createdAt || 0) || (a.target < z.target ? -1 : 1);

// ---- export

function exportJson(entries, { now = Date.now() } = {}) {
    const bans = entries
        .filter((e) => active(e, now))
        .sort(byCreated)
        .map((e) => ({ target: e.target, reason: e.reason, source: e.source, createdAt: e.createdAt, expiresAt: e.expiresAt === undefined ? null : e.expiresAt }));
    const head = JSON.stringify({ dasiiproxy: 'bans', version: 1, exportedAt: new Date(now).toISOString(), count: bans.length }).slice(0, -1);
    if (!bans.length) return `${head},"bans":[]}\n`;
    return `${head},"bans":[\n${bans.map((b) => JSON.stringify(b)).join(',\n')}\n]}\n`;
}

// One CSV cell: formula starts neutralised, quoted when needed.
function csvCell(value) {
    let s = value === null || value === undefined ? '' : String(value);
    // A value that already looks guarded gets one more ' so import restores it.
    if (FORMULA_START.test(s) || GUARDED.test(s)) s = `'${s}`;
    if (/[",\r\n]/.test(s) || s !== s.trim()) s = `"${s.replace(/"/g, '""')}"`;
    return s;
}

const iso = (ms) => (Number.isFinite(ms) ? new Date(ms).toISOString() : '');

function exportCsv(entries, { now = Date.now() } = {}) {
    const rows = [CSV_COLUMNS.join(',')];
    for (const e of entries.filter((x) => active(x, now)).sort(byCreated)) {
        rows.push([e.target, e.reason, e.source, iso(e.createdAt), iso(e.expiresAt)].map(csvCell).join(','));
    }
    return `﻿${rows.join('\r\n')}\r\n`;
}

// ---- import: reading the file

// RFC 4180 records: [{ line, cells }]. Blank lines are skipped. Stops with
// tooManyRows as soon as there are more records than maxRecords.
function parseCsv(text, maxRecords) {
    const out = [];
    let cells = [];
    let cell = '';
    let quoted = false;
    let afterQuote = false;
    let line = 1;
    let start = 1;
    const endCell = () => {
        cells.push(cell);
        cell = '';
        afterQuote = false;
    };
    const endRecord = () => {
        endCell();
        if (!(cells.length === 1 && cells[0].trim() === '')) {
            out.push({ line: start, cells });
            if (out.length > maxRecords) throw new TransferError('ban.import.tooManyRows', 413);
        }
        cells = [];
    };
    for (let i = 0; i < text.length; i++) {
        const c = text[i];
        if (quoted) {
            if (c === '"') {
                if (text[i + 1] === '"') {
                    cell += '"';
                    i++;
                } else {
                    quoted = false;
                    afterQuote = true;
                }
            } else {
                if (c === '\n') line++;
                cell += c;
            }
            continue;
        }
        if (c === '"' && cell === '' && !afterQuote) quoted = true;
        else if (c === ',') endCell();
        else if (c === '\r' || c === '\n') {
            if (c === '\r' && text[i + 1] === '\n') i++;
            endRecord();
            line++;
            start = line;
        } else if (afterQuote) throw new TransferError('ban.import.csv');
        else cell += c;
    }
    if (quoted) throw new TransferError('ban.import.csv');
    endRecord();
    return out;
}

// A cell exported with a formula guard gets its value back.
// Guarded: ' then a formula start, or ' then a value that looked guarded.
const GUARDED = /^'+[=+\-@\t\r]/;
const unguard = (s) => (GUARDED.test(s) ? s.slice(1) : s);

function csvRows(text) {
    const records = parseCsv(text, MAX_IMPORT_ROWS + 1);
    if (!records.length) throw new TransferError('ban.import.empty');
    const header = records[0].cells.map((h) => HEADER_ALIASES[unguard(h).trim().toLowerCase()] || null);
    if (!header.includes('target')) throw new TransferError('ban.import.header');
    // Two columns for one field (ip and target): which one wins would be a guess.
    const named = header.filter(Boolean);
    if (new Set(named).size !== named.length) throw new TransferError('ban.import.header');
    return records.slice(1).map((r) => {
        const obj = {};
        header.forEach((key, i) => {
            if (!key || r.cells[i] === undefined) return;
            const v = unguard(r.cells[i]);
            // Empty optional cells are "not given" (empty expires_at = permanent).
            if (key === 'target' || v.trim() !== '') obj[key] = key === 'reason' ? v : v.trim();
        });
        return { row: r.line, value: obj };
    });
}

function jsonRows(text) {
    let doc;
    try {
        doc = JSON.parse(text);
    } catch {
        throw new TransferError('ban.import.json');
    }
    const list = Array.isArray(doc) ? doc : doc && typeof doc === 'object' && Array.isArray(doc.bans) ? doc.bans : null;
    if (!list) throw new TransferError('ban.import.json');
    if (list.length > MAX_IMPORT_ROWS) throw new TransferError('ban.import.tooManyRows', 413);
    return list.map((value, i) => ({ row: i + 1, value }));
}

// 'json' | 'csv' | undefined (guessed from the first character).
function detectFormat(text, format) {
    if (format === 'json' || format === 'csv') return format;
    if (format !== undefined && format !== null && format !== '') throw new TransferError('ban.import.format');
    return /^\s*[[{]/.test(text) ? 'json' : 'csv';
}

// File text -> { format, rows: [{ row, value }] }. Throws TransferError.
function readImport(text, format) {
    if (typeof text !== 'string') throw new TransferError('ban.import.content');
    if (Buffer.byteLength(text, 'utf8') > MAX_IMPORT_BYTES) throw new TransferError('ban.import.tooLarge', 413);
    const body = text.charCodeAt(0) === 0xfeff ? text.slice(1) : text;
    if (body.trim() === '') throw new TransferError('ban.import.empty');
    const f = detectFormat(body, format);
    return { format: f, rows: f === 'json' ? jsonRows(body) : csvRows(body) };
}

// ---- import: checking the rows

// Below this an epoch number is in seconds (1e11 ms is March 1973).
const SECONDS_BELOW = 1e11;

// Epoch ms or seconds, a digit string or an ISO date -> ms; null when not
// given; undefined when invalid.
function parseTime(v) {
    if (v === undefined || v === null || v === '') return null;
    let ms;
    if (typeof v === 'number' || (typeof v === 'string' && /^\d{1,16}$/.test(v.trim()))) {
        ms = Number(v);
        if (ms < SECONDS_BELOW) ms *= 1000;
    } else if (typeof v === 'string' && /^\d{4}-\d{2}-\d{2}(?:$|[T ])/.test(v.trim())) {
        const text = v.trim().replace(' ', 'T');
        // A time without a zone is UTC (Date.parse would use the server's zone).
        ms = Date.parse(/T/.test(text) && !/(?:Z|[+-]\d{2}:?\d{2})$/i.test(text) ? `${text}Z` : text);
    } else return undefined;
    return Number.isFinite(ms) && ms >= 0 && ms <= MAX_TIME ? Math.floor(ms) : undefined;
}

// One row -> { entry } | { error: code } | { expired: true }.
function checkRow(value, t0) {
    const obj = typeof value === 'string' ? { target: value } : value;
    if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return { error: 'ban.import.row' };
    const target = normalizeTarget(typeof obj.target === 'string' ? obj.target.trim() : obj.target);
    if (!target) return { error: 'ban.import.target' };
    const c = parseCidr(target);
    if (c.prefix < MIN_PREFIX[c.family]) return { error: 'ban.import.rangeTooWide' };
    if ((c.family === 'ipv4' && c.ip.startsWith('127.')) || (c.family === 'ipv6' && (c.ip === '::1' || c.ip === '::'))) return { error: 'ban.import.loopback' };
    let reason = 'import';
    if (obj.reason !== undefined && obj.reason !== null) {
        if (typeof obj.reason !== 'string') return { error: 'ban.import.reason' };
        const clean = obj.reason.replace(/[\u0000-\u001f\u007f]+/g, ' ').trim().slice(0, MAX_REASON);
        if (clean) reason = clean;
    }
    let source = 'manual';
    if (obj.source !== undefined && obj.source !== null && obj.source !== '') {
        if (typeof obj.source !== 'string' || !SOURCES.has(obj.source)) return { error: 'ban.import.source' };
        source = obj.source;
    }
    const created = parseTime(obj.createdAt);
    if (created === undefined) return { error: 'ban.import.created' };
    const expires = parseTime(obj.expiresAt);
    if (expires === undefined) return { error: 'ban.import.expires' };
    if (expires !== null && expires <= t0) return { expired: true };
    return { entry: { target, reason, source, createdAt: created === null ? t0 : Math.min(created, t0), expiresAt: expires } };
}

// What an import would do, without doing it.
//   rows     from readImport
//   current  the bans of the store now (entries)
//   mode     'merge' keeps current bans and skips targets already banned
//            at least as long (a longer ban in the file extends them);
//            'replace' makes the file the whole list
// -> { entries (to store), counts, errors, unsafe }
//   unsafe: a replace that drops bans while the file has invalid rows or
//   adds nothing; the callers refuse it unless forced.
const outlasts = (a, b) => b !== null && (a === null || a > b);
function planImport(rows, current, { mode = 'merge', now = Date.now() } = {}) {
    if (mode !== 'merge' && mode !== 'replace') throw new TransferError('ban.import.mode');
    const existing = new Map(current.filter((e) => active(e, now)).map((e) => [e.target, e.expiresAt === undefined ? null : e.expiresAt]));
    const seen = new Set();
    const entries = [];
    const errors = [];
    const counts = { total: rows.length, added: 0, skipped: 0, invalid: 0, duplicates: 0, removed: 0 };
    for (const { row, value } of rows) {
        const r = checkRow(value, now);
        if (r.error) {
            counts.invalid++;
            if (errors.length < MAX_ROW_ERRORS) errors.push({ row, code: r.error });
        } else if (r.expired) counts.skipped++;
        else if (seen.has(r.entry.target) || (mode === 'merge' && existing.has(r.entry.target) && !outlasts(r.entry.expiresAt, existing.get(r.entry.target)))) counts.duplicates++;
        else {
            seen.add(r.entry.target);
            entries.push(r.entry);
        }
    }
    counts.added = entries.length;
    if (mode === 'replace') for (const target of existing.keys()) if (!seen.has(target)) counts.removed++;
    const unsafe = mode === 'replace' && counts.removed > 0 && (counts.invalid > 0 || counts.added === 0);
    return { entries, counts, errors, errorsTruncated: counts.invalid > errors.length, unsafe };
}

module.exports = { SOURCES, exportJson, exportCsv, csvCell, parseCsv, readImport, planImport, checkRow, describe, TransferError, MAX_IMPORT_BYTES, MAX_IMPORT_ROWS, MAX_ROW_ERRORS, CSV_COLUMNS };
