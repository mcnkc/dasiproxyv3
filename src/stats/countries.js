'use strict';

// Requests per visitor country, from Cloudflare's CF-IPCountry header, in
// fixed memory.
//
// Trust: the header is believed only when the request came through
// Cloudflare (client.viaCloudflare from the client IP resolver in
// src/security/ip.js, the same rule the builtin:country check uses).
// Anything else, a missing header and any value that is not a known code
// count as 'XX' (unknown), so a visitor cannot invent new labels.
//
// Codes are a fixed list: ISO 3166-1 alpha-2, XK (Kosovo, as Cloudflare
// reports it) and Cloudflare's XX (unknown) and T1 (Tor). One time slot is a
// typed array of [requests, blocked] per code, allocated when the slot first
// sees traffic. Slots: 60 minutes (1h), 168 hours (24h, 7d), 30 days (30d).

const ISO = 'AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW';
const UNKNOWN = 'XX';
const CODES = Object.freeze([...ISO.split(' '), 'XK', UNKNOWN, 'T1']);
const INDEX = new Map(CODES.map((c, i) => [c, i]));
const N = CODES.length;
const MAX = 0xffffffff;

const MINUTE = 60000;
const HOUR = 60 * MINUTE;
const DAY = 24 * HOUR;
// range -> [ring, slots]
const RANGES = { '1h': ['minutes', 60], '24h': ['hours', 24], '7d': ['hours', 168], '30d': ['days', 30] };

// The country of a request: the CF-IPCountry value when the request came
// through Cloudflare and the value is a known code, otherwise 'XX'.
function countryOf(client, header) {
    if (!client || client.viaCloudflare !== true) return UNKNOWN;
    const v = Array.isArray(header) ? header[0] : header;
    return typeof v === 'string' && INDEX.has(v) ? v : UNKNOWN;
}

const count = (v) => (Number.isSafeInteger(v) && v > 0 ? v : 0);

// Ring of time slots; a slot is cleared when its time comes round again.
function slotRing(size, slotMs) {
    const times = new Array(size).fill(-1);
    const data = new Array(size).fill(null);
    return {
        // The counters of the slot holding `now` (allocated on first use).
        at(now) {
            const k = Math.floor(now / slotMs);
            const i = k % size;
            if (times[i] !== k) {
                times[i] = k;
                data[i] = null;
            }
            if (!data[i]) data[i] = new Uint32Array(2 * N);
            return data[i];
        },
        // Adds the last n slots (the current one included) into out.
        sumInto(now, n, out) {
            const k = Math.floor(now / slotMs);
            for (let j = 0; j < n && j < size; j++) {
                const i = (k - j) % size;
                if (i < 0 || times[i] !== k - j || !data[i]) continue;
                for (let x = 0; x < 2 * N; x++) out[x] += data[i][x];
            }
        },
        // Non-empty slots still inside the ring, oldest first, as { t, c: { code: [requests, blocked] } }.
        entries(now) {
            const k = Math.floor(now / slotMs);
            const out = [];
            for (let j = size - 1; j >= 0; j--) {
                const i = (k - j) % size;
                if (i < 0 || times[i] !== k - j || !data[i]) continue;
                const c = {};
                for (let x = 0; x < N; x++) if (data[i][2 * x] || data[i][2 * x + 1]) c[CODES[x]] = [data[i][2 * x], data[i][2 * x + 1]];
                if (Object.keys(c).length) out.push({ t: (k - j) * slotMs, c });
            }
            return out;
        },
        restore(entries, now) {
            if (!Array.isArray(entries)) return;
            const k = Math.floor(now / slotMs);
            for (const e of entries.slice(-size)) {
                if (!e || typeof e !== 'object' || !Number.isFinite(e.t) || !e.c || typeof e.c !== 'object') continue;
                const slot = Math.floor(e.t / slotMs);
                if (slot > k || slot <= k - size) continue; // outside the window (or from the future)
                const i = slot % size;
                if (times[i] > slot) continue;
                times[i] = slot;
                data[i] = new Uint32Array(2 * N);
                for (const [code, v] of Object.entries(e.c)) {
                    const x = INDEX.get(code);
                    if (x === undefined || !Array.isArray(v)) continue;
                    data[i][2 * x] = Math.min(MAX, count(v[0]));
                    data[i][2 * x + 1] = Math.min(MAX, count(v[1]));
                }
            }
        },
    };
}

function createCountryStats({ now = () => Date.now() } = {}) {
    const rings = { minutes: slotRing(60, MINUTE), hours: slotRing(168, HOUR), days: slotRing(30, DAY) };
    // Built once: add() runs on every request, up to three times.
    const RING_LIST = [rings.minutes, rings.hours, rings.days];

    function add(code, requests, blocked) {
        const x = INDEX.get(code);
        if (x === undefined) return;
        const t = now();
        for (const ring of RING_LIST) {
            const a = ring.at(t);
            // Saturating: a counter never wraps round to a small number.
            a[2 * x] = Math.min(MAX, a[2 * x] + requests);
            a[2 * x + 1] = Math.min(MAX, a[2 * x + 1] + blocked);
        }
    }

    return {
        // One finished request.
        hit(code, blocked) {
            add(INDEX.has(code) ? code : UNKNOWN, 1, blocked ? 1 : 0);
        },
        // Counts from another worker: { code: [requests, blocked] }. Unknown
        // codes and bad numbers are dropped.
        merge(counts) {
            if (!counts || typeof counts !== 'object' || Array.isArray(counts)) return;
            for (const [code, v] of Object.entries(counts)) {
                if (!INDEX.has(code) || !Array.isArray(v)) continue;
                const r = count(v[0]);
                if (r) add(code, r, Math.min(r, count(v[1])));
            }
        },
        // The countries of a range, most requests first, at most `limit`;
        // the rest are summed in `other`. null for an unknown range.
        top(range, limit = 10) {
            const pick = Object.hasOwn(RANGES, range) ? RANGES[range] : null;
            if (!pick) return null;
            const sums = new Float64Array(2 * N);
            rings[pick[0]].sumInto(now(), pick[1], sums);
            const list = [];
            const total = { requests: 0, blocked: 0 };
            for (let x = 0; x < N; x++) {
                if (!sums[2 * x]) continue;
                list.push({ code: CODES[x], requests: sums[2 * x], blocked: sums[2 * x + 1] });
                total.requests += sums[2 * x];
                total.blocked += sums[2 * x + 1];
            }
            list.sort((a, b) => b.requests - a.requests || (a.code < b.code ? -1 : 1));
            const shown = list.slice(0, Math.max(1, Math.min(N, limit)));
            const other = { requests: 0, blocked: 0, countries: list.length - shown.length };
            for (const c of list.slice(shown.length)) {
                other.requests += c.requests;
                other.blocked += c.blocked;
            }
            return { range, total, countries: shown, other };
        },
        // Hourly and daily slots survive restarts; minutes do not.
        toJSON: () => ({ hours: rings.hours.entries(now()), days: rings.days.entries(now()) }),
        restore(data) {
            if (!data || typeof data !== 'object') return;
            rings.hours.restore(data.hours, now());
            rings.days.restore(data.days, now());
        },
    };
}

// Counts a follower collects between two snapshots to the leader.
function createCountryDelta() {
    let counts = new Map(); // code -> [requests, blocked]
    return {
        hit(code, blocked) {
            const c = INDEX.has(code) ? code : UNKNOWN;
            const v = counts.get(c) || [0, 0];
            v[0]++;
            if (blocked) v[1]++;
            counts.set(c, v);
        },
        size: () => counts.size,
        // { code: [requests, blocked] } and start again.
        take() {
            const out = Object.fromEntries(counts);
            counts = new Map();
            return out;
        },
    };
}

module.exports = { countryOf, createCountryStats, createCountryDelta, CODES, RANGES, UNKNOWN };
