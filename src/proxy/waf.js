'use strict';

// Small URL WAF (B10). Checks the request target (path + query) after URL
// decoding, twice, so %252e%252e/ cannot hide "../". Each rule has a name for
// logs. Rules are narrow on purpose: a false positive breaks a real site,
// while the backend still has to validate input anyway.
// Header values are checked for Log4Shell only (inspectHeaders). Request
// bodies are streamed to the upstream and never seen here.

// --- Log4Shell -------------------------------------------------------------

// Innermost lookup: "${...}" with no "$", "{" or "}" inside.
const LOOKUP = /\$\{([^${}]*)\}/g;
const JNDI = /\$\{\s*jndi\s*:/i;
const MAX_LOOKUP_ROUNDS = 10;

// Value of one Log4j lookup used for obfuscation: ${lower:j}, ${upper:j},
// ${::-j}, ${env:NOPE:-j} (the default after ":-") and ${date:'j'}. Other
// lookups stay as they are.
function lookupValue(match, body) {
    const dflt = body.indexOf(':-');
    if (dflt >= 0) return body.slice(dflt + 2);
    const m = /^\s*(?:lower|upper)\s*:([^]*)$/i.exec(body) || /^\s*date\s*:\s*'([^']*)'\s*$/i.exec(body);
    return m ? m[1] : match;
}

// True when the text is a JNDI lookup once nested obfuscation lookups are
// resolved, e.g. ${${lower:j}ndi:ldap://x} or ${${::-j}${::-n}di:...}.
// Bounded rounds, each one a linear replace.
function hasJndi(s) {
    for (let i = 0; i < MAX_LOOKUP_ROUNDS; i++) {
        if (JNDI.test(s)) return true;
        const next = s.replace(LOOKUP, lookupValue);
        if (next === s) return false;
        s = next;
    }
    // Still nested after all rounds: Log4j has no depth limit, and no real
    // value nests lookups that deep.
    return JNDI.test(s) || s.includes('${');
}

const log4shell = (s) => s.includes('${') && hasJndi(s);

// --- SSRF ------------------------------------------------------------------

// IPv4 in any form inet_aton() accepts (what URL parsers and curl accept as
// well): 1 to 4 parts, each decimal, octal (leading 0) or hex (0x). So
// 2852039166, 0xa9fea9fe and 0251.0376.0251.0376 are all 169.254.169.254.
// Returns the address as a number or null.
function parseIPv4(host) {
    const parts = host.split('.');
    if (parts.length > 4) return null;
    let n = 0;
    for (let i = 0; i < parts.length; i++) {
        const p = parts[i];
        let v;
        if (/^0x[0-9a-f]*$/i.test(p)) v = p.length > 2 ? parseInt(p.slice(2), 16) : 0;
        else if (/^0[0-7]*$/.test(p)) v = parseInt(p, 8);
        else if (/^[1-9][0-9]*$/.test(p)) v = Number(p);
        else return null;
        const last = i === parts.length - 1;
        const limit = last ? 256 ** (4 - i) : 256;
        if (!(v < limit)) return null;
        n = last ? n * 256 ** (4 - i) + v : n * 256 + v;
    }
    return n;
}

// IPv6 (without brackets) as 8 numbers, or null. Accepts "::" and a dotted
// IPv4 tail (::ffff:127.0.0.1).
function parseIPv6(s) {
    const tail = [];
    const lastColon = s.lastIndexOf(':');
    if (lastColon < 0) return null;
    const dotted = s.slice(lastColon + 1);
    if (dotted.includes('.')) {
        if (!/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(dotted)) return null;
        const b = dotted.split('.').map(Number);
        if (b.some((x) => x > 255)) return null;
        tail.push(b[0] * 256 + b[1], b[2] * 256 + b[3]);
        s = s.slice(0, lastColon + 1);
        if (!s.endsWith('::')) s = s.slice(0, -1);
    }
    const halves = s.split('::');
    if (halves.length > 2) return null;
    const group = (h) => (h === '' ? [] : h.split(':'));
    const head = group(halves[0]);
    const rest = halves.length === 2 ? group(halves[1]) : [];
    if (![...head, ...rest].every((w) => /^[0-9a-f]{1,4}$/i.test(w))) return null;
    const n = head.length + rest.length + tail.length;
    if (halves.length === 1 ? n !== 8 : n > 7) return null;
    const nums = (a) => a.map((w) => parseInt(w, 16));
    return [...nums(head), ...new Array(8 - n).fill(0), ...nums(rest), ...tail];
}

const METADATA_V4 = new Set([
    0xa9fea9fe, // 169.254.169.254 (AWS, GCP, Azure, OpenStack, ...)
    0x646464c8, // 100.100.100.200 (Alibaba Cloud)
]);
const METADATA_NAMES = new Set(['metadata.google.internal']);

// 'metadata', 'loopback' or null for a host taken from a URL.
function classifyHost(raw) {
    let host = raw.toLowerCase();
    if (host.endsWith('.')) host = host.slice(0, -1);
    if (METADATA_NAMES.has(host)) return 'metadata';
    if (host === 'localhost' || host.endsWith('.localhost')) return 'loopback';
    let v4 = null;
    if (host.startsWith('[')) {
        const g = parseIPv6(host.slice(1, -1));
        if (!g) return null;
        // fd00:ec2::254 is the AWS IMDS IPv6 endpoint.
        if (g[0] === 0xfd00 && g[1] === 0xec2 && g[7] === 0x254 && g.slice(2, 7).every((x) => x === 0)) return 'metadata';
        if (g.slice(0, 7).every((x) => x === 0) && g[7] <= 1) return 'loopback'; // ::1 and ::
        // IPv4-mapped (::ffff:a.b.c.d) and IPv4-compatible (::a.b.c.d) forms.
        if (g.slice(0, 5).every((x) => x === 0) && (g[5] === 0xffff || g[5] === 0)) v4 = g[6] * 65536 + g[7];
        else return null;
    } else v4 = parseIPv4(host);
    if (v4 === null) return null;
    if (METADATA_V4.has(v4)) return 'metadata';
    if (v4 === 0 || Math.floor(v4 / 2 ** 24) === 127) return 'loopback'; // 0.0.0.0, 127.0.0.0/8
    return null;
}

// A URL-like value: optional scheme, two slashes (browsers treat "\" like
// "/"), optional userinfo, then the host. Group 1 is the character before
// it, group 2 the host. Starts only after a non-word character, so the
// scheme scan never restarts inside a word (linear). "+" is left out of the
// scheme: in a raw query it is a space ("see+http://..."). The special
// schemes need no slashes at all: URL parsers read "http:169.254.169.254"
// and "http:/169.254.169.254" as that host.
const URL_HOST = /(^|[^\w.-])(?:(?:https?|wss?|ftp|gopher):[/\\]*|(?:[a-z][\w.-]*:)?[/\\]{2})(?:[^/\\?#@\s]*@)?(\[[0-9a-f:.]*\]|[\w.-]+)/gi;
const SPECIAL_SCHEME = /(?:https?|wss?|ftp|gopher):/i;

// Parameters that carry a URL the browser is sent to, not one the server
// fetches: OAuth redirect_uri (loopback by spec for native apps, RFC 8252),
// return_to, returnUrl, next, continue, goto. Local development points them
// at localhost all the time. The whole name must match, or end in one after
// "_" or "-" (post_logout_redirect_uri), case ignored. Names that servers
// often fetch (callback, service, url, dest) are left out on purpose: an
// app that needs one adds an allow rule. Cloud metadata is still blocked.
const LOOPBACK_ALLOWED_PARAM = /(?:^|[_-])(?:redirect[_-]?ur[il]|return[_-]?(?:to|url)|next|continue|goto)$/i;

// Cloud metadata hosts anywhere in the URL, and loopback hosts only as a
// whole query parameter value ("?url=http://127.0.0.1/..."). A bare word
// such as "localhost" never matches: it needs "//" in front. The Host header
// is never looked at.
function ssrf(s) {
    if (!s.includes('//') && !s.includes('\\\\') && !SPECIAL_SCHEME.test(s)) return false;
    const q = s.indexOf('?');
    URL_HOST.lastIndex = 0;
    for (let m = URL_HOST.exec(s); m; m = URL_HOST.exec(s)) {
        const kind = classifyHost(m[2]);
        if (kind === 'metadata') return true;
        if (kind !== 'loopback' || q < 0 || m.index < q) continue;
        // URL parsers drop leading spaces and control characters: "?url= http://127.0.0.1".
        // m.index is where group 1 (the character before the URL) sits.
        let at = m.index;
        let pre = m[1];
        if (pre !== '' && pre.charCodeAt(0) <= 0x20) {
            while (at > 0 && s.charCodeAt(at) <= 0x20) at--;
            pre = s.charCodeAt(at) <= 0x20 ? '' : s[at];
        }
        if (pre === '?' || pre === '&') return true;
        if (pre !== '=') continue;
        const keyStart = Math.max(s.lastIndexOf('&', at), s.lastIndexOf('?', at)) + 1;
        if (!LOOPBACK_ALLOWED_PARAM.test(s.slice(keyStart, at))) return true;
    }
    return false;
}

// --- CRLF / header injection ----------------------------------------------

// Any CR or LF in the path, but in the query only when it starts a header
// line (or a status line) that a backend copying the value into a response
// header would emit. A multi-line text field sent by a GET form passes,
// also one with a line like "Location: Istanbul" or "HTTP/2 is slow":
// Location counts only with a URL after it, HTTP/x only as a status line.
const HEADER_LINE = /[\r\n][ \t]*(?:(?:set-cookie2?|refresh|content-(?:type|length|disposition|security-policy)|access-control-allow-[a-z-]+|x-xss-protection|transfer-encoding|cache-control)[ \t]*:|location[ \t]*:[ \t]*(?:[a-z][\w+.-]*:|[/\\])|http\/\d(?:\.\d)?[ \t]+\d{3}\b)/i;

function crlf(s) {
    if (!s.includes('\n') && !s.includes('\r')) return false;
    const q = s.indexOf('?');
    if (/[\r\n]/.test(q < 0 ? s : s.slice(0, q))) return true;
    return q >= 0 && HEADER_LINE.test(s.slice(q));
}

// Rules run on the decoded text and on a normalized copy (comments removed,
// whitespace and "+" runs collapsed), so padding cannot push a match out of reach.
// Rules must stay linear-time: no nested or overlapping quantifiers.
const RULES = [
    ['traversal', (s) => /(^|[/\\=?&])\.\.([/\\]|$)/.test(s)],
    ['dotfile', (s) => /\/\.(env|git|svn|hg|htaccess|htpasswd|aws|ssh|docker)(\/|$|\.|\?)/i.test(s)],
    ['system-file', (s) => /\/etc\/(passwd|shadow)|\/proc\/self\/|win\.ini|boot\.ini/i.test(s)],
    ['sqli', (s) => /\bunion (all )?select\b|\binformation_schema\b|' ?or '?\d+'? ?= ?'?\d/i.test(s)],
    // An event handler counts only together with a tag that runs it.
    ['xss', (s) => /<script\b|javascript:/i.test(s) || (/<(svg|img|iframe|body|details|video|audio)\b/i.test(s) && /\son\w+ ?=/i.test(s))],
    ['php-injection', (s) => /base64_decode ?\(|\beval ?\(|php:\/\/(input|filter)/i.test(s)],
    ['null-byte', (s) => s.includes('\0')],
    ['log4shell', log4shell],
    ['ssrf', ssrf],
    // The normalized copies have no CR/LF left; the plain decoded ones do.
    ['crlf', crlf],
];

// Removes /* ... */ comments (an unclosed one runs to the end) and collapses
// whitespace and '+' runs. Linear: indexOf only.
function normalize(s) {
    let out = '';
    let i = 0;
    for (;;) {
        const start = s.indexOf('/*', i);
        if (start < 0) {
            out += s.slice(i);
            break;
        }
        out += s.slice(i, start) + ' ';
        const end = s.indexOf('*/', start + 2);
        if (end < 0) break;
        i = end + 2;
    }
    return out.replace(/[\s+]+/g, ' ');
}

const MAX_URL = 8192;

function decode(s) {
    try {
        return decodeURIComponent(s);
    } catch {
        return null;
    }
}

// Decodes every valid %XX and keeps the rest. It never fails, so a stray "%"
// cannot switch off the second pass.
const lenientDecode = (s) => s.replace(/%([0-9a-f]{2})/gi, (m, h) => String.fromCharCode(parseInt(h, 16)));

// Returns null (clean), 'bad-encoding', 'too-long', or the matching rule name.
function inspect(url) {
    if (url.length > MAX_URL) return 'too-long';
    const once = decode(url);
    if (once === null) return 'bad-encoding';
    // Raw forms too: stripping "/*...*/" could hide a path such as /*/../etc.
    const twice = once.includes('%') ? lenientDecode(once) : once;
    const forms = [...new Set([once, normalize(once), twice, normalize(twice)])];
    for (const [name, match] of RULES) {
        if (forms.some(match)) return name;
    }
    return null;
}

// Header values (User-Agent, X-Api-Version, Referer, cookies, ...) checked
// for Log4Shell, as sent and URL-decoded up to twice. Returns 'log4shell' or
// null. Cheap for normal traffic: a value is only looked at further when it
// holds "$", "%24" or "%2524".
const DOLLAR = /\$|%(?:25)?24/i;

function headerHasJndi(v) {
    if (typeof v !== 'string' || !DOLLAR.test(v)) return false;
    if (log4shell(v)) return true;
    if (!v.includes('%')) return false;
    const once = lenientDecode(v);
    return log4shell(once) || (once.includes('%') && log4shell(lenientDecode(once)));
}

function inspectHeaders(headers) {
    if (!headers) return null;
    for (const name of Object.keys(headers)) {
        const v = headers[name];
        if (Array.isArray(v) ? v.some(headerHasJndi) : headerHasJndi(v)) return 'log4shell';
    }
    return null;
}

module.exports = { inspect, inspectHeaders, RULES };
