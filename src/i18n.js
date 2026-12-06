'use strict';

// Key-based lookup for every user-visible string (language policy: code only
// references keys; the text lives in locales/<locale>.json). Turkish
// (locales/tr.json) is the reference locale: every key exists there first,
// other locales translate it. The dashboard language is the `language`
// setting; setLocale() makes it the default for t() in this process.

const fs = require('fs');
const path = require('path');

const LOCALES_DIR = path.join(__dirname, '..', 'locales');
const DEFAULT_LOCALE = 'tr';
const LOCALES = ['tr', 'en'];
// BCP 47 tags for Intl formatting and <html lang>.
const INTL_TAGS = { tr: 'tr-TR', en: 'en-GB' };
const cache = new Map();
let current = DEFAULT_LOCALE;

const known = (locale) => LOCALES.includes(locale);

function loadLocale(locale) {
    if (!cache.has(locale)) {
        cache.set(locale, JSON.parse(fs.readFileSync(path.join(LOCALES_DIR, `${locale}.json`), 'utf8')));
    }
    return cache.get(locale);
}

function lookup(dict, key) {
    let node = dict;
    for (const part of key.split('.')) {
        if (node === null || typeof node !== 'object' || !(part in node)) return undefined;
        node = node[part];
    }
    return typeof node === 'string' ? node : undefined;
}

// The template for a key: the locale's, else Turkish, else undefined.
function template(key, locale) {
    const own = known(locale) ? lookup(loadLocale(locale), key) : undefined;
    return own !== undefined || locale === DEFAULT_LOCALE ? own : lookup(loadLocale(DEFAULT_LOCALE), key);
}

// t('security.waf.blocked', { ip: '1.2.3.4' }) -> string with {{ip}} filled in.
// A key missing in the locale falls back to Turkish; a key missing there
// too returns the key itself so the gap is visible, not empty.
function t(key, vars = {}, locale = current) {
    const text = template(key, locale);
    if (text === undefined) return key;
    return text.replace(/\{\{(\w+)\}\}/g, (m, name) => (name in vars ? String(vars[name]) : m));
}

function has(key, locale = current) {
    return template(key, locale) !== undefined;
}

// Sets the default locale of t(); an unknown value falls back to Turkish.
function setLocale(locale) {
    current = known(locale) ? locale : DEFAULT_LOCALE;
    return current;
}
const getLocale = () => current;

// Sets the locale from the `language` of <dataDir>/config.json, for the
// tools that print before (or without) loading the settings: the CLI and
// setup.js. A missing or unreadable file means Turkish.
function localeFromConfig(dataDir) {
    try {
        return setLocale(JSON.parse(fs.readFileSync(path.join(dataDir, 'config.json'), 'utf8')).language);
    } catch {
        return setLocale(DEFAULT_LOCALE);
    }
}
const intlTag = (locale = current) => INTL_TAGS[locale] || INTL_TAGS[DEFAULT_LOCALE];

// The whole dictionary of a locale with Turkish filling its gaps (served to
// the dashboard, which then needs no fallback of its own).
function merge(base, over) {
    const out = {};
    for (const [k, v] of Object.entries(base)) {
        const o = over && typeof over === 'object' ? over[k] : undefined;
        if (v && typeof v === 'object') out[k] = merge(v, o);
        else out[k] = typeof o === 'string' ? o : v;
    }
    return out;
}
function dictionary(locale = current) {
    const l = known(locale) ? locale : DEFAULT_LOCALE;
    return l === DEFAULT_LOCALE ? loadLocale(l) : merge(loadLocale(DEFAULT_LOCALE), loadLocale(l));
}

module.exports = { t, has, loadLocale, setLocale, getLocale, localeFromConfig, intlTag, dictionary, LOCALES, DEFAULT_LOCALE };
