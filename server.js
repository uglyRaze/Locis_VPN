'use strict';

/**
 * Locis VPN – subscription middleware (hardened version)
 *
 * Security model
 *  - Management endpoints (/create-key, /extend-subscription) require a secret
 *    API token (X-Api-Token) and, optionally, an IP allow-list.
 *  - Every state-changing call carries an `op_id`; repeating a call with the same
 *    `op_id` returns the stored result instead of creating/extending twice
 *    (safe against payment-gateway retries and network timeouts).
 *  - TLS certificates are always verified. The only exception is an explicit,
 *    loopback-only opt-in for a self-signed 3X-UI panel.
 *  - All input is validated, bodies are size-limited, endpoints are rate-limited.
 *  - No secrets have defaults: the process refuses to start if one is missing.
 */

const express = require('express');
const sqlite3 = require('sqlite3');
const crypto = require('crypto');
const path = require('path');
const axios = require('axios');
const https = require('https');
const fs = require('fs');
const rateLimit = require('express-rate-limit');

// ───────────────────────── 1. CONFIGURATION ─────────────────────────
function fatal(msg) {
    console.error(`[config] ${msg}`);
    process.exit(1);
}
function requireEnv(name) {
    const v = process.env[name];
    if (!v) fatal(`Missing required environment variable: ${name}`);
    return v;
}
function intEnv(name, def) {
    const raw = process.env[name];
    if (raw === undefined || raw === '') return def;
    const n = parseInt(raw, 10);
    if (!Number.isInteger(n) || n < 0) fatal(`${name} must be a non-negative integer`);
    return n;
}

const DAY_MS = 86400000;
const API_TOKEN = requireEnv('API_TOKEN');
if (API_TOKEN.length < 32) fatal('API_TOKEN must be at least 32 characters (use: openssl rand -hex 32)');

const PORT = intEnv('PORT', 3001);
const HOST = process.env.HOST || '0.0.0.0';
const MAX_DEVICES = intEnv('MAX_DEVICES', 7);
const DEVICE_TTL_DAYS = intEnv('DEVICE_TTL_DAYS', 3);
const MAX_DAYS = intEnv('MAX_DAYS', 400);
const PROFILE_UPDATE_INTERVAL_HOURS = 2;
const DB_PATH = process.env.DB_PATH || path.join(__dirname, 'keys.db');
const API_ALLOWED_IPS = (process.env.API_ALLOWED_IPS || '').split(',').map((s) => s.trim()).filter(Boolean);

const XUI = {
    baseUrl: requireEnv('XUI_BASE_URL').replace(/\/+$/, ''),
    basePath: (() => {
        const p = requireEnv('XUI_BASE_PATH').replace(/^\/+|\/+$/g, '');
        return p ? `/${p}` : '';
    })(),
    username: requireEnv('XUI_USERNAME'),
    password: requireEnv('XUI_PASSWORD'),
};

const SERVER = {
    domain: requireEnv('SERVER_DOMAIN'),
    port: intEnv('SERVER_PORT', 443),
    sni: requireEnv('REALITY_SNI'),
    pbk: requireEnv('REALITY_PBK'),
    sid: requireEnv('REALITY_SID'),
    flow: 'xtls-rprx-vision',
    name: process.env.PROFILE_NAME || '⚡️Locis VPN',
    inboundId: intEnv('XUI_INBOUND_ID', 1),
    telegramUrl: process.env.SUPPORT_URL || 'https://t.me/your_vpn_channel',
    displayServers: [
        { label: 'EU Central', flag: '🇪🇺' },
        { label: 'Germany', flag: '🇩🇪' },
        { label: 'Netherlands', flag: '🇳🇱' },
        { label: 'Poland', flag: '🇵🇱' },
        { label: 'France', flag: '🇫🇷' },
        { label: 'Belgium', flag: '🇧🇪' },
    ],
};
const SUB_BASE = (process.env.SUB_PUBLIC_BASE || `https://${SERVER.domain}:${PORT}`).replace(/\/+$/, '');

const LOOPBACK = new Set(['127.0.0.1', 'localhost', '::1', '[::1]']);

// 3X-UI TLS: verified by default. Trust a private CA, or (loopback only) allow self-signed.
function buildXuiAgent() {
    const url = new URL(XUI.baseUrl);
    if (url.protocol === 'http:') {
        if (!LOOPBACK.has(url.hostname)) fatal('XUI_BASE_URL over plain http is only allowed for loopback hosts');
        return undefined;
    }
    const opts = { minVersion: 'TLSv1.2' };
    if (process.env.XUI_CA_PATH) {
        opts.ca = fs.readFileSync(process.env.XUI_CA_PATH);
    } else if (process.env.XUI_ALLOW_SELF_SIGNED === 'true') {
        if (!LOOPBACK.has(url.hostname)) fatal('XUI_ALLOW_SELF_SIGNED is only allowed for loopback hosts');
        opts.rejectUnauthorized = false;
    }
    return new https.Agent(opts);
}

// ───────────────────────── 2. SMALL UTILITIES ─────────────────────────
class HttpError extends Error {
    constructor(status, code) {
        super(code);
        this.status = status;
        this.code = code;
    }
}

const sha256 = (s) => crypto.createHash('sha256').update(s).digest();
const sha256hex = (s) => crypto.createHash('sha256').update(s).digest('hex');
const TOKEN_HASH = sha256(API_TOKEN);
const normalizeIp = (ip) => String(ip || '').replace(/^::ffff:/, '');
const asyncH = (fn) => (req, res, next) => fn(req, res, next).catch(next);

// Per-name async mutex (single process): serialises read-modify-write sequences.
const locks = new Map();
async function withLock(name, fn) {
    const prev = locks.get(name) || Promise.resolve();
    let release;
    const gate = new Promise((r) => { release = r; });
    const chain = prev.then(() => gate);
    locks.set(name, chain);
    await prev;
    try {
        return await fn();
    } finally {
        release();
        if (locks.get(name) === chain) locks.delete(name);
    }
}

// ───────────────────────── 3. DATABASE ─────────────────────────
const db = new sqlite3.Database(DB_PATH);
const dbRun = (sql, params = []) => new Promise((resolve, reject) => {
    db.run(sql, params, function (err) { return err ? reject(err) : resolve({ changes: this.changes, lastID: this.lastID }); });
});
const dbGet = (sql, params = []) => new Promise((resolve, reject) => {
    db.get(sql, params, (err, row) => (err ? reject(err) : resolve(row)));
});
const dbAll = (sql, params = []) => new Promise((resolve, reject) => {
    db.all(sql, params, (err, rows) => (err ? reject(err) : resolve(rows)));
});

async function initDb() {
    await dbRun('PRAGMA journal_mode = WAL');
    await dbRun('PRAGMA busy_timeout = 5000');
    await dbRun(`CREATE TABLE IF NOT EXISTS keys (
        id      INTEGER PRIMARY KEY AUTOINCREMENT,
        key     TEXT UNIQUE NOT NULL,
        uuid    TEXT NOT NULL,
        email   TEXT,
        devices TEXT DEFAULT '{}',
        expiry  INTEGER NOT NULL
    )`);
    const cols = (await dbAll('PRAGMA table_info(keys)')).map((c) => c.name);
    if (!cols.includes('email')) await dbRun('ALTER TABLE keys ADD COLUMN email TEXT');

    // Idempotency journal: one row per client-supplied op_id.
    await dbRun(`CREATE TABLE IF NOT EXISTS operations (
        op_id      TEXT PRIMARY KEY,
        kind       TEXT NOT NULL,
        payload    TEXT NOT NULL,
        status     TEXT NOT NULL,
        response   TEXT,
        created_at INTEGER NOT NULL
    )`);
}

// ───────────────────────── 4. 3X-UI CLIENT ─────────────────────────
const xui = axios.create({
    baseURL: XUI.baseUrl + XUI.basePath,
    httpsAgent: buildXuiAgent(),
    timeout: 8000,
    validateStatus: () => true,
    maxRedirects: 0,
});
let xuiCookie = '';
let loginInFlight = null;

function xuiLogin() {
    if (loginInFlight) return loginInFlight;
    loginInFlight = (async () => {
        try {
            const params = new URLSearchParams({ username: XUI.username, password: XUI.password });
            const res = await xui.post('/login', params);
            const setCookie = res.headers['set-cookie'];
            if (res.status === 200 && res.data?.success && setCookie?.length) {
                xuiCookie = setCookie.map((c) => c.split(';')[0]).join('; ');
                return true;
            }
            console.error(`[xui] login failed (HTTP ${res.status})`);
            return false;
        } catch (e) {
            console.error(`[xui] login error: ${e.code || e.message}`);
            return false;
        } finally {
            loginInFlight = null;
        }
    })();
    return loginInFlight;
}

// POST with automatic re-login when the panel session has expired.
async function xuiPost(apiPath, body) {
    for (let attempt = 0; attempt < 2; attempt++) {
        if (!xuiCookie && !(await xuiLogin())) throw new Error('xui_login_failed');
        let res;
        try {
            res = await xui.post(apiPath, body, { headers: { Cookie: xuiCookie } });
        } catch (e) {
            throw new Error(`xui_unreachable:${e.code || e.message}`);
        }
        if ([401, 403, 404].includes(res.status) && attempt === 0) {
            xuiCookie = '';
            continue;
        }
        return res;
    }
    throw new Error('xui_auth_failed');
}

// `limitIp` is enforced by 3X-UI only if its "IP Limit" (Fail2ban) feature is enabled.
const clientSettings = (uuid, email, expiry) => JSON.stringify({
    clients: [{ id: uuid, flow: SERVER.flow, email, limitIp: MAX_DEVICES, expiryTime: expiry, enable: true }],
});

async function xuiUpsertClient(uuid, email, expiry) {
    const body = { id: SERVER.inboundId, settings: clientSettings(uuid, email, expiry) };
    const added = await xuiPost('/panel/api/inbounds/addClient', body);
    if (added.data?.success) return true;
    // Replay after a crash: the client may already exist → update is idempotent.
    const updated = await xuiPost(`/panel/api/inbounds/updateClient/${encodeURIComponent(uuid)}`, body);
    return !!updated.data?.success;
}

async function xuiUpdateClient(uuid, email, expiry) {
    const body = { id: SERVER.inboundId, settings: clientSettings(uuid, email, expiry) };
    const res = await xuiPost(`/panel/api/inbounds/updateClient/${encodeURIComponent(uuid)}`, body);
    return !!res.data?.success;
}

// ───────────────────────── 5. IDEMPOTENT OPERATIONS ─────────────────────────
/**
 * plan()  – computes the operation parameters ONCE and persists them (status=pending).
 * apply() – performs the side effects using only the persisted parameters, so it can
 *           be replayed safely after a crash / upstream failure.
 */
async function runOperation(opId, kind, plan, apply) {
    return withLock(`op:${opId}`, async () => {
        let op = await dbGet('SELECT * FROM operations WHERE op_id = ?', [opId]);
        if (op && op.kind !== kind) throw new HttpError(409, 'op_id_reused');
        if (op && op.status === 'done') return JSON.parse(op.response);

        let payload;
        if (op) {
            payload = JSON.parse(op.payload);
        } else {
            payload = await plan();
            await dbRun(
                'INSERT INTO operations (op_id, kind, payload, status, created_at) VALUES (?, ?, ?, ?, ?)',
                [opId, kind, JSON.stringify(payload), 'pending', Date.now()],
            );
        }
        const response = await apply(payload);
        await dbRun("UPDATE operations SET status = 'done', response = ? WHERE op_id = ?", [JSON.stringify(response), opId]);
        return response;
    });
}

// ───────────────────────── 6. DEVICE LIMIT ─────────────────────────
// Soft limit on how many distinct devices may FETCH a subscription. Devices that
// have not refreshed for DEVICE_TTL_DAYS are forgotten (sliding window, no cron).
function parseDevices(raw) {
    try {
        const v = JSON.parse(raw || '{}');
        return v && typeof v === 'object' && !Array.isArray(v) ? v : {};
    } catch (_) {
        return {};
    }
}
function registerDevice(row, fingerprint) {
    const now = Date.now();
    const ttl = DEVICE_TTL_DAYS * DAY_MS;
    const devices = {};
    for (const [id, ts] of Object.entries(parseDevices(row.devices))) {
        if (Number.isFinite(ts) && now - ts < ttl) devices[id] = ts;
    }
    if (!(fingerprint in devices) && Object.keys(devices).length >= MAX_DEVICES) return { allowed: false };
    devices[fingerprint] = now;
    return { allowed: true, devices };
}

// ───────────────────────── 7. HTTP APP ─────────────────────────
const app = express();
app.disable('x-powered-by');
if (process.env.TRUST_PROXY) {
    const tp = process.env.TRUST_PROXY;
    app.set('trust proxy', /^\d+$/.test(tp) ? parseInt(tp, 10) : tp);
}
app.use((req, res, next) => {
    res.set({
        'X-Content-Type-Options': 'nosniff',
        'Strict-Transport-Security': 'max-age=31536000',
        'Cache-Control': 'no-store',
    });
    next();
});
app.use(express.json({ limit: '10kb' }));

const apiLimiter = rateLimit({ windowMs: 60_000, limit: 60, standardHeaders: true, legacyHeaders: false });
const subLimiter = rateLimit({ windowMs: 60_000, limit: 30, standardHeaders: true, legacyHeaders: false });

function requireApiAuth(req, res, next) {
    if (API_ALLOWED_IPS.length && !API_ALLOWED_IPS.includes(normalizeIp(req.ip))) {
        return res.status(403).json({ ok: false, error: 'forbidden' });
    }
    const given = sha256(String(req.get('x-api-token') || ''));
    if (!crypto.timingSafeEqual(given, TOKEN_HASH)) {
        return res.status(401).json({ ok: false, error: 'unauthorized' });
    }
    next();
}

const KEY_RE = /^[a-f0-9]{32}$/;
const OP_RE = /^[A-Za-z0-9_-]{1,64}$/;
function parseDays(v) {
    let n = NaN;
    if (typeof v === 'number') n = v;
    else if (typeof v === 'string' && /^\d{1,4}$/.test(v)) n = parseInt(v, 10);
    return Number.isInteger(n) && n >= 1 && n <= MAX_DAYS ? n : null;
}

// ── POST /create-key ──
app.post('/create-key', apiLimiter, requireApiAuth, asyncH(async (req, res) => {
    const days = parseDays(req.body?.days);
    const opId = req.body?.op_id;
    if (days === null || typeof opId !== 'string' || !OP_RE.test(opId)) {
        throw new HttpError(400, 'invalid_params');
    }

    const result = await runOperation(
        opId,
        'create',
        async () => {
            const key = crypto.randomBytes(16).toString('hex');
            return {
                key,
                uuid: crypto.randomUUID(),
                email: `locis_${key}`, // full key → X-UI e-mail uniqueness is guaranteed
                expiry: Date.now() + days * DAY_MS,
            };
        },
        async (p) => {
            await dbRun('INSERT OR IGNORE INTO keys (key, uuid, email, expiry) VALUES (?, ?, ?, ?)', [p.key, p.uuid, p.email, p.expiry]);
            const ok = await xuiUpsertClient(p.uuid, p.email, p.expiry).catch((e) => {
                console.error(`[create-key] ${e.message}`);
                return false;
            });
            if (!ok) throw new HttpError(502, 'upstream_unavailable');
            return { ok: true, key: p.key, sub_link: `${SUB_BASE}/sub/${p.key}`, expiry: p.expiry };
        },
    );
    res.json(result);
}));

// ── POST /extend-subscription ──
app.post('/extend-subscription', apiLimiter, requireApiAuth, asyncH(async (req, res) => {
    const key = req.body?.key;
    const days = parseDays(req.body?.days);
    const opId = req.body?.op_id;
    if (typeof key !== 'string' || !KEY_RE.test(key) || days === null || typeof opId !== 'string' || !OP_RE.test(opId)) {
        throw new HttpError(400, 'invalid_params');
    }

    const result = await withLock(`key:${key}`, () => runOperation(
        opId,
        'extend',
        async () => {
            const row = await dbGet('SELECT * FROM keys WHERE key = ?', [key]);
            if (!row) throw new HttpError(404, 'key_not_found');
            const base = Math.max(row.expiry, Date.now());
            return {
                key,
                uuid: row.uuid,
                email: row.email || `locis_${key.slice(0, 4)}`, // legacy rows
                newExpiry: base + days * DAY_MS,
            };
        },
        async (p) => {
            const row = await dbGet('SELECT * FROM keys WHERE key = ?', [p.key]);
            if (!row) throw new HttpError(404, 'key_not_found');
            const finalExpiry = Math.max(p.newExpiry, row.expiry); // never move expiry backwards
            const ok = await xuiUpdateClient(p.uuid, p.email, finalExpiry).catch((e) => {
                console.error(`[extend] ${e.message}`);
                return false;
            });
            if (!ok) throw new HttpError(502, 'upstream_unavailable');
            await dbRun('UPDATE keys SET expiry = ? WHERE key = ?', [finalExpiry, p.key]);
            return { ok: true, new_expiry: finalExpiry };
        },
    ));
    res.json(result);
}));

// ── GET /sub/:key  (public: the 128-bit key is the credential) ──
app.get('/sub/:key', subLimiter, asyncH(async (req, res) => {
    const key = req.params.key;
    if (!KEY_RE.test(key)) return res.status(404).type('text/plain').send('Not Found');

    // Prefer the client-supplied HWID; otherwise fall back to the User-Agent only
    // (IP-based fingerprints break on mobile networks and X-Forwarded-For is spoofable).
    const hwid = String(req.get('x-hwid') || '').slice(0, 128);
    const ua = String(req.get('user-agent') || 'no-ua').slice(0, 256);
    const fingerprint = sha256hex(hwid ? `hwid:${hwid}` : `ua:${ua}`).slice(0, 24); // only a hash is stored

    const outcome = await withLock(`key:${key}`, async () => {
        const row = await dbGet('SELECT * FROM keys WHERE key = ?', [key]);
        if (!row) return { status: 404 };
        if (Date.now() > row.expiry) return { status: 403 };
        const check = registerDevice(row, fingerprint);
        if (!check.allowed) return { status: 429 };
        await dbRun('UPDATE keys SET devices = ? WHERE key = ?', [JSON.stringify(check.devices), key]);
        return { status: 200, row };
    });

    if (outcome.status === 404) return res.status(404).type('text/plain').send('Not Found');
    if (outcome.status === 403) return res.status(403).type('text/plain').send('Subscription expired');
    if (outcome.status === 429) return res.status(429).type('text/plain').send(`Device limit reached (${MAX_DEVICES}).`);

    const { row } = outcome;
    const daysLeft = Math.max(0, Math.ceil((row.expiry - Date.now()) / DAY_MS));
    const profileTitle = `${SERVER.name} - ${daysLeft} Days Left`;
    const announce = '⛔️ Connection issue? Tap Refresh\n\n⏱️ Active Subscription';
    const query = new URLSearchParams({
        type: 'tcp', security: 'reality', sni: SERVER.sni, fp: 'qq',
        pbk: SERVER.pbk, sid: SERVER.sid, flow: SERVER.flow, encryption: 'none',
    }).toString();
    const links = SERVER.displayServers
        .map((s) => `vless://${row.uuid}@${SERVER.domain}:${SERVER.port}?${query}#${encodeURIComponent(`${s.flag} ${s.label}`)}`)
        .join('\n');

    res.set({
        'Content-Type': 'text/plain; charset=utf-8',
        'Profile-Title': `base64:${Buffer.from(profileTitle, 'utf-8').toString('base64')}`,
        'Profile-Update-Interval': String(PROFILE_UPDATE_INTERVAL_HOURS),
        'Support-Url': SERVER.telegramUrl,
        Announce: `base64:${Buffer.from(announce, 'utf-8').toString('base64')}`,
        'Subscription-Userinfo': `upload=0; download=0; total=0; expire=${Math.floor(row.expiry / 1000)}`,
    });
    res.send(Buffer.from(`${links}\n`).toString('base64'));
}));

// ── fallbacks ──
app.use((req, res) => res.status(404).json({ ok: false, error: 'not_found' }));
// eslint-disable-next-line no-unused-vars
app.use((err, req, res, next) => {
    if (err.type === 'entity.parse.failed' || err.type === 'entity.too.large') {
        return res.status(err.status || 400).json({ ok: false, error: 'bad_request' });
    }
    if (err instanceof HttpError) return res.status(err.status).json({ ok: false, error: err.code });
    console.error(`[error] ${req.method} ${req.path.startsWith('/sub/') ? '/sub/<key>' : req.path}: ${err.message}`);
    return res.status(500).json({ ok: false, error: 'internal' });
});

// ───────────────────────── 8. BOOTSTRAP ─────────────────────────
async function main() {
    await initDb();

    const tlsOptions = {
        cert: fs.readFileSync(process.env.SSL_CERT_PATH || './certs/fullchain.pem'),
        key: fs.readFileSync(process.env.SSL_KEY_PATH || './certs/privkey.pem'),
        minVersion: 'TLSv1.2',
    };
    const server = https.createServer(tlsOptions, app);
    server.listen(PORT, HOST, () => {
        console.log(`API server listening on ${HOST}:${PORT}`);
        xuiLogin();
    });

    // Housekeeping: keep the idempotency journal for 30 days.
    const cleanup = setInterval(() => {
        dbRun("DELETE FROM operations WHERE status = 'done' AND created_at < ?", [Date.now() - 30 * DAY_MS])
            .catch((e) => console.error(`[cleanup] ${e.message}`));
    }, 6 * 3600 * 1000);
    cleanup.unref();

    const shutdown = () => server.close(() => db.close(() => process.exit(0)));
    process.on('SIGTERM', shutdown);
    process.on('SIGINT', shutdown);
}

process.on('unhandledRejection', (e) => console.error('[unhandledRejection]', e && e.message ? e.message : e));

if (require.main === module) {
    main().catch((e) => {
        console.error('[fatal]', e.message);
        process.exit(1);
    });
}
