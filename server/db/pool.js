const { Pool } = require('pg');

let activePool = null;
let dbConnected = false;
let lastDbError = null;
let poolListenersBound = false;

function normalizeDatabaseUrl(rawUrl) {
    if (!rawUrl || typeof rawUrl !== 'string') {
        return { url: '', meta: { configured: false } };
    }

    const trimmed = rawUrl.trim();
    const hadOuterWhitespace = trimmed !== rawUrl;
    const hadSurroundingQuotes =
        (trimmed.startsWith('"') && trimmed.endsWith('"')) ||
        (trimmed.startsWith("'") && trimmed.endsWith("'"));

    const url = hadSurroundingQuotes ? trimmed.slice(1, -1).trim() : trimmed;
    if (!url) {
        return { url: '', meta: { configured: false } };
    }

    let meta = { configured: true, hadOuterWhitespace, hadSurroundingQuotes };
    let host = '';
    let isLocal = false;
    let sslMode = '';

    try {
        const parsed = new URL(url);
        host = parsed.hostname || '';
        isLocal = host === 'localhost' || host === '127.0.0.1' || host === '::1';
        sslMode = (parsed.searchParams.get('sslmode') || '').toLowerCase();
        meta = {
            ...meta,
            protocol: parsed.protocol,
            host,
            port: parsed.port || '5432',
            database: parsed.pathname?.replace(/^\//, '') || '(default)',
            sslMode: sslMode || (isLocal ? 'disable' : 'auto'),
        };
    } catch {
        meta = { ...meta, parseError: 'Unable to parse DATABASE_URL format' };
    }

    return { url, meta, host, isLocal, sslMode };
}

function resolveSslConfig({ host = '', isLocal, sslMode }) {
    const envSslMode = (process.env.PGSSLMODE || '').trim().toLowerCase();
    const effective = envSslMode || sslMode;

    if (effective === 'disable') return false;
    if (effective === 'require' || effective === 'no-verify' || effective === 'verify-ca' || effective === 'verify-full') {
        return { rejectUnauthorized: false };
    }
    if (isLocal) return false;
    if (host.endsWith('.render.com') || process.env.NODE_ENV === 'production') {
        return { rejectUnauthorized: false };
    }
    return false;
}

function createPoolFromEnv() {
    const raw = process.env.DATABASE_URL;
    const { url, meta, host, isLocal, sslMode } = normalizeDatabaseUrl(raw);
    if (!url) {
        return null;
    }

    console.log('[DB] Initializing PostgreSQL pool:', JSON.stringify(meta));
    const ssl = resolveSslConfig({ host, isLocal, sslMode });

    const pool = new Pool({
        connectionString: url,
        ssl,
        max: Number(process.env.PG_POOL_MAX) || 10,
        idleTimeoutMillis: 30000,
        connectionTimeoutMillis: 8000,
    });

    return pool;
}

function getPool() {
    if (!activePool) {
        activePool = createPoolFromEnv();
    }
    if (activePool && !poolListenersBound && typeof activePool.on === 'function') {
        activePool.on('error', (err) => {
            dbConnected = false;
            lastDbError = err.message;
            console.error('[DB POOL ERROR]', err.message);
        });
        poolListenersBound = true;
    }
    return activePool;
}

/**
 * Inject an external/in-memory pg-compatible Pool (used exclusively by automated test suites).
 */
function setPoolOverride(customPool) {
    activePool = customPool || null;
    poolListenersBound = false;
    dbConnected = Boolean(customPool);
    lastDbError = null;
}

async function checkConnection() {
    const pool = getPool();
    if (!pool) {
        dbConnected = false;
        lastDbError = 'DATABASE_URL environment variable is not configured';
        console.warn('[DB] DATABASE_URL not set. PostgreSQL unavailable.');
        return { connected: false, error: lastDbError };
    }

    try {
        await pool.query('SELECT 1 AS ok');
        dbConnected = true;
        lastDbError = null;
        console.log('[DB] PostgreSQL connected cleanly');
        return { connected: true };
    } catch (err) {
        dbConnected = false;
        lastDbError = err.message;
        console.error(`[DB ERROR] PostgreSQL connection failed: ${err.message}`);
        return { connected: false, error: err.message };
    }
}

function isDatabaseConnected() {
    return dbConnected && Boolean(activePool);
}

function getConnectionStatus() {
    return {
        connected: isDatabaseConnected(),
        engine: 'postgresql',
        configured: Boolean(activePool || (process.env.DATABASE_URL || '').trim()),
        lastError: lastDbError,
    };
}

const DB_UNAVAILABLE_CODES = new Set(['ECONNREFUSED', 'ENOTFOUND', 'ETIMEDOUT', 'ECONNRESET', '57P01', '57P02', '57P03', '08001', '08006']);

function markIfDbUnavailable(err) {
    if (err && DB_UNAVAILABLE_CODES.has(err.code)) {
        dbConnected = false;
        lastDbError = err.message;
        err.isDbUnavailable = true;
        err.statusCode = 503;
    }
}

async function query(text, params = []) {
    const pool = getPool();
    if (!pool) {
        const err = new Error('PostgreSQL database is not configured (missing DATABASE_URL)');
        err.statusCode = 503;
        err.isDbUnavailable = true;
        throw err;
    }
    try {
        const res = await pool.query(text, params);
        dbConnected = true;
        lastDbError = null;
        return res;
    } catch (err) {
        markIfDbUnavailable(err);
        throw err;
    }
}

async function withTransaction(workFn) {
    const pool = getPool();
    if (!pool) {
        const err = new Error('PostgreSQL database is not configured (missing DATABASE_URL)');
        err.statusCode = 503;
        err.isDbUnavailable = true;
        throw err;
    }

    let client;
    try {
        client = await pool.connect();
        await client.query('BEGIN');
        const result = await workFn(client);
        await client.query('COMMIT');
        dbConnected = true;
        lastDbError = null;
        return result;
    } catch (err) {
        if (client) {
            try {
                await client.query('ROLLBACK');
            } catch {
                // ignore rollback error
            }
        }
        markIfDbUnavailable(err);
        throw err;
    } finally {
        if (client) client.release();
    }
}

async function closePool() {
    if (activePool && typeof activePool.end === 'function') {
        await activePool.end();
    }
    activePool = null;
    dbConnected = false;
    poolListenersBound = false;
}

module.exports = {
    getPool,
    setPoolOverride,
    checkConnection,
    isDatabaseConnected,
    getConnectionStatus,
    query,
    withTransaction,
    closePool,
};
