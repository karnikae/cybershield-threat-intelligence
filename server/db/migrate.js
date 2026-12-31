const fs = require('fs');
const path = require('path');
const { getPool, withTransaction } = require('./pool');

const MIGRATIONS_DIR = path.join(__dirname, 'migrations');

async function runMigrations() {
    const pool = getPool();
    if (!pool) {
        throw new Error('Cannot run migrations: PostgreSQL pool is not configured');
    }

    const regCheck = await pool.query(
        `SELECT table_name FROM information_schema.tables WHERE table_schema = 'public' AND table_name = 'schema_migrations'`
    );
    if (!regCheck.rows.length) {
        await pool.query(`
            CREATE TABLE IF NOT EXISTS schema_migrations (
                filename TEXT PRIMARY KEY,
                applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            )
        `);
    }

    const files = fs
        .readdirSync(MIGRATIONS_DIR)
        .filter((f) => f.endsWith('.sql'))
        .sort();

    const appliedRes = await pool.query('SELECT filename FROM schema_migrations');
    const applied = new Set(appliedRes.rows.map((r) => r.filename));

    const executed = [];
    for (const filename of files) {
        if (applied.has(filename)) continue;

        const sql = fs.readFileSync(path.join(MIGRATIONS_DIR, filename), 'utf8');
        await withTransaction(async (client) => {
            await client.query(sql);
            await client.query('INSERT INTO schema_migrations (filename) VALUES ($1)', [filename]);
        });
        executed.push(filename);
    }

    if (executed.length > 0) {
        console.log(`[DB] Applied PostgreSQL migrations: ${executed.join(', ')}`);
    } else {
        console.log('[DB] PostgreSQL schema is up to date');
    }

    return executed;
}

if (require.main === module) {
    require('dotenv').config({ path: path.join(__dirname, '..', '.env') });
    const { checkConnection, closePool } = require('./pool');
    checkConnection()
        .then((res) => {
            if (!res.connected) {
                throw new Error(res.error || 'Database unavailable');
            }
            return runMigrations();
        })
        .then(() => closePool())
        .catch((err) => {
            console.error('[MIGRATION ERROR]', err.message);
            process.exit(1);
        });
}

module.exports = { runMigrations };
