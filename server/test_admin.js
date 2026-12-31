const dotenv = require('dotenv');
dotenv.config();

const { checkConnection, closePool } = require('./db/pool');
const { runMigrations } = require('./db/migrate');
const dataStore = require('./utils/dataStore');

const ensureTestAdmin = async () => {
    const email = (process.env.TEST_ADMIN_EMAIL || process.env.ADMIN_EMAIL || '').trim().toLowerCase();
    const password = process.env.TEST_ADMIN_PASSWORD || process.env.ADMIN_PASSWORD || '';
    if (!email || password.length < 6) {
        console.error('Set TEST_ADMIN_EMAIL/TEST_ADMIN_PASSWORD or ADMIN_EMAIL/ADMIN_PASSWORD to run.');
        process.exit(1);
    }

    try {
        const conn = await checkConnection();
        if (!conn.connected) throw new Error(conn.error || 'PostgreSQL unavailable');
        await runMigrations();

        const admin = await dataStore.users.ensureAdmin({ email, password, name: 'Test Admin' });
        console.log(`Test admin verified: ${admin.email} (role=${admin.role})`);
        await closePool();
        process.exit(0);
    } catch (err) {
        console.error('Error:', err.message);
        await closePool();
        process.exit(1);
    }
};

ensureTestAdmin();
