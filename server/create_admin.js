const dotenv = require('dotenv');
dotenv.config();

const { checkConnection, closePool } = require('./db/pool');
const { runMigrations } = require('./db/migrate');
const dataStore = require('./utils/dataStore');

const createAdmin = async () => {
    const email = (process.env.ADMIN_EMAIL || process.argv[2] || '').trim().toLowerCase();
    const password = process.env.ADMIN_PASSWORD || process.argv[3] || '';

    if (!email || password.length < 6) {
        console.error('Usage: Set ADMIN_EMAIL and ADMIN_PASSWORD (min 6 chars) in environment or pass as CLI args.');
        process.exit(1);
    }

    try {
        const conn = await checkConnection();
        if (!conn.connected) throw new Error(conn.error || 'PostgreSQL unavailable');
        await runMigrations();

        const admin = await dataStore.users.ensureAdmin({ email, password, name: 'Administrator' });
        console.log(`Admin account ready: ${admin.email} (role=${admin.role}, id=${admin.id})`);
        await closePool();
        process.exit(0);
    } catch (err) {
        console.error('Error creating admin:', err.message);
        await closePool();
        process.exit(1);
    }
};

createAdmin();
