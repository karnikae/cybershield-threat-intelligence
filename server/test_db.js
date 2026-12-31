const dotenv = require('dotenv');
dotenv.config();

const { checkConnection, query, closePool } = require('./db/pool');

async function testDb() {
    const conn = await checkConnection();
    if (!conn.connected) {
        console.error('Failed to connect to PostgreSQL:', conn.error);
        process.exit(1);
    }
    const ver = await query('SELECT version()');
    console.log('PostgreSQL Version:', ver.rows[0]?.version);
    await closePool();
    process.exit(0);
}

testDb().catch(async (err) => {
    console.error('Database check error:', err.message);
    await closePool();
    process.exit(1);
});
