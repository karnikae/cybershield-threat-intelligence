const dotenv = require('dotenv');
dotenv.config();

const { checkConnection, closePool } = require('./db/pool');
const { runMigrations } = require('./db/migrate');
const dataStore = require('./utils/dataStore');

const addData = async () => {
    try {
        const conn = await checkConnection();
        if (!conn.connected) throw new Error(conn.error || 'PostgreSQL unavailable');
        await runMigrations();

        const threat = await dataStore.threats.create({
            type: 'DDoS',
            severity: 'high',
            source_ip: '192.168.1.1',
            indicator: '192.168.1.1',
            source: 'CLI Test Script',
            dataOrigin: 'manual',
        });
        console.log('Threat added to PostgreSQL:', threat.id);
        await closePool();
        process.exit(0);
    } catch (err) {
        console.error(err.message);
        await closePool();
        process.exit(1);
    }
};

addData();
