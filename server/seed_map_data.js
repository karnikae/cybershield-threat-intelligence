const dotenv = require('dotenv');
dotenv.config();

const { checkConnection, closePool } = require('./db/pool');
const { runMigrations } = require('./db/migrate');
const dataStore = require('./utils/dataStore');

const DEMO_THREATS = [
    {
        type: 'SQL Injection',
        severity: 'high',
        source_ip: '192.168.1.55',
        indicator: '192.168.1.55',
        indicatorType: 'ip',
        lat: 34.0522,
        lon: -118.2437,
        country: 'USA (Los Angeles)',
        status: 'active',
        source: 'Seed Demo Data',
        dataOrigin: 'demo',
        confidence: 50,
        dedupeKey: 'seed:sql-injection:192.168.1.55',
    },
    {
        type: 'DDoS Attack',
        severity: 'high',
        source_ip: '45.33.2.14',
        indicator: '45.33.2.14',
        indicatorType: 'ip',
        lat: 51.5074,
        lon: -0.1278,
        country: 'UK (London)',
        status: 'active',
        source: 'Seed Demo Data',
        dataOrigin: 'demo',
        confidence: 50,
        dedupeKey: 'seed:ddos:45.33.2.14',
    },
    {
        type: 'Brute Force',
        severity: 'medium',
        source_ip: '103.22.4.5',
        indicator: '103.22.4.5',
        indicatorType: 'ip',
        lat: 28.6139,
        lon: 77.2090,
        country: 'India (New Delhi)',
        status: 'active',
        source: 'Seed Demo Data',
        dataOrigin: 'demo',
        confidence: 50,
        dedupeKey: 'seed:bruteforce:103.22.4.5',
    },
    {
        type: 'Malware Transmission',
        severity: 'low',
        source_ip: '31.13.72.36',
        indicator: '31.13.72.36',
        indicatorType: 'ip',
        lat: -33.8688,
        lon: 151.2093,
        country: 'Australia (Sydney)',
        status: 'active',
        source: 'Seed Demo Data',
        dataOrigin: 'demo',
        confidence: 50,
        dedupeKey: 'seed:malware:31.13.72.36',
    },
    {
        type: 'Phishing Attempt',
        severity: 'medium',
        source_ip: '8.8.8.8',
        indicator: '8.8.8.8',
        indicatorType: 'ip',
        lat: 35.6895,
        lon: 139.6917,
        country: 'Japan (Tokyo)',
        status: 'active',
        source: 'Seed Demo Data',
        dataOrigin: 'demo',
        confidence: 50,
        dedupeKey: 'seed:phishing:8.8.8.8',
    },
    {
        type: 'Unauthorized Access',
        severity: 'high',
        source_ip: '172.217.16.14',
        indicator: '172.217.16.14',
        indicatorType: 'ip',
        lat: -23.5505,
        lon: -46.6333,
        country: 'Brazil (Sao Paulo)',
        status: 'active',
        source: 'Seed Demo Data',
        dataOrigin: 'demo',
        confidence: 50,
        dedupeKey: 'seed:unauth:172.217.16.14',
    },
    {
        type: 'Session Hijacking',
        severity: 'high',
        source_ip: '185.199.108.153',
        indicator: '185.199.108.153',
        indicatorType: 'ip',
        lat: 55.7558,
        lon: 37.6173,
        country: 'Russia (Moscow)',
        status: 'active',
        source: 'Seed Demo Data',
        dataOrigin: 'demo',
        confidence: 50,
        dedupeKey: 'seed:hijack:185.199.108.153',
    },
];

const seedData = async () => {
    try {
        const conn = await checkConnection();
        if (!conn.connected) throw new Error(conn.error || 'PostgreSQL unavailable');
        await runMigrations();

        const result = await dataStore.threats.upsertBatchByDedupeKey(DEMO_THREATS);
        console.log(`Seed complete: inserted=${result.inserted}, skippedExisting=${result.deduplicated}`);
        await closePool();
        process.exit(0);
    } catch (error) {
        console.error(`Error seeding data: ${error.message}`);
        await closePool();
        process.exit(1);
    }
};

seedData();
