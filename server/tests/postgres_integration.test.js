const assert = require('assert');
const crypto = require('crypto');
const http = require('http');

process.env.CYBERSHIELD_NO_LISTEN = 'true';
process.env.JWT_SECRET = 'pg_integration_test_secret_key_12345';
process.env.ADMIN_EMAIL = 'admin@cybershield.test';
process.env.ADMIN_PASSWORD = 'AdminPass123!';

const { newDb } = require('pg-mem');
const db = require('../db/pool');
const { runMigrations } = require('../db/migrate');
const dataStore = require('../utils/dataStore');
const { migrateRecordsToPostgres } = require('../scripts/migrate_mongo_to_pg');

async function startTestHttpServer(expressApp) {
    return new Promise((resolve) => {
        const srv = http.createServer(expressApp);
        srv.listen(0, '127.0.0.1', () => {
            const addr = srv.address();
            resolve({ server: srv, baseUrl: `http://127.0.0.1:${addr.port}` });
        });
    });
}

async function httpReq(baseUrl, route, opts = {}) {
    const res = await fetch(`${baseUrl}${route}`, opts);
    const text = await res.text();
    let json = null;
    try {
        json = JSON.parse(text);
    } catch {
        // non-json
    }
    return { status: res.status, headers: res.headers, json, text };
}

async function runTests() {
    // Prepare isolated pg-mem database implementing PostgreSQL SQL
    const mem = newDb();
    mem.public.registerFunction({
        name: 'gen_random_uuid',
        returns: 'uuid',
        impure: true,
        implementation: () => crypto.randomUUID(),
    });
    const { Pool: MemPool } = mem.adapters.createPg();
    const memPool = new MemPool();

    const { app, bootstrapAdmin } = require('../server');

    // 1. Verify safe failure when database is disconnected
    db.setPoolOverride(null);
    let handle = await startTestHttpServer(app);
    try {
        const downHealth = await httpReq(handle.baseUrl, '/api/health');
        assert.strictEqual(downHealth.status, 503);
        assert.strictEqual(downHealth.json.status, 'degraded');
        assert.strictEqual(downHealth.json.database, 'disconnected');

        const blockedApi = await httpReq(handle.baseUrl, '/api/auth/login', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ email: 'a@b.com', password: 'secret' }),
        });
        assert.strictEqual(blockedApi.status, 503);
    } finally {
        await new Promise((r) => handle.server.close(r));
    }

    // 2. Connect pg-mem pool AFTER initial server start (verifies lazy reconnection + auto-migration!)
    db.setPoolOverride(memPool);
    handle = await startTestHttpServer(app);
    const base = handle.baseUrl;

    try {
        // First request triggers ensureDatabaseReady() -> checkConnection + runMigrations + bootstrapAdmin
        const health = await httpReq(base, '/api/health');
        assert.strictEqual(health.status, 200);
        assert.strictEqual(health.json.status, 'ok');
        assert.strictEqual(health.json.database, 'postgresql');
        // Verify idempotent re-run of runMigrations()
        const secondMig = await runMigrations();
        assert.strictEqual(secondMig.length, 0);

        // 4. Auth, duplicate reg, invalid login, admin login, SQL/NoSQL injection defense
        const email = 'analyst@pgtest.local';
        const reg = await httpReq(base, '/api/auth/register', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ name: 'PG Analyst', email, password: 'Password123!' }),
        });
        assert.strictEqual(reg.status, 201);
        assert.strictEqual(reg.json.role, 'user');
        assert.ok(reg.json._id);

        const dup = await httpReq(base, '/api/auth/register', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ name: 'Dup', email, password: 'Password123!' }),
        });
        assert.strictEqual(dup.status, 400);

        const badLogin = await httpReq(base, '/api/auth/login', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ email, password: 'WrongPassword' }),
        });
        assert.strictEqual(badLogin.status, 401);

        const nosql = await httpReq(base, '/api/auth/login', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ email: { $ne: '' }, password: 'x' }),
        });
        assert.strictEqual(nosql.status, 400);

        const adm = await httpReq(base, '/api/auth/login', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ email: 'admin@cybershield.test', password: 'AdminPass123!' }),
        });
        assert.strictEqual(adm.status, 200);
        assert.strictEqual(adm.json.role, 'admin');

        const usrH = { Authorization: `Bearer ${reg.json.token}`, 'Content-Type': 'application/json' };
        const admH = { Authorization: `Bearer ${adm.json.token}`, 'Content-Type': 'application/json' };

        const me = await httpReq(base, '/api/auth/me', { headers: usrH });
        assert.strictEqual(me.status, 200);
        assert.strictEqual(me.json.email, email);

        // 5. Threats CRUD + parameterized SQL injection immunity + transactional batch dedupe
        const sqliPayloadThreat = await httpReq(base, '/api/threats/addThreat', {
            method: 'POST',
            headers: usrH,
            body: JSON.stringify({
                type: "SQLi'; DROP TABLE threats; --",
                severity: 'medium',
                source_ip: '198.51.100.12',
            }),
        });
        assert.strictEqual(sqliPayloadThreat.status, 201);
        const threatId = sqliPayloadThreat.json.data._id;

        const batchRes = await dataStore.threats.upsertBatchByDedupeKey([
            {
                type: 'Botnet C2 (Emotet)',
                severity: 'high',
                source_ip: '203.0.113.55',
                indicator: '203.0.113.55',
                indicatorType: 'ip',
                lat: 51.5,
                lon: -0.12,
                country: 'United Kingdom',
                source: 'Feodo Tracker (abuse.ch)',
                dataOrigin: 'live',
                confidence: 92,
                malwareFamily: 'Emotet',
                tags: ['botnet', 'c2'],
                dedupeKey: 'feodo:203.0.113.55',
            },
        ]);
        assert.strictEqual(batchRes.inserted, 1);
        const batchDup = await dataStore.threats.upsertBatchByDedupeKey([
            {
                type: 'Botnet C2 (Emotet)',
                severity: 'high',
                source_ip: '203.0.113.55',
                dedupeKey: 'feodo:203.0.113.55',
            },
        ]);
        assert.strictEqual(batchDup.inserted, 0);
        assert.strictEqual(batchDup.deduplicated, 1);

        // RBAC prevents user deleting threat; admin can resolve + block-ip + delete
        assert.strictEqual((await httpReq(base, `/api/threats/${threatId}`, { method: 'DELETE', headers: usrH })).status, 403);
        assert.strictEqual((await httpReq(base, `/api/threats/${threatId}/resolve`, { method: 'PUT', headers: admH })).status, 200);
        assert.strictEqual((await httpReq(base, `/api/threats/${threatId}`, { method: 'DELETE', headers: admH })).status, 200);

        // 6. Vulnerabilities + CVEs + Feeds
        const vuln = await httpReq(base, '/api/vulnerabilities', {
            method: 'POST',
            headers: usrH,
            body: JSON.stringify({
                system_name: 'Edge API',
                weakness_type: 'SQL Injection',
                risk_level: 'high',
                score: 8.8,
                description: 'Parameterized query missing in legacy route',
            }),
        });
        assert.strictEqual(vuln.status, 201);
        assert.strictEqual((await httpReq(base, `/api/vulnerabilities/${vuln.json._id}/resolve`, { method: 'PUT', headers: admH })).status, 200);

        const cveUpsert = await dataStore.cves.upsertBatch([
            {
                cveId: 'CVE-2026-0001',
                title: 'Critical Test RCE',
                description: 'Remote exploit test entry',
                cvssScore: 9.8,
                severity: 'critical',
                isKev: true,
                kevVendor: 'Acme',
                kevProduct: 'Gateway',
                ransomwareUse: 'Known',
                source: 'CISA KEV',
                dataOrigin: 'live',
                references: ['https://nvd.nist.gov/vuln/detail/CVE-2026-0001'],
            },
        ]);
        assert.strictEqual(cveUpsert.inserted, 1);
        const cveApi = await httpReq(base, '/api/feeds/cves?kevOnly=true', { headers: usrH });
        assert.strictEqual(cveApi.status, 200);
        assert.strictEqual(cveApi.json[0].cveId, 'CVE-2026-0001');

        const feedStat = await httpReq(base, '/api/feeds/status', { headers: usrH });
        assert.strictEqual(feedStat.status, 200);
        assert.strictEqual(feedStat.json.databaseMode, 'postgresql');

        // 7. Predictions history store
        const savedPred = await dataStore.predictions.create({
            targetType: 'indicator',
            targetValue: 'paypal-verify-login.xyz',
            predictionCategory: 'phishing',
            probability: 0.87,
            riskLevel: 'critical',
            modelName: 'indicator_binary_xgb',
            modelVersion: 'v1',
            topContributingFeatures: [{ feature: 'suspicious_tld', value: 1, model_importance: 0.25 }],
            explanation: 'Phishing domain lexical signature',
            recommendedAction: 'Monitor and block after approval',
            requestedBy: email,
            userId: reg.json._id,
        });
        assert.ok(savedPred._id);
        const predHist = await httpReq(base, '/api/ml/history', { headers: usrH });
        assert.strictEqual(predHist.status, 200);
        assert.strictEqual(predHist.json.length, 1);

        // 8. Incidents (transactions, timeline, notes, RBAC containment) + Alerts + Intel + RAG Analyst
        const alerts = await httpReq(base, '/api/incidents/alerts', { headers: usrH });
        assert.strictEqual(alerts.status, 200);
        assert.ok(alerts.json.totalAlerts >= 1);

        const inc = await httpReq(base, '/api/incidents', {
            method: 'POST',
            headers: usrH,
            body: JSON.stringify({
                title: 'Emotet C2 Beacon Investigation',
                severity: 'critical',
                linkedIndicator: '203.0.113.55',
            }),
        });
        assert.strictEqual(inc.status, 201);

        const noted = await httpReq(base, `/api/incidents/${inc.json._id}/notes`, {
            method: 'POST',
            headers: usrH,
            body: JSON.stringify({ content: 'Verified outbound beacon traffic.' }),
        });
        assert.strictEqual(noted.status, 200);
        assert.strictEqual(noted.json.notes.length, 1);
        assert.strictEqual(noted.json.timeline.length, 2);

        assert.strictEqual(
            (await httpReq(base, `/api/incidents/${inc.json._id}/approve-action`, {
                method: 'POST',
                headers: usrH,
                body: JSON.stringify({ confirm: true }),
            })).status,
            403
        );
        const approved = await httpReq(base, `/api/incidents/${inc.json._id}/approve-action`, {
            method: 'POST',
            headers: admH,
            body: JSON.stringify({ confirm: true }),
        });
        assert.strictEqual(approved.status, 200);
        assert.strictEqual(approved.json.incident.status, 'contained');
        assert.strictEqual(approved.json.incident.timeline.length, 3);

        // Overview + RAG Analyst
        const intelOv = await httpReq(base, '/api/intel/overview', { headers: usrH });
        assert.strictEqual(intelOv.status, 200);
        assert.ok(intelOv.json.malwareIntel.some((m) => m.family === 'Emotet'));

        const analystRes = await httpReq(base, '/api/analyst/chat', {
            method: 'POST',
            headers: usrH,
            body: JSON.stringify({ message: 'Explain CVE-2026-0001', mode: 'cve' }),
        });
        assert.strictEqual(analystRes.status, 200);
        assert.ok(analystRes.json.reply.includes('CVE-2026-0001'));

        const logsRes = await httpReq(base, '/api/logs', { headers: admH });
        assert.strictEqual(logsRes.status, 200);
        assert.ok(logsRes.json.some((l) => l.status === 'CONTAINMENT_APPROVED'));

        // 9. MongoDB-to-PostgreSQL data migration script test (legacy ObjectId mapping & dedupe)
        const legacyUserId = '507f1f77bcf86cd799439011';
        const migCounts1 = await migrateRecordsToPostgres({
            users: [{ _id: { $oid: legacyUserId }, name: 'Legacy User', email: 'legacy@mongo.old', password: '$2b$10$dummyhashvalue123456789012345678901234567890', role: 'user' }],
            threats: [{ _id: { $oid: '507f1f77bcf86cd799439022' }, type: 'Legacy Scan', severity: 'low', source_ip: '198.51.100.99', userId: legacyUserId }],
            vulnerabilities: [],
            cves: [],
            feedStatuses: [],
            logs: [],
            predictions: [],
            incidents: [],
        });
        assert.strictEqual(migCounts1.users, 1);
        assert.strictEqual(migCounts1.threats, 1);

        const migCounts2 = await migrateRecordsToPostgres({
            users: [{ _id: { $oid: legacyUserId }, name: 'Legacy User', email: 'legacy@mongo.old', password: '$2b$10$dummyhashvalue123456789012345678901234567890', role: 'user' }],
            threats: [{ _id: { $oid: '507f1f77bcf86cd799439022' }, type: 'Legacy Scan', severity: 'low', source_ip: '198.51.100.99', userId: legacyUserId }],
            vulnerabilities: [],
            cves: [],
            feedStatuses: [],
            logs: [],
            predictions: [],
            incidents: [],
        });
        assert.strictEqual(migCounts2.users, 0);
        assert.strictEqual(migCounts2.threats, 0);

        const legacyUserSafe = await dataStore.users.findByIdSafe(legacyUserId);
        assert.ok(legacyUserSafe && legacyUserSafe.email === 'legacy@mongo.old');
    } finally {
        await new Promise((r) => handle.server.close(r));
    }

    // 10. Simulate server restart reusing persistent DB instance
    const handle2 = await startTestHttpServer(app);
    try {
        const persistedLogin = await httpReq(handle2.baseUrl, '/api/auth/login', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ email: 'analyst@pgtest.local', password: 'Password123!' }),
        });
        assert.strictEqual(persistedLogin.status, 200);
        const persistedInc = await httpReq(handle2.baseUrl, '/api/incidents', {
            headers: { Authorization: `Bearer ${persistedLogin.json.token}` },
        });
        assert.strictEqual(persistedInc.status, 200);
        assert.strictEqual(persistedInc.json.length, 1);
        assert.strictEqual(persistedInc.json[0].status, 'contained');
    } finally {
        await new Promise((r) => handle2.server.close(r));
    }

    console.log('POSTGRES_INTEGRATION_ALL_PASSED');
}

runTests().catch((err) => {
    console.error('POSTGRES_TEST_FAILED:', err);
    process.exit(1);
});
