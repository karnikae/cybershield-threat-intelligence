const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const dotenv = require('dotenv');

dotenv.config({ path: path.join(__dirname, '..', '.env') });

const db = require('../db/pool');
const { runMigrations } = require('../db/migrate');

function deterministicUuid(namespace, rawId) {
    const str = String(rawId || '').trim();
    if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(str)) {
        return str.toLowerCase();
    }
    const hash = crypto.createHash('sha256').update(`cybershield:${namespace}:${str || crypto.randomUUID()}`).digest('hex');
    return `${hash.slice(0, 8)}-${hash.slice(8, 12)}-4${hash.slice(13, 16)}-a${hash.slice(17, 20)}-${hash.slice(20, 32)}`;
}

function unwrapMongoId(val) {
    if (!val) return null;
    if (typeof val === 'object' && val.$oid) return String(val.$oid);
    return String(val);
}

function unwrapMongoDate(val, fallback = null) {
    if (!val) return fallback;
    if (typeof val === 'object' && val.$date) return new Date(val.$date);
    const d = new Date(val);
    return Number.isNaN(d.getTime()) ? fallback : d;
}

function readJsonArray(filePath) {
    if (!filePath || !fs.existsSync(filePath)) return [];
    const raw = fs.readFileSync(filePath, 'utf8').trim();
    if (!raw) return [];
    try {
        const parsed = JSON.parse(raw);
        return Array.isArray(parsed) ? parsed : [];
    } catch {
        // Support NDJSON mongoexport format line by line
        return raw
            .split(/\r?\n/)
            .filter(Boolean)
            .map((line) => JSON.parse(line));
    }
}

function loadSourceFromDirOrFallback(sourceDir, fallbackPath) {
    if (sourceDir && fs.existsSync(sourceDir)) {
        const findCollection = (...names) => {
            for (const n of names) {
                const candidate = path.join(sourceDir, `${n}.json`);
                if (fs.existsSync(candidate)) return readJsonArray(candidate);
            }
            return [];
        };
        return {
            sourceLabel: `JSON directory (${sourceDir})`,
            users: findCollection('users'),
            threats: findCollection('threats'),
            vulnerabilities: findCollection('vulnerabilities'),
            cves: findCollection('cverecords', 'cves'),
            feedStatuses: findCollection('feedstatuses', 'feed_statuses'),
            logs: findCollection('logs', 'activity_logs'),
            predictions: findCollection('predictions'),
            incidents: findCollection('incidents'),
        };
    }

    if (fallbackPath && fs.existsSync(fallbackPath)) {
        const store = JSON.parse(fs.readFileSync(fallbackPath, 'utf8'));
        return {
            sourceLabel: `Fallback store (${fallbackPath})`,
            users: store.users || [],
            threats: store.threats || [],
            vulnerabilities: store.vulnerabilities || [],
            cves: store.cves || [],
            feedStatuses: store.feedStatuses || [],
            logs: store.logs || [],
            predictions: store.predictions || [],
            incidents: store.incidents || [],
        };
    }

    return null;
}

async function migrateRecordsToPostgres(bundle) {
    const userIdMap = new Map();
    const counts = {
        users: 0,
        threats: 0,
        vulnerabilities: 0,
        cves: 0,
        feeds: 0,
        logs: 0,
        predictions: 0,
        incidents: 0,
        notes: 0,
        timeline: 0,
    };

    await db.withTransaction(async (client) => {
        // 1. Users
        const existingUsersRes = await client.query('SELECT id, email FROM users');
        const userByEmail = new Map(existingUsersRes.rows.map((r) => [r.email, r.id]));
        for (const u of bundle.users) {
            const legacyId = unwrapMongoId(u._id);
            const email = String(u.email || '').trim().toLowerCase();
            if (!email || !u.password) continue;

            if (userByEmail.has(email)) {
                if (legacyId) userIdMap.set(legacyId, userByEmail.get(email));
                continue;
            }

            const targetId = deterministicUuid('users', legacyId || email);
            if (legacyId) userIdMap.set(legacyId, targetId);

            const res = await client.query(
                `INSERT INTO users (id, legacy_mongo_id, name, email, password_hash, role, created_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7)
                 ON CONFLICT (email) DO NOTHING
                 RETURNING id`,
                [
                    targetId,
                    legacyId,
                    u.name || '',
                    email,
                    u.password,
                    u.role === 'admin' ? 'admin' : 'user',
                    unwrapMongoDate(u.createdAt, new Date()),
                ]
            );
            if (res.rows.length) {
                userByEmail.set(email, targetId);
                counts.users += 1;
            }
        }

        const resolveUserFk = (rawUserId) => {
            const lid = unwrapMongoId(rawUserId);
            return lid && userIdMap.has(lid) ? userIdMap.get(lid) : null;
        };

        // 2. Threats
        const existingThreatIds = new Set((await client.query('SELECT id FROM threats')).rows.map((r) => r.id));
        const existingThreatDedupe = new Set((await client.query('SELECT dedupe_key FROM threats WHERE dedupe_key IS NOT NULL')).rows.map((r) => r.dedupe_key));
        for (const t of bundle.threats) {
            const legacyId = unwrapMongoId(t._id);
            const targetId = deterministicUuid('threats', legacyId || `${t.source_ip}:${t.timestamp}`);
            const dedupeKey = t.dedupeKey || (legacyId ? `mongo:${legacyId}` : null);
            if (existingThreatIds.has(targetId) || (dedupeKey && existingThreatDedupe.has(dedupeKey))) {
                continue;
            }
            const res = await client.query(
                `INSERT INTO threats (
                    id, legacy_mongo_id, type, severity, source_ip, indicator, indicator_type,
                    lat, lon, country, status, source, data_origin, confidence, malware_family,
                    tags, dedupe_key, first_seen, last_seen, user_id, timestamp
                 ) VALUES (
                    $1, $2, $3, $4, $5, $6, $7,
                    $8, $9, $10, $11, $12, $13, $14, $15,
                    $16::jsonb, $17, $18, $19, $20, $21
                 )
                 ON CONFLICT (id) DO NOTHING
                 RETURNING id`,
                [
                    targetId,
                    legacyId,
                    t.type || 'Unknown Threat',
                    ['low', 'medium', 'high'].includes(t.severity) ? t.severity : 'medium',
                    t.source_ip || '0.0.0.0',
                    t.indicator || '',
                    t.indicatorType || 'ip',
                    Number(t.lat) || 0,
                    Number(t.lon) || 0,
                    t.country || 'Unknown',
                    t.status === 'resolved' ? 'resolved' : 'active',
                    t.source || 'Migrated Record',
                    t.dataOrigin || 'historical',
                    Number(t.confidence ?? 75),
                    t.malwareFamily || '',
                    JSON.stringify(Array.isArray(t.tags) ? t.tags : []),
                    dedupeKey,
                    unwrapMongoDate(t.firstSeen, null),
                    unwrapMongoDate(t.lastSeen, null),
                    resolveUserFk(t.userId),
                    unwrapMongoDate(t.timestamp, new Date()),
                ]
            );
            if (res.rows.length) {
                existingThreatIds.add(targetId);
                if (dedupeKey) existingThreatDedupe.add(dedupeKey);
                counts.threats += 1;
            }
        }

        // 3. Vulnerabilities
        const existingVulnIds = new Set((await client.query('SELECT id FROM vulnerabilities')).rows.map((r) => r.id));
        for (const v of bundle.vulnerabilities) {
            const legacyId = unwrapMongoId(v._id);
            const targetId = deterministicUuid('vulnerabilities', legacyId || v.system_name);
            if (existingVulnIds.has(targetId)) continue;
            const res = await client.query(
                `INSERT INTO vulnerabilities (
                    id, legacy_mongo_id, system_name, weakness_type, risk_level, score, description, status, reported_by, created_at
                 ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
                 ON CONFLICT (id) DO NOTHING
                 RETURNING id`,
                [
                    targetId,
                    legacyId,
                    v.system_name || 'Unknown Asset',
                    v.weakness_type || 'Unspecified',
                    ['low', 'medium', 'high'].includes(v.risk_level) ? v.risk_level : 'medium',
                    Number(v.score ?? 7.5),
                    v.description || '',
                    v.status === 'mitigated' ? 'mitigated' : 'pending',
                    resolveUserFk(v.reportedBy),
                    unwrapMongoDate(v.createdAt, new Date()),
                ]
            );
            if (res.rows.length) counts.vulnerabilities += 1;
        }

        // 4. CVE Records
        for (const c of bundle.cves) {
            if (!c.cveId) continue;
            const legacyId = unwrapMongoId(c._id);
            const res = await client.query(
                `INSERT INTO cve_records (
                    id, legacy_mongo_id, cve_id, title, description, cvss_score, severity,
                    published_at, last_modified_at, is_kev, kev_vendor, kev_product, kev_due_date,
                    required_action, ransomware_use, source, data_origin, cve_references, updated_at
                 ) VALUES (
                    $1, $2, $3, $4, $5, $6, $7,
                    $8, $9, $10, $11, $12, $13,
                    $14, $15, $16, $17, $18::jsonb, $19
                 )
                 ON CONFLICT (cve_id) DO NOTHING
                 RETURNING id`,
                [
                    deterministicUuid('cves', c.cveId),
                    legacyId,
                    c.cveId,
                    c.title || '',
                    c.description || '',
                    c.cvssScore ?? null,
                    c.severity || 'unknown',
                    unwrapMongoDate(c.publishedAt, null),
                    unwrapMongoDate(c.lastModifiedAt, null),
                    Boolean(c.isKev),
                    c.kevVendor || '',
                    c.kevProduct || '',
                    c.kevDueDate || '',
                    c.requiredAction || '',
                    c.ransomwareUse || 'Unknown',
                    c.source || 'NVD',
                    c.dataOrigin || 'historical',
                    JSON.stringify(Array.isArray(c.references) ? c.references : []),
                    unwrapMongoDate(c.updatedAt, new Date()),
                ]
            );
            if (res.rows.length) counts.cves += 1;
        }

        // 5. Feed Statuses
        for (const f of bundle.feedStatuses) {
            if (!f.feedId) continue;
            const res = await client.query(
                `INSERT INTO feed_statuses (
                    id, feed_id, name, provider, category, requires_key, configured, status,
                    last_attempt_at, last_success_at, last_error, items_fetched, items_inserted,
                    items_deduplicated, refresh_interval_minutes
                 ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)
                 ON CONFLICT (feed_id) DO NOTHING
                 RETURNING id`,
                [
                    deterministicUuid('feeds', f.feedId),
                    f.feedId,
                    f.name || f.feedId,
                    f.provider || 'OSINT',
                    f.category || 'ioc',
                    Boolean(f.requiresKey),
                    Boolean(f.configured),
                    f.status || 'idle',
                    unwrapMongoDate(f.lastAttemptAt, null),
                    unwrapMongoDate(f.lastSuccessAt, null),
                    f.lastError || '',
                    Number(f.itemsFetched || 0),
                    Number(f.itemsInserted || 0),
                    Number(f.itemsDeduplicated || 0),
                    Number(f.refreshIntervalMinutes || 30),
                ]
            );
            if (res.rows.length) counts.feeds += 1;
        }

        // 6. Activity Logs
        const existingLogIds = new Set((await client.query('SELECT id FROM activity_logs')).rows.map((r) => r.id));
        for (const l of bundle.logs) {
            const legacyId = unwrapMongoId(l._id);
            const targetId = deterministicUuid('logs', legacyId || `${l.time}:${l.activity}`);
            if (existingLogIds.has(targetId)) continue;
            const res = await client.query(
                `INSERT INTO activity_logs (id, legacy_mongo_id, activity, status, actor, level, user_id, time)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
                 ON CONFLICT (id) DO NOTHING
                 RETURNING id`,
                [
                    targetId,
                    legacyId,
                    l.activity || 'Log entry',
                    l.status || 'LOGGED',
                    l.actor || 'system',
                    ['info', 'warning', 'critical'].includes(l.level) ? l.level : 'info',
                    resolveUserFk(l.userId),
                    unwrapMongoDate(l.time, new Date()),
                ]
            );
            if (res.rows.length) {
                existingLogIds.add(targetId);
                counts.logs += 1;
            }
        }

        // 7. Predictions
        const existingPredIds = new Set((await client.query('SELECT id FROM predictions')).rows.map((r) => r.id));
        for (const p of bundle.predictions) {
            const legacyId = unwrapMongoId(p._id);
            const targetId = deterministicUuid('predictions', legacyId || `${p.targetValue}:${p.predictedAt}`);
            if (existingPredIds.has(targetId)) continue;
            const res = await client.query(
                `INSERT INTO predictions (
                    id, legacy_mongo_id, target_type, target_value, cve_id, prediction_category,
                    probability, risk_level, model_name, model_version, top_contributing_features,
                    threat_family, anomaly, explanation, recommended_action, predicted_at,
                    requested_by, user_id, created_at, updated_at
                 ) VALUES (
                    $1, $2, $3, $4, $5, $6,
                    $7, $8, $9, $10, $11::jsonb,
                    $12::jsonb, $13::jsonb, $14, $15, $16,
                    $17, $18, $19, $20
                 ) ON CONFLICT (id) DO NOTHING RETURNING id`,
                [
                    targetId,
                    legacyId,
                    p.targetType || 'indicator',
                    p.targetValue || 'unknown',
                    p.cveId || null,
                    p.predictionCategory || 'benign',
                    Number(p.probability ?? 0),
                    p.riskLevel || 'low',
                    p.modelName || 'cybershield-ml',
                    p.modelVersion || 'v1',
                    JSON.stringify(p.topContributingFeatures || []),
                    p.threatFamily ? JSON.stringify(p.threatFamily) : null,
                    p.anomaly ? JSON.stringify(p.anomaly) : null,
                    p.explanation || '',
                    p.recommendedAction || '',
                    unwrapMongoDate(p.predictedAt, new Date()),
                    p.requestedBy || 'system',
                    resolveUserFk(p.userId),
                    unwrapMongoDate(p.createdAt, new Date()),
                    unwrapMongoDate(p.updatedAt, new Date()),
                ]
            );
            if (res.rows.length) {
                existingPredIds.add(targetId);
                counts.predictions += 1;
            }
        }

        // 8. Incidents + Notes + Timeline
        for (const inc of bundle.incidents) {
            if (!inc.caseNumber) continue;
            const legacyId = unwrapMongoId(inc._id);
            const incUuid = deterministicUuid('incidents', legacyId || inc.caseNumber);
            const res = await client.query(
                `INSERT INTO incidents (
                    id, legacy_mongo_id, case_number, title, description, severity, priority_score,
                    status, linked_indicator, linked_threat_id, source, assigned_to,
                    mitre_techniques, recommended_actions, pending_containment_action,
                    created_by, created_at, updated_at
                 ) VALUES (
                    $1, $2, $3, $4, $5, $6, $7,
                    $8, $9, $10, $11, $12,
                    $13::jsonb, $14::jsonb, $15::jsonb,
                    $16, $17, $18
                 ) ON CONFLICT (case_number) DO NOTHING RETURNING id`,
                [
                    incUuid,
                    legacyId,
                    inc.caseNumber,
                    inc.title || inc.caseNumber,
                    inc.description || '',
                    inc.severity || 'medium',
                    Number(inc.priorityScore ?? 50),
                    inc.status || 'open',
                    inc.linkedIndicator || '',
                    inc.linkedThreatId || '',
                    inc.source || 'Migrated Incident',
                    inc.assignedTo || 'unassigned',
                    JSON.stringify(inc.mitreTechniques || []),
                    JSON.stringify(inc.recommendedActions || []),
                    JSON.stringify(inc.pendingContainmentAction || {}),
                    inc.createdBy || 'system',
                    unwrapMongoDate(inc.createdAt, new Date()),
                    unwrapMongoDate(inc.updatedAt, new Date()),
                ]
            );

            if (res.rows.length) {
                counts.incidents += 1;
                for (const n of inc.notes || []) {
                    await client.query(
                        `INSERT INTO incident_notes (id, incident_id, author, content, created_at)
                         VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING`,
                        [
                            deterministicUuid('notes', unwrapMongoId(n._id) || `${inc.caseNumber}:${n.content}`),
                            incUuid,
                            n.author || 'analyst',
                            n.content || '',
                            unwrapMongoDate(n.createdAt, new Date()),
                        ]
                    );
                    counts.notes += 1;
                }
                for (const ev of inc.timeline || []) {
                    await client.query(
                        `INSERT INTO incident_timeline (id, incident_id, event_type, message, actor, created_at)
                         VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT DO NOTHING`,
                        [
                            deterministicUuid('timeline', unwrapMongoId(ev._id) || `${inc.caseNumber}:${ev.message}:${ev.createdAt}`),
                            incUuid,
                            ev.eventType || 'created',
                            ev.message || '',
                            ev.actor || 'system',
                            unwrapMongoDate(ev.createdAt, new Date()),
                        ]
                    );
                    counts.timeline += 1;
                }
            }
        }
    });

    return counts;
}

async function runMigrationCli() {
    const args = process.argv.slice(2);
    const getArg = (flag) => {
        const idx = args.indexOf(flag);
        return idx >= 0 ? args[idx + 1] : null;
    };

    const sourceDir = getArg('--source-dir');
    const fallbackFile = getArg('--fallback-file') || path.join(__dirname, '..', 'data', 'fallback-store.json');

    const bundle = loadSourceFromDirOrFallback(sourceDir, fallbackFile);
    if (!bundle) {
        console.log('No MongoDB JSON export directory or fallback-store.json found. Nothing to import.');
        process.exit(0);
    }

    const conn = await db.checkConnection();
    if (!conn.connected) {
        console.error('Target PostgreSQL unavailable:', conn.error);
        process.exit(1);
    }
    await runMigrations();

    console.log(`Migrating data from: ${bundle.sourceLabel}`);
    const insertedCounts = await migrateRecordsToPostgres(bundle);
    console.log('Inserted counts:', JSON.stringify(insertedCounts, null, 2));

    const verify = await db.query(`
        SELECT
            (SELECT COUNT(*)::int FROM users) AS users,
            (SELECT COUNT(*)::int FROM threats) AS threats,
            (SELECT COUNT(*)::int FROM vulnerabilities) AS vulnerabilities,
            (SELECT COUNT(*)::int FROM cve_records) AS cves,
            (SELECT COUNT(*)::int FROM activity_logs) AS logs,
            (SELECT COUNT(*)::int FROM predictions) AS predictions,
            (SELECT COUNT(*)::int FROM incidents) AS incidents
    `);
    console.log('Post-migration PostgreSQL totals:', JSON.stringify(verify.rows[0], null, 2));
    await db.closePool();
}

if (require.main === module) {
    runMigrationCli().catch(async (err) => {
        console.error('Migration error:', err.message);
        await db.closePool();
        process.exit(1);
    });
}

module.exports = {
    deterministicUuid,
    loadSourceFromDirOrFallback,
    migrateRecordsToPostgres,
};
