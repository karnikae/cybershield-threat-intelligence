const crypto = require('crypto');
const bcrypt = require('bcryptjs');
const db = require('../db/pool');

const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const MONGO_HEX_REGEX = /^[0-9a-f]{24}$/i;

function newUuid() {
    return crypto.randomUUID();
}

function isUuid(val) {
    return typeof val === 'string' && UUID_REGEX.test(val.trim());
}

function isValidId(id) {
    if (typeof id !== 'string') return false;
    const t = id.trim();
    return UUID_REGEX.test(t) || MONGO_HEX_REGEX.test(t);
}

function toNullableUuid(val) {
    if (!val) return null;
    const str = String(val).trim();
    return UUID_REGEX.test(str) ? str : null;
}

function toIsoDate(val, fallbackNow = true) {
    if (!val) return fallbackNow ? new Date() : null;
    const d = val instanceof Date ? val : new Date(val);
    if (Number.isNaN(d.getTime())) return fallbackNow ? new Date() : null;
    return d;
}

function asJsonArray(val) {
    if (Array.isArray(val)) return val;
    if (typeof val === 'string') {
        try {
            const parsed = JSON.parse(val);
            return Array.isArray(parsed) ? parsed : [];
        } catch {
            return [];
        }
    }
    return [];
}

function isDatabaseConnected() {
    return db.isDatabaseConnected();
}

function mapUserRow(r, includePassword = true) {
    if (!r) return null;
    const obj = {
        _id: r.id,
        id: r.id,
        name: r.name || '',
        email: r.email,
        role: r.role,
        createdAt: r.created_at,
    };
    if (includePassword) {
        obj.password = r.password_hash;
    }
    return obj;
}

function mapThreatRow(r) {
    return {
        _id: r.id,
        id: r.id,
        type: r.type,
        severity: r.severity,
        source_ip: r.source_ip,
        indicator: r.indicator || '',
        indicatorType: r.indicator_type || 'ip',
        lat: Number(r.lat) || 0,
        lon: Number(r.lon) || 0,
        country: r.country || 'Unknown',
        status: r.status || 'active',
        source: r.source || 'Manual Entry',
        dataOrigin: r.data_origin || 'manual',
        confidence: Number(r.confidence ?? 75),
        malwareFamily: r.malware_family || '',
        tags: asJsonArray(r.tags),
        dedupeKey: r.dedupe_key || undefined,
        firstSeen: r.first_seen,
        lastSeen: r.last_seen,
        userId: r.user_id || undefined,
        timestamp: r.timestamp,
    };
}

function mapVulnerabilityRow(r) {
    return {
        _id: r.id,
        id: r.id,
        system_name: r.system_name,
        weakness_type: r.weakness_type,
        risk_level: r.risk_level,
        score: Number(r.score),
        description: r.description || '',
        status: r.status,
        reportedBy: r.reported_by || undefined,
        createdAt: r.created_at,
    };
}

function mapCveRow(r) {
    return {
        _id: r.id,
        id: r.id,
        cveId: r.cve_id,
        title: r.title || '',
        description: r.description || '',
        cvssScore: r.cvss_score !== null && r.cvss_score !== undefined ? Number(r.cvss_score) : null,
        severity: r.severity || 'unknown',
        publishedAt: r.published_at,
        lastModifiedAt: r.last_modified_at,
        isKev: Boolean(r.is_kev),
        kevVendor: r.kev_vendor || '',
        kevProduct: r.kev_product || '',
        kevDueDate: r.kev_due_date || '',
        requiredAction: r.required_action || '',
        ransomwareUse: r.ransomware_use || 'Unknown',
        source: r.source || 'NVD',
        dataOrigin: r.data_origin || 'live',
        references: asJsonArray(r.cve_references),
        updatedAt: r.updated_at,
    };
}

function mapFeedRow(r) {
    return {
        _id: r.id,
        id: r.id,
        feedId: r.feed_id,
        name: r.name,
        provider: r.provider,
        category: r.category || 'ioc',
        requiresKey: Boolean(r.requires_key),
        configured: Boolean(r.configured),
        status: r.status || 'idle',
        lastAttemptAt: r.last_attempt_at,
        lastSuccessAt: r.last_success_at,
        lastError: r.last_error || '',
        itemsFetched: Number(r.items_fetched || 0),
        itemsInserted: Number(r.items_inserted || 0),
        itemsDeduplicated: Number(r.items_deduplicated || 0),
        refreshIntervalMinutes: Number(r.refresh_interval_minutes || 30),
    };
}

function mapLogRow(r) {
    return {
        _id: r.id,
        id: r.id,
        activity: r.activity,
        status: r.status,
        actor: r.actor || 'system',
        level: r.level || 'info',
        userId: r.user_id || undefined,
        time: r.time,
    };
}

function mapPredictionRow(r) {
    return {
        _id: r.id,
        id: r.id,
        targetType: r.target_type,
        targetValue: r.target_value,
        cveId: r.cve_id || undefined,
        predictionCategory: r.prediction_category,
        probability: Number(r.probability),
        riskLevel: r.risk_level,
        modelName: r.model_name,
        modelVersion: r.model_version,
        topContributingFeatures: asJsonArray(r.top_contributing_features),
        threatFamily: r.threat_family || undefined,
        anomaly: r.anomaly || undefined,
        explanation: r.explanation,
        recommendedAction: r.recommended_action,
        predictedAt: r.predicted_at,
        requestedBy: r.requested_by || 'system',
        userId: r.user_id || undefined,
        createdAt: r.created_at,
        updatedAt: r.updated_at,
    };
}

function mapIncidentRow(r, notes = [], timeline = []) {
    return {
        _id: r.id,
        id: r.id,
        caseNumber: r.case_number,
        title: r.title,
        description: r.description || '',
        severity: r.severity,
        priorityScore: Number(r.priority_score),
        status: r.status,
        linkedIndicator: r.linked_indicator || '',
        linkedThreatId: r.linked_threat_id || '',
        source: r.source || 'Manual Investigation',
        assignedTo: r.assigned_to || 'unassigned',
        mitreTechniques: asJsonArray(r.mitre_techniques),
        recommendedActions: asJsonArray(r.recommended_actions),
        pendingContainmentAction: r.pending_containment_action || {},
        notes: notes.map((n) => ({
            _id: n.id,
            id: n.id,
            author: n.author,
            content: n.content,
            createdAt: n.created_at,
        })),
        timeline: timeline.map((t) => ({
            _id: t.id,
            id: t.id,
            eventType: t.event_type,
            message: t.message,
            actor: t.actor,
            createdAt: t.created_at,
        })),
        createdBy: r.created_by || 'system',
        createdAt: r.created_at,
        updatedAt: r.updated_at,
    };
}

const users = {
    async findByEmail(email) {
        const normalized = String(email || '').trim().toLowerCase();
        const res = await db.query('SELECT * FROM users WHERE email = $1 LIMIT 1', [normalized]);
        return mapUserRow(res.rows[0], true);
    },

    async findByIdSafe(id) {
        if (!isValidId(id)) return null;
        const trimmed = id.trim();
        const res = isUuid(trimmed)
            ? await db.query('SELECT id, name, email, role, created_at FROM users WHERE id = $1 LIMIT 1', [trimmed])
            : await db.query('SELECT id, name, email, role, created_at FROM users WHERE legacy_mongo_id = $1 LIMIT 1', [trimmed]);
        return mapUserRow(res.rows[0], false);
    },

    async create({ name = '', email, password, role = 'user' }) {
        const normalized = String(email || '').trim().toLowerCase();
        const salt = await bcrypt.genSalt(10);
        const hashedPassword = await bcrypt.hash(password, salt);
        const id = newUuid();
        const res = await db.query(
            `INSERT INTO users (id, name, email, password_hash, role)
             VALUES ($1, $2, $3, $4, $5)
             RETURNING id, name, email, password_hash, role, created_at`,
            [id, String(name || '').trim(), normalized, hashedPassword, role]
        );
        return mapUserRow(res.rows[0], true);
    },

    async verifyPassword(user, enteredPassword) {
        if (!user || !user.password) return false;
        return bcrypt.compare(enteredPassword, user.password);
    },

    async ensureAdmin({ email, password, name = 'Administrator' }) {
        const normalized = String(email || '').trim().toLowerCase();
        const existing = await this.findByEmail(normalized);
        if (!existing) {
            return this.create({ name, email: normalized, password, role: 'admin' });
        }
        if (existing.role !== 'admin') {
            const res = await db.query(
                `UPDATE users SET role = 'admin' WHERE id = $1
                 RETURNING id, name, email, password_hash, role, created_at`,
                [existing.id]
            );
            return mapUserRow(res.rows[0], true);
        }
        return existing;
    },
};

const threats = {
    async findAll(filters = {}) {
        const { origin, severity, search, limit } = filters || {};
        const parsedLimit = Number.isFinite(Number(limit)) && Number(limit) > 0
            ? Math.min(Number(limit), 500)
            : 0;

        const clauses = [];
        const params = [];

        if (origin) {
            params.push(String(origin));
            clauses.push(`data_origin = $${params.length}`);
        }
        if (severity) {
            params.push(String(severity));
            clauses.push(`severity = $${params.length}`);
        }
        if (search) {
            params.push(`%${String(search).trim()}%`);
            const idx = params.length;
            clauses.push(
                `(type ILIKE $${idx} OR source_ip ILIKE $${idx} OR indicator ILIKE $${idx} OR country ILIKE $${idx} OR source ILIKE $${idx} OR malware_family ILIKE $${idx})`
            );
        }

        const whereSql = clauses.length ? `WHERE ${clauses.join(' AND ')}` : '';
        let limitSql = '';
        if (parsedLimit > 0) {
            params.push(parsedLimit);
            limitSql = `LIMIT $${params.length}`;
        }
        const res = await db.query(
            `SELECT * FROM threats ${whereSql} ORDER BY timestamp DESC ${limitSql}`,
            params
        );
        return res.rows.map(mapThreatRow);
    },

    async findHighRisk() {
        const res = await db.query(
            `SELECT * FROM threats WHERE severity = 'high' ORDER BY timestamp DESC`
        );
        return res.rows.map(mapThreatRow);
    },

    async findActive() {
        const res = await db.query(
            `SELECT * FROM threats WHERE status <> 'resolved' ORDER BY timestamp DESC`
        );
        return res.rows.map(mapThreatRow);
    },

    async countByIp(sourceIp) {
        const res = await db.query(
            'SELECT COUNT(*)::int AS cnt FROM threats WHERE source_ip = $1',
            [String(sourceIp || '').trim()]
        );
        return Number(res.rows[0]?.cnt || 0);
    },

    async create(payload) {
        const id = newUuid();
        const now = toIsoDate(payload.timestamp, true);
        const res = await db.query(
            `INSERT INTO threats (
                id, type, severity, source_ip, indicator, indicator_type,
                lat, lon, country, status, source, data_origin, confidence,
                malware_family, tags, dedupe_key, first_seen, last_seen, user_id, timestamp
             ) VALUES (
                $1, $2, $3, $4, $5, $6,
                $7, $8, $9, $10, $11, $12, $13,
                $14, $15::jsonb, $16, $17, $18, $19, $20
             ) RETURNING *`,
            [
                id,
                payload.type,
                payload.severity,
                payload.source_ip,
                payload.indicator || '',
                payload.indicatorType || 'ip',
                Number(payload.lat) || 0,
                Number(payload.lon) || 0,
                payload.country || 'Unknown',
                payload.status || 'active',
                payload.source || 'Manual Entry',
                payload.dataOrigin || 'manual',
                Number(payload.confidence ?? 75),
                payload.malwareFamily || '',
                JSON.stringify(Array.isArray(payload.tags) ? payload.tags : []),
                payload.dedupeKey || null,
                toIsoDate(payload.firstSeen, false),
                toIsoDate(payload.lastSeen, false),
                toNullableUuid(payload.userId),
                now,
            ]
        );
        return mapThreatRow(res.rows[0]);
    },

    async upsertBatchByDedupeKey(items = []) {
        if (!items.length) return { inserted: 0, deduplicated: 0 };

        return db.withTransaction(async (client) => {
            const keys = items.map((i) => i.dedupeKey).filter(Boolean);
            const placeholders = keys.map((_, idx) => `$${idx + 1}`).join(', ');
            const existingRes = keys.length
                ? await client.query(`SELECT dedupe_key FROM threats WHERE dedupe_key IN (${placeholders})`, keys)
                : { rows: [] };
            const existingSet = new Set(existingRes.rows.map((r) => r.dedupe_key));

            let inserted = 0;
            let deduplicated = 0;

            for (const item of items) {
                if (item.dedupeKey && existingSet.has(item.dedupeKey)) {
                    deduplicated += 1;
                    continue;
                }
                if (item.dedupeKey) existingSet.add(item.dedupeKey);

                const id = newUuid();
                const params = [
                    id,
                    item.type,
                    item.severity,
                    item.source_ip,
                    item.indicator || '',
                    item.indicatorType || 'ip',
                    Number(item.lat) || 0,
                    Number(item.lon) || 0,
                    item.country || 'Unknown',
                    item.status || 'active',
                    item.source || 'OSINT Feed',
                    item.dataOrigin || 'live',
                    Number(item.confidence ?? 75),
                    item.malwareFamily || '',
                    JSON.stringify(Array.isArray(item.tags) ? item.tags : []),
                    item.dedupeKey || null,
                    toIsoDate(item.firstSeen, false),
                    toIsoDate(item.lastSeen, false),
                    toNullableUuid(item.userId),
                    toIsoDate(item.timestamp, true),
                ];

                const res = await client.query(
                    `INSERT INTO threats (
                        id, type, severity, source_ip, indicator, indicator_type,
                        lat, lon, country, status, source, data_origin, confidence,
                        malware_family, tags, dedupe_key, first_seen, last_seen, user_id, timestamp
                     ) VALUES (
                        $1, $2, $3, $4, $5, $6,
                        $7, $8, $9, $10, $11, $12, $13,
                        $14, $15::jsonb, $16, $17, $18, $19, $20
                     )
                     ON CONFLICT (dedupe_key) DO NOTHING
                     RETURNING id`,
                    params
                );

                if (res.rows.length > 0) {
                    inserted += 1;
                } else {
                    deduplicated += 1;
                }
            }

            return { inserted, deduplicated };
        });
    },

    async resolveById(id) {
        if (!isValidId(id)) return { invalidId: true };
        const trimmed = id.trim();
        const whereSql = isUuid(trimmed) ? 'id = $1' : 'legacy_mongo_id = $1';
        const res = await db.query(
            `UPDATE threats SET status = 'resolved' WHERE ${whereSql} RETURNING *`,
            [trimmed]
        );
        if (!res.rows.length) return { notFound: true };
        return { data: mapThreatRow(res.rows[0]) };
    },

    async deleteById(id) {
        if (!isValidId(id)) return { invalidId: true };
        const trimmed = id.trim();
        const whereSql = isUuid(trimmed) ? 'id = $1' : 'legacy_mongo_id = $1';
        const res = await db.query(`DELETE FROM threats WHERE ${whereSql} RETURNING *`, [trimmed]);
        if (!res.rows.length) return { notFound: true };
        return { data: mapThreatRow(res.rows[0]) };
    },

    async resolveActiveByIp(ip) {
        await db.query(
            `UPDATE threats SET status = 'resolved' WHERE source_ip = $1 AND status = 'active'`,
            [String(ip || '').trim()]
        );
    },
};

const vulnerabilities = {
    async findAll() {
        const res = await db.query('SELECT * FROM vulnerabilities ORDER BY created_at DESC');
        return res.rows.map(mapVulnerabilityRow);
    },

    async create(payload) {
        const id = newUuid();
        const res = await db.query(
            `INSERT INTO vulnerabilities (
                id, system_name, weakness_type, risk_level, score, description, status, reported_by
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
             RETURNING *`,
            [
                id,
                payload.system_name,
                payload.weakness_type,
                payload.risk_level,
                Number(payload.score ?? 7.5),
                payload.description || '',
                payload.status || 'pending',
                toNullableUuid(payload.reportedBy),
            ]
        );
        return mapVulnerabilityRow(res.rows[0]);
    },

    async resolveById(id) {
        if (!isValidId(id)) return { invalidId: true };
        const trimmed = id.trim();
        const whereSql = isUuid(trimmed) ? 'id = $1' : 'legacy_mongo_id = $1';
        const res = await db.query(
            `UPDATE vulnerabilities SET status = 'mitigated' WHERE ${whereSql} RETURNING *`,
            [trimmed]
        );
        if (!res.rows.length) return { notFound: true };
        return { data: mapVulnerabilityRow(res.rows[0]) };
    },
};

const cves = {
    async upsertBatch(items = []) {
        if (!items.length) return { inserted: 0, updated: 0 };

        return db.withTransaction(async (client) => {
            const cveIds = items.map((i) => i.cveId).filter(Boolean);
            const placeholders = cveIds.map((_, idx) => `$${idx + 1}`).join(', ');
            const existingRes = cveIds.length
                ? await client.query(`SELECT cve_id FROM cve_records WHERE cve_id IN (${placeholders})`, cveIds)
                : { rows: [] };
            const existingSet = new Set(existingRes.rows.map((r) => r.cve_id));

            let inserted = 0;
            let updated = 0;

            for (const item of items) {
                const isExisting = existingSet.has(item.cveId);
                await client.query(
                    `INSERT INTO cve_records (
                        id, cve_id, title, description, cvss_score, severity,
                        published_at, last_modified_at, is_kev, kev_vendor, kev_product,
                        kev_due_date, required_action, ransomware_use, source, data_origin,
                        cve_references, updated_at
                     ) VALUES (
                        $1, $2, $3, $4, $5, $6,
                        $7, $8, $9, $10, $11,
                        $12, $13, $14, $15, $16,
                        $17::jsonb, NOW()
                     )
                     ON CONFLICT (cve_id) DO UPDATE SET
                        title = EXCLUDED.title,
                        description = EXCLUDED.description,
                        cvss_score = COALESCE(EXCLUDED.cvss_score, cve_records.cvss_score),
                        severity = CASE WHEN EXCLUDED.severity = 'unknown' THEN cve_records.severity ELSE EXCLUDED.severity END,
                        published_at = COALESCE(EXCLUDED.published_at, cve_records.published_at),
                        last_modified_at = COALESCE(EXCLUDED.last_modified_at, cve_records.last_modified_at),
                        is_kev = (cve_records.is_kev OR EXCLUDED.is_kev),
                        kev_vendor = CASE WHEN EXCLUDED.kev_vendor <> '' THEN EXCLUDED.kev_vendor ELSE cve_records.kev_vendor END,
                        kev_product = CASE WHEN EXCLUDED.kev_product <> '' THEN EXCLUDED.kev_product ELSE cve_records.kev_product END,
                        kev_due_date = CASE WHEN EXCLUDED.kev_due_date <> '' THEN EXCLUDED.kev_due_date ELSE cve_records.kev_due_date END,
                        required_action = CASE WHEN EXCLUDED.required_action <> '' THEN EXCLUDED.required_action ELSE cve_records.required_action END,
                        ransomware_use = CASE WHEN EXCLUDED.ransomware_use <> 'Unknown' THEN EXCLUDED.ransomware_use ELSE cve_records.ransomware_use END,
                        source = EXCLUDED.source,
                        data_origin = EXCLUDED.data_origin,
                        cve_references = EXCLUDED.cve_references,
                        updated_at = NOW()`,
                    [
                        newUuid(),
                        item.cveId,
                        item.title || '',
                        item.description || '',
                        item.cvssScore ?? null,
                        item.severity || 'unknown',
                        toIsoDate(item.publishedAt, false),
                        toIsoDate(item.lastModifiedAt, false),
                        Boolean(item.isKev),
                        item.kevVendor || '',
                        item.kevProduct || '',
                        item.kevDueDate || '',
                        item.requiredAction || '',
                        item.ransomwareUse || 'Unknown',
                        item.source || 'NVD',
                        item.dataOrigin || 'live',
                        JSON.stringify(Array.isArray(item.references) ? item.references : []),
                    ]
                );

                if (isExisting) {
                    updated += 1;
                } else {
                    existingSet.add(item.cveId);
                    inserted += 1;
                }
            }

            return { inserted, updated };
        });
    },

    async findFiltered({ kevOnly, severity, q, limit = 100 } = {}) {
        const parsedLimit = Math.min(Math.max(Number(limit) || 100, 1), 300);
        const clauses = [];
        const params = [];

        if (kevOnly === true || kevOnly === 'true') {
            clauses.push('is_kev = TRUE');
        }
        if (severity) {
            params.push(String(severity).toLowerCase());
            clauses.push(`severity = $${params.length}`);
        }
        if (q) {
            params.push(`%${String(q).trim()}%`);
            const idx = params.length;
            clauses.push(
                `(cve_id ILIKE $${idx} OR title ILIKE $${idx} OR description ILIKE $${idx} OR kev_vendor ILIKE $${idx} OR kev_product ILIKE $${idx})`
            );
        }

        const whereSql = clauses.length ? `WHERE ${clauses.join(' AND ')}` : '';
        params.push(parsedLimit);
        const res = await db.query(
            `SELECT * FROM cve_records ${whereSql}
             ORDER BY is_kev DESC, last_modified_at DESC NULLS LAST, updated_at DESC
             LIMIT $${params.length}`,
            params
        );
        return res.rows.map(mapCveRow);
    },
};

const feeds = {
    async upsertStatus(statusDoc) {
        const res = await db.query(
            `INSERT INTO feed_statuses (
                id, feed_id, name, provider, category, requires_key, configured, status,
                last_attempt_at, last_success_at, last_error, items_fetched,
                items_inserted, items_deduplicated, refresh_interval_minutes
             ) VALUES (
                $1, $2, $3, $4, $5, $6, $7, $8,
                $9, $10, $11, $12,
                $13, $14, $15
             )
             ON CONFLICT (feed_id) DO UPDATE SET
                name = EXCLUDED.name,
                provider = EXCLUDED.provider,
                category = EXCLUDED.category,
                requires_key = EXCLUDED.requires_key,
                configured = EXCLUDED.configured,
                status = EXCLUDED.status,
                last_attempt_at = EXCLUDED.last_attempt_at,
                last_success_at = COALESCE(EXCLUDED.last_success_at, feed_statuses.last_success_at),
                last_error = EXCLUDED.last_error,
                items_fetched = EXCLUDED.items_fetched,
                items_inserted = EXCLUDED.items_inserted,
                items_deduplicated = EXCLUDED.items_deduplicated,
                refresh_interval_minutes = EXCLUDED.refresh_interval_minutes
             RETURNING *`,
            [
                newUuid(),
                statusDoc.feedId,
                statusDoc.name,
                statusDoc.provider,
                statusDoc.category || 'ioc',
                Boolean(statusDoc.requiresKey),
                statusDoc.configured !== undefined ? Boolean(statusDoc.configured) : true,
                statusDoc.status || 'idle',
                toIsoDate(statusDoc.lastAttemptAt, false),
                toIsoDate(statusDoc.lastSuccessAt, false),
                statusDoc.lastError || '',
                Number(statusDoc.itemsFetched || 0),
                Number(statusDoc.itemsInserted || 0),
                Number(statusDoc.itemsDeduplicated || 0),
                Number(statusDoc.refreshIntervalMinutes || 30),
            ]
        );
        return mapFeedRow(res.rows[0]);
    },

    async getAllStatuses() {
        const res = await db.query('SELECT * FROM feed_statuses ORDER BY feed_id ASC');
        return res.rows.map(mapFeedRow);
    },
};

const logs = {
    async findRecent(limit = 100) {
        const parsedLimit = Math.min(Math.max(Number(limit) || 100, 1), 500);
        const res = await db.query(
            'SELECT * FROM activity_logs ORDER BY time DESC LIMIT $1',
            [parsedLimit]
        );
        return res.rows.map(mapLogRow);
    },

    async create({ activity, status = 'SUCCESS', actor = 'system', level = 'info', userId }) {
        const id = newUuid();
        const res = await db.query(
            `INSERT INTO activity_logs (id, activity, status, actor, level, user_id)
             VALUES ($1, $2, $3, $4, $5, $6)
             RETURNING *`,
            [id, activity, status, actor || 'system', level || 'info', toNullableUuid(userId)]
        );
        return mapLogRow(res.rows[0]);
    },
};

const predictions = {
    async create(payload) {
        const id = newUuid();
        const res = await db.query(
            `INSERT INTO predictions (
                id, target_type, target_value, cve_id, prediction_category,
                probability, risk_level, model_name, model_version,
                top_contributing_features, threat_family, anomaly,
                explanation, recommended_action, predicted_at, requested_by, user_id
             ) VALUES (
                $1, $2, $3, $4, $5,
                $6, $7, $8, $9,
                $10::jsonb, $11::jsonb, $12::jsonb,
                $13, $14, $15, $16, $17
             ) RETURNING *`,
            [
                id,
                payload.targetType,
                payload.targetValue,
                payload.cveId || null,
                payload.predictionCategory,
                Number(payload.probability),
                payload.riskLevel,
                payload.modelName,
                payload.modelVersion,
                JSON.stringify(payload.topContributingFeatures || []),
                payload.threatFamily ? JSON.stringify(payload.threatFamily) : null,
                payload.anomaly ? JSON.stringify(payload.anomaly) : null,
                payload.explanation,
                payload.recommendedAction,
                toIsoDate(payload.predictedAt, true),
                payload.requestedBy || 'system',
                toNullableUuid(payload.userId),
            ]
        );
        return mapPredictionRow(res.rows[0]);
    },

    async findRecent(limit = 50) {
        const parsedLimit = Math.min(Math.max(Number(limit) || 50, 1), 200);
        const res = await db.query(
            'SELECT * FROM predictions ORDER BY predicted_at DESC, created_at DESC LIMIT $1',
            [parsedLimit]
        );
        return res.rows.map(mapPredictionRow);
    },
};

async function hydrateIncident(client, incidentRow) {
    if (!incidentRow) return null;
    const [notesRes, timelineRes] = await Promise.all([
        client.query('SELECT * FROM incident_notes WHERE incident_id = $1 ORDER BY created_at ASC', [incidentRow.id]),
        client.query('SELECT * FROM incident_timeline WHERE incident_id = $1 ORDER BY created_at ASC', [incidentRow.id]),
    ]);
    return mapIncidentRow(incidentRow, notesRes.rows, timelineRes.rows);
}

const incidents = {
    async findAll({ status, severity, q } = {}) {
        const sevRank = { critical: 4, high: 3, medium: 2, low: 1 };
        const closedSet = new Set(['resolved', 'closed']);

        const clauses = [];
        const params = [];
        if (status) {
            params.push(String(status).toLowerCase());
            clauses.push(`status = $${params.length}`);
        }
        if (severity) {
            params.push(String(severity).toLowerCase());
            clauses.push(`severity = $${params.length}`);
        }
        if (q) {
            params.push(`%${String(q).trim()}%`);
            const idx = params.length;
            clauses.push(
                `(case_number ILIKE $${idx} OR title ILIKE $${idx} OR linked_indicator ILIKE $${idx} OR description ILIKE $${idx})`
            );
        }

        const whereSql = clauses.length ? `WHERE ${clauses.join(' AND ')}` : '';
        const incRes = await db.query(`SELECT * FROM incidents ${whereSql} LIMIT 200`, params);
        const rows = incRes.rows;
        if (!rows.length) return [];

        const ids = rows.map((r) => r.id);
        const idPlaceholders = ids.map((_, idx) => `$${idx + 1}`).join(', ');
        const [notesRes, timelineRes] = await Promise.all([
            db.query(`SELECT * FROM incident_notes WHERE incident_id IN (${idPlaceholders}) ORDER BY created_at ASC`, ids),
            db.query(`SELECT * FROM incident_timeline WHERE incident_id IN (${idPlaceholders}) ORDER BY created_at ASC`, ids),
        ]);

        const notesByInc = new Map();
        for (const n of notesRes.rows) {
            if (!notesByInc.has(n.incident_id)) notesByInc.set(n.incident_id, []);
            notesByInc.get(n.incident_id).push(n);
        }
        const timelineByInc = new Map();
        for (const t of timelineRes.rows) {
            if (!timelineByInc.has(t.incident_id)) timelineByInc.set(t.incident_id, []);
            timelineByInc.get(t.incident_id).push(t);
        }

        const hydrated = rows.map((r) =>
            mapIncidentRow(r, notesByInc.get(r.id) || [], timelineByInc.get(r.id) || [])
        );

        return hydrated.sort((a, b) => {
            const aClosed = closedSet.has(a.status) ? 1 : 0;
            const bClosed = closedSet.has(b.status) ? 1 : 0;
            if (aClosed !== bClosed) return aClosed - bClosed;
            const sDiff = (sevRank[b.severity] || 0) - (sevRank[a.severity] || 0);
            if (sDiff !== 0) return sDiff;
            return new Date(b.updatedAt || b.createdAt || 0) - new Date(a.updatedAt || a.createdAt || 0);
        });
    },

    async create(payload) {
        return db.withTransaction(async (client) => {
            const id = newUuid();
            const incRes = await client.query(
                `INSERT INTO incidents (
                    id, case_number, title, description, severity, priority_score, status,
                    linked_indicator, linked_threat_id, source, assigned_to,
                    mitre_techniques, recommended_actions, pending_containment_action, created_by
                 ) VALUES (
                    $1, $2, $3, $4, $5, $6, $7,
                    $8, $9, $10, $11,
                    $12::jsonb, $13::jsonb, $14::jsonb, $15
                 ) RETURNING *`,
                [
                    id,
                    payload.caseNumber,
                    payload.title,
                    payload.description || '',
                    payload.severity || 'medium',
                    Number(payload.priorityScore ?? 50),
                    payload.status || 'open',
                    payload.linkedIndicator || '',
                    payload.linkedThreatId || '',
                    payload.source || 'Manual Investigation',
                    payload.assignedTo || 'unassigned',
                    JSON.stringify(payload.mitreTechniques || []),
                    JSON.stringify(payload.recommendedActions || []),
                    JSON.stringify(payload.pendingContainmentAction || {}),
                    payload.createdBy || 'system',
                ]
            );

            for (const ev of payload.timeline || []) {
                await client.query(
                    `INSERT INTO incident_timeline (id, incident_id, event_type, message, actor, created_at)
                     VALUES ($1, $2, $3, $4, $5, $6)`,
                    [newUuid(), id, ev.eventType || 'created', ev.message, ev.actor || 'system', toIsoDate(ev.createdAt, true)]
                );
            }

            return hydrateIncident(client, incRes.rows[0]);
        });
    },

    async addNote(id, { author, content }) {
        if (!isValidId(id)) return { invalidId: true };
        const trimmed = id.trim();
        const whereSql = isUuid(trimmed) ? 'id = $1' : 'legacy_mongo_id = $1';

        return db.withTransaction(async (client) => {
            const incRes = await client.query(`SELECT * FROM incidents WHERE ${whereSql} LIMIT 1`, [trimmed]);
            if (!incRes.rows.length) return { notFound: true };
            const inc = incRes.rows[0];

            await client.query(
                `INSERT INTO incident_notes (id, incident_id, author, content) VALUES ($1, $2, $3, $4)`,
                [newUuid(), inc.id, author, content]
            );
            await client.query(
                `INSERT INTO incident_timeline (id, incident_id, event_type, message, actor) VALUES ($1, $2, $3, $4, $5)`,
                [
                    newUuid(),
                    inc.id,
                    'note_added',
                    `Analyst note added: "${content.slice(0, 120)}${content.length > 120 ? '...' : ''}"`,
                    author,
                ]
            );
            const updatedRes = await client.query(
                `UPDATE incidents SET updated_at = NOW() WHERE id = $1 RETURNING *`,
                [inc.id]
            );
            return { data: await hydrateIncident(client, updatedRes.rows[0]) };
        });
    },

    async updateStatus(id, { status, actor }) {
        if (!isValidId(id)) return { invalidId: true };
        const trimmed = id.trim();
        const whereSql = isUuid(trimmed) ? 'id = $1' : 'legacy_mongo_id = $1';

        return db.withTransaction(async (client) => {
            const incRes = await client.query(
                `UPDATE incidents SET status = $2, updated_at = NOW() WHERE ${whereSql} RETURNING *`,
                [trimmed, status]
            );
            if (!incRes.rows.length) return { notFound: true };
            const inc = incRes.rows[0];

            await client.query(
                `INSERT INTO incident_timeline (id, incident_id, event_type, message, actor) VALUES ($1, $2, $3, $4, $5)`,
                [newUuid(), inc.id, 'status_change', `Status transitioned to "${status}".`, actor]
            );
            return { data: await hydrateIncident(client, inc) };
        });
    },

    async approveAction(id, { actor }) {
        if (!isValidId(id)) return { invalidId: true };
        const trimmed = id.trim();
        const whereSql = isUuid(trimmed) ? 'id = $1' : 'legacy_mongo_id = $1';

        return db.withTransaction(async (client) => {
            const findRes = await client.query(`SELECT * FROM incidents WHERE ${whereSql} LIMIT 1`, [trimmed]);
            if (!findRes.rows.length) return { notFound: true };
            const inc = findRes.rows[0];

            const nextPending = {
                ...(inc.pending_containment_action || {}),
                requiresAdminApproval: true,
                executed: true,
                approvedBy: actor,
                approvedAt: new Date().toISOString(),
            };

            const updatedRes = await client.query(
                `UPDATE incidents
                 SET status = 'contained', pending_containment_action = $2::jsonb, updated_at = NOW()
                 WHERE id = $1
                 RETURNING *`,
                [inc.id, JSON.stringify(nextPending)]
            );

            await client.query(
                `INSERT INTO incident_timeline (id, incident_id, event_type, message, actor) VALUES ($1, $2, $3, $4, $5)`,
                [
                    newUuid(),
                    inc.id,
                    'action_approved',
                    `Administrator (${actor}) approved simulated containment action; case marked contained.`,
                    actor,
                ]
            );
            return { data: await hydrateIncident(client, updatedRes.rows[0]) };
        });
    },
};

module.exports = {
    isDatabaseConnected,
    isMongoConnected: isDatabaseConnected,
    users,
    threats,
    vulnerabilities,
    cves,
    feeds,
    logs,
    predictions,
    incidents,
};
