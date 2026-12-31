const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const bcrypt = require('bcryptjs');
const mongoose = require('mongoose');

const User = require('../models/User');
const Threat = require('../models/Threat');
const Vulnerability = require('../models/Vulnerability');
const Log = require('../models/Log');
const FeedStatus = require('../models/FeedStatus');
const CveRecord = require('../models/CveRecord');
const Prediction = require('../models/Prediction');
const Incident = require('../models/Incident');

const STORE_FILE = path.join(__dirname, '..', 'data', 'fallback-store.json');

const SEED_THREATS = [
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
    },
];

function generateId() {
    return crypto.randomBytes(12).toString('hex');
}

function isValidId(id) {
    return typeof id === 'string' && /^[0-9a-fA-F]{24}$/.test(id);
}

function isMongoConnected() {
    return mongoose.connection.readyState === 1;
}

function createInitialMemoryStore() {
    const now = Date.now();
    return {
        users: [],
        threats: SEED_THREATS.map((t, idx) => ({
            _id: generateId(),
            ...t,
            timestamp: new Date(now - idx * 3600 * 1000).toISOString(),
        })),
        vulnerabilities: [
            {
                _id: generateId(),
                system_name: 'Auth Gateway API',
                weakness_type: 'Outdated SSL',
                risk_level: 'medium',
                score: 6.1,
                description: 'Sample baseline finding loaded in standalone mode.',
                status: 'pending',
                createdAt: new Date(now).toISOString(),
            },
        ],
        logs: [
            {
                _id: generateId(),
                activity: 'CyberShield API initialized in standalone mode',
                status: 'ONLINE',
                actor: 'system',
                level: 'info',
                time: new Date(now).toISOString(),
            },
        ],
        feedStatuses: [],
        cves: [],
        predictions: [],
        incidents: [],
    };
}

let memoryStore = null;

function ensureStoreShape(parsed) {
    return {
        users: Array.isArray(parsed.users) ? parsed.users : [],
        threats: Array.isArray(parsed.threats) ? parsed.threats : [],
        vulnerabilities: Array.isArray(parsed.vulnerabilities) ? parsed.vulnerabilities : [],
        logs: Array.isArray(parsed.logs) ? parsed.logs : [],
        feedStatuses: Array.isArray(parsed.feedStatuses) ? parsed.feedStatuses : [],
        cves: Array.isArray(parsed.cves) ? parsed.cves : [],
        predictions: Array.isArray(parsed.predictions) ? parsed.predictions : [],
        incidents: Array.isArray(parsed.incidents) ? parsed.incidents : [],
    };
}

function getMemoryStore() {
    if (memoryStore) return memoryStore;
    try {
        if (fs.existsSync(STORE_FILE)) {
            const parsed = JSON.parse(fs.readFileSync(STORE_FILE, 'utf8'));
            if (parsed && typeof parsed === 'object') {
                memoryStore = ensureStoreShape(parsed);
                return memoryStore;
            }
        }
    } catch (err) {
        console.warn('[STORE] Could not read fallback store file, initializing fresh store:', err.message);
    }
    memoryStore = createInitialMemoryStore();
    persistMemoryStore();
    return memoryStore;
}

function persistMemoryStore() {
    try {
        fs.mkdirSync(path.dirname(STORE_FILE), { recursive: true });
        fs.writeFileSync(STORE_FILE, JSON.stringify(memoryStore, null, 2), 'utf8');
    } catch (err) {
        console.warn('[STORE] Unable to persist fallback store to disk:', err.message);
    }
}

const users = {
    async findByEmail(email) {
        if (isMongoConnected()) {
            return User.findOne({ email });
        }
        return getMemoryStore().users.find((u) => u.email === email) || null;
    },

    async findByIdSafe(id) {
        if (isMongoConnected()) {
            if (!mongoose.Types.ObjectId.isValid(id)) return null;
            return User.findById(id).select('-password');
        }
        const user = getMemoryStore().users.find((u) => u._id === id);
        if (!user) return null;
        const { password: _pw, ...safe } = user;
        return safe;
    },

    async create({ name, email, password, role = 'user' }) {
        if (isMongoConnected()) {
            return User.create({ name, email, password, role });
        }
        const store = getMemoryStore();
        const salt = await bcrypt.genSalt(10);
        const hashedPassword = await bcrypt.hash(password, salt);
        const user = {
            _id: generateId(),
            name,
            email,
            password: hashedPassword,
            role,
            createdAt: new Date().toISOString(),
        };
        store.users.push(user);
        persistMemoryStore();
        return user;
    },

    async verifyPassword(user, enteredPassword) {
        if (typeof user.matchPassword === 'function') {
            return user.matchPassword(enteredPassword);
        }
        return bcrypt.compare(enteredPassword, user.password);
    },

    async ensureAdmin({ email, password, name = 'Administrator' }) {
        const normalized = email.trim().toLowerCase();
        if (isMongoConnected()) {
            let user = await User.findOne({ email: normalized });
            if (!user) {
                user = await User.create({ name, email: normalized, password, role: 'admin' });
            } else if (user.role !== 'admin') {
                user.role = 'admin';
                await user.save();
            }
            return user;
        }

        const store = getMemoryStore();
        let user = store.users.find((u) => u.email === normalized);
        if (!user) {
            const salt = await bcrypt.genSalt(10);
            const hashedPassword = await bcrypt.hash(password, salt);
            user = {
                _id: generateId(),
                name,
                email: normalized,
                password: hashedPassword,
                role: 'admin',
                createdAt: new Date().toISOString(),
            };
            store.users.push(user);
            persistMemoryStore();
        } else if (user.role !== 'admin') {
            user.role = 'admin';
            persistMemoryStore();
        }
        return user;
    },
};

const threats = {
    async findAll(filters = {}) {
        const { origin, severity, search, limit } = filters;
        const parsedLimit = Number.isFinite(Number(limit)) && Number(limit) > 0
            ? Math.min(Number(limit), 500)
            : 0;

        if (isMongoConnected()) {
            const query = {};
            if (origin) query.dataOrigin = origin;
            if (severity) query.severity = severity;
            if (search) {
                const escaped = String(search).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
                const regex = new RegExp(escaped, 'i');
                query.$or = [
                    { type: regex },
                    { source_ip: regex },
                    { indicator: regex },
                    { country: regex },
                    { source: regex },
                    { malwareFamily: regex },
                ];
            }
            let q = Threat.find(query).sort({ timestamp: -1 });
            if (parsedLimit > 0) q = q.limit(parsedLimit);
            return q;
        }

        let list = [...getMemoryStore().threats];
        if (origin) list = list.filter((t) => (t.dataOrigin || 'manual') === origin);
        if (severity) list = list.filter((t) => t.severity === severity);
        if (search) {
            const needle = String(search).toLowerCase();
            list = list.filter(
                (t) =>
                    (t.type || '').toLowerCase().includes(needle) ||
                    (t.source_ip || '').toLowerCase().includes(needle) ||
                    (t.indicator || '').toLowerCase().includes(needle) ||
                    (t.country || '').toLowerCase().includes(needle) ||
                    (t.source || '').toLowerCase().includes(needle) ||
                    (t.malwareFamily || '').toLowerCase().includes(needle)
            );
        }
        list.sort((a, b) => new Date(b.timestamp) - new Date(a.timestamp));
        return parsedLimit > 0 ? list.slice(0, parsedLimit) : list;
    },

    async findHighRisk() {
        if (isMongoConnected()) {
            return Threat.find({ severity: 'high' }).sort({ timestamp: -1 });
        }
        return [...getMemoryStore().threats]
            .filter((t) => t.severity === 'high')
            .sort((a, b) => new Date(b.timestamp) - new Date(a.timestamp));
    },

    async findActive() {
        if (isMongoConnected()) {
            return Threat.find({ status: { $ne: 'resolved' } });
        }
        return getMemoryStore().threats.filter((t) => t.status !== 'resolved');
    },

    async countByIp(source_ip) {
        if (isMongoConnected()) {
            return Threat.countDocuments({ source_ip });
        }
        return getMemoryStore().threats.filter((t) => t.source_ip === source_ip).length;
    },

    async create(payload) {
        if (isMongoConnected()) {
            return Threat.create(payload);
        }
        const store = getMemoryStore();
        const doc = {
            _id: generateId(),
            ...payload,
            status: payload.status || 'active',
            dataOrigin: payload.dataOrigin || 'manual',
            source: payload.source || 'Manual Entry',
            timestamp: payload.timestamp || new Date().toISOString(),
        };
        store.threats.unshift(doc);
        persistMemoryStore();
        return doc;
    },

    async upsertBatchByDedupeKey(items = []) {
        if (!items.length) return { inserted: 0, deduplicated: 0 };

        if (isMongoConnected()) {
            const keys = items.map((i) => i.dedupeKey).filter(Boolean);
            const existing = await Threat.find({ dedupeKey: { $in: keys } }).select('dedupeKey');
            const existingSet = new Set(existing.map((e) => e.dedupeKey));

            const toInsert = [];
            let deduplicated = 0;
            for (const item of items) {
                if (item.dedupeKey && existingSet.has(item.dedupeKey)) {
                    deduplicated += 1;
                } else {
                    if (item.dedupeKey) existingSet.add(item.dedupeKey);
                    toInsert.push(item);
                }
            }
            if (toInsert.length > 0) {
                await Threat.insertMany(toInsert, { ordered: false });
            }
            return { inserted: toInsert.length, deduplicated };
        }

        const store = getMemoryStore();
        const existingSet = new Set(store.threats.map((t) => t.dedupeKey).filter(Boolean));
        let inserted = 0;
        let deduplicated = 0;

        for (const item of items) {
            if (item.dedupeKey && existingSet.has(item.dedupeKey)) {
                deduplicated += 1;
                continue;
            }
            if (item.dedupeKey) existingSet.add(item.dedupeKey);
            store.threats.unshift({
                _id: generateId(),
                ...item,
                status: item.status || 'active',
                timestamp: item.timestamp ? new Date(item.timestamp).toISOString() : new Date().toISOString(),
            });
            inserted += 1;
        }

        if (store.threats.length > 1000) {
            store.threats.length = 1000;
        }
        if (inserted > 0) persistMemoryStore();
        return { inserted, deduplicated };
    },

    async resolveById(id) {
        if (!isValidId(id)) return { invalidId: true };
        if (isMongoConnected()) {
            const threat = await Threat.findById(id);
            if (!threat) return { notFound: true };
            threat.status = 'resolved';
            await threat.save();
            return { data: threat };
        }
        const store = getMemoryStore();
        const threat = store.threats.find((t) => t._id === id);
        if (!threat) return { notFound: true };
        threat.status = 'resolved';
        persistMemoryStore();
        return { data: threat };
    },

    async deleteById(id) {
        if (!isValidId(id)) return { invalidId: true };
        if (isMongoConnected()) {
            const threat = await Threat.findById(id);
            if (!threat) return { notFound: true };
            await threat.deleteOne();
            return { data: threat };
        }
        const store = getMemoryStore();
        const idx = store.threats.findIndex((t) => t._id === id);
        if (idx === -1) return { notFound: true };
        const [removed] = store.threats.splice(idx, 1);
        persistMemoryStore();
        return { data: removed };
    },

    async resolveActiveByIp(ip) {
        if (isMongoConnected()) {
            await Threat.updateMany({ source_ip: ip, status: 'active' }, { $set: { status: 'resolved' } });
            return;
        }
        const store = getMemoryStore();
        let changed = false;
        store.threats.forEach((t) => {
            if (t.source_ip === ip && t.status === 'active') {
                t.status = 'resolved';
                changed = true;
            }
        });
        if (changed) persistMemoryStore();
    },
};

const vulnerabilities = {
    async findAll() {
        if (isMongoConnected()) {
            return Vulnerability.find().sort({ createdAt: -1 });
        }
        return [...getMemoryStore().vulnerabilities].sort(
            (a, b) => new Date(b.createdAt) - new Date(a.createdAt)
        );
    },

    async create(payload) {
        if (isMongoConnected()) {
            return Vulnerability.create(payload);
        }
        const store = getMemoryStore();
        const doc = {
            _id: generateId(),
            ...payload,
            status: payload.status || 'pending',
            createdAt: new Date().toISOString(),
        };
        store.vulnerabilities.unshift(doc);
        persistMemoryStore();
        return doc;
    },

    async resolveById(id) {
        if (!isValidId(id)) return { invalidId: true };
        if (isMongoConnected()) {
            const vuln = await Vulnerability.findById(id);
            if (!vuln) return { notFound: true };
            vuln.status = 'mitigated';
            await vuln.save();
            return { data: vuln };
        }
        const store = getMemoryStore();
        const vuln = store.vulnerabilities.find((v) => v._id === id);
        if (!vuln) return { notFound: true };
        vuln.status = 'mitigated';
        persistMemoryStore();
        return { data: vuln };
    },
};

const cves = {
    async upsertBatch(items = []) {
        if (!items.length) return { inserted: 0, updated: 0 };

        if (isMongoConnected()) {
            const ops = items.map((item) => ({
                updateOne: {
                    filter: { cveId: item.cveId },
                    update: { $set: { ...item, updatedAt: new Date() } },
                    upsert: true,
                },
            }));
            const res = await CveRecord.bulkWrite(ops, { ordered: false });
            return { inserted: res.upsertedCount || 0, updated: res.modifiedCount || 0 };
        }

        const store = getMemoryStore();
        const byId = new Map(store.cves.map((c) => [c.cveId, c]));
        let inserted = 0;
        let updated = 0;

        for (const item of items) {
            const existing = byId.get(item.cveId);
            if (existing) {
                Object.assign(existing, item, { updatedAt: new Date().toISOString() });
                updated += 1;
            } else {
                const doc = {
                    _id: generateId(),
                    ...item,
                    updatedAt: new Date().toISOString(),
                };
                store.cves.unshift(doc);
                byId.set(item.cveId, doc);
                inserted += 1;
            }
        }

        if (store.cves.length > 500) {
            store.cves.length = 500;
        }
        persistMemoryStore();
        return { inserted, updated };
    },

    async findFiltered({ kevOnly, severity, q, limit = 100 } = {}) {
        const parsedLimit = Math.min(Math.max(Number(limit) || 100, 1), 300);

        if (isMongoConnected()) {
            const query = {};
            if (kevOnly === true || kevOnly === 'true') query.isKev = true;
            if (severity) query.severity = String(severity).toLowerCase();
            if (q) {
                const escaped = String(q).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
                const regex = new RegExp(escaped, 'i');
                query.$or = [
                    { cveId: regex },
                    { title: regex },
                    { description: regex },
                    { kevVendor: regex },
                    { kevProduct: regex },
                ];
            }
            return CveRecord.find(query)
                .sort({ isKev: -1, lastModifiedAt: -1, updatedAt: -1 })
                .limit(parsedLimit);
        }

        let list = [...getMemoryStore().cves];
        if (kevOnly === true || kevOnly === 'true') list = list.filter((c) => c.isKev);
        if (severity) list = list.filter((c) => c.severity === String(severity).toLowerCase());
        if (q) {
            const needle = String(q).toLowerCase();
            list = list.filter(
                (c) =>
                    (c.cveId || '').toLowerCase().includes(needle) ||
                    (c.title || '').toLowerCase().includes(needle) ||
                    (c.description || '').toLowerCase().includes(needle) ||
                    (c.kevVendor || '').toLowerCase().includes(needle) ||
                    (c.kevProduct || '').toLowerCase().includes(needle)
            );
        }
        list.sort((a, b) => {
            if (Boolean(b.isKev) !== Boolean(a.isKev)) return b.isKev ? 1 : -1;
            return new Date(b.lastModifiedAt || b.updatedAt) - new Date(a.lastModifiedAt || a.updatedAt);
        });
        return list.slice(0, parsedLimit);
    },
};

const feeds = {
    async upsertStatus(statusDoc) {
        if (isMongoConnected()) {
            return FeedStatus.findOneAndUpdate(
                { feedId: statusDoc.feedId },
                { $set: statusDoc },
                { upsert: true, new: true }
            );
        }
        const store = getMemoryStore();
        const idx = store.feedStatuses.findIndex((f) => f.feedId === statusDoc.feedId);
        if (idx >= 0) {
            store.feedStatuses[idx] = { ...store.feedStatuses[idx], ...statusDoc };
        } else {
            store.feedStatuses.push({ _id: generateId(), ...statusDoc });
        }
        persistMemoryStore();
        return statusDoc;
    },

    async getAllStatuses() {
        if (isMongoConnected()) {
            return FeedStatus.find().sort({ feedId: 1 });
        }
        return [...getMemoryStore().feedStatuses].sort((a, b) => a.feedId.localeCompare(b.feedId));
    },
};

const logs = {
    async findRecent(limit = 100) {
        if (isMongoConnected()) {
            return Log.find().sort({ time: -1 }).limit(limit);
        }
        return [...getMemoryStore().logs]
            .sort((a, b) => new Date(b.time) - new Date(a.time))
            .slice(0, limit);
    },

    async create({ activity, status = 'SUCCESS', actor = 'system', level = 'info', userId }) {
        if (isMongoConnected()) {
            return Log.create({ activity, status, actor, level, userId });
        }
        const store = getMemoryStore();
        const doc = {
            _id: generateId(),
            activity,
            status,
            actor,
            level,
            userId,
            time: new Date().toISOString(),
        };
        store.logs.unshift(doc);
        if (store.logs.length > 500) {
            store.logs.length = 500;
        }
        persistMemoryStore();
        return doc;
    },
};

const predictions = {
    async create(payload) {
        if (isMongoConnected()) {
            return Prediction.create({
                ...payload,
                predictedAt: payload.predictedAt ? new Date(payload.predictedAt) : new Date(),
            });
        }
        const store = getMemoryStore();
        const doc = {
            _id: generateId(),
            ...payload,
            predictedAt: payload.predictedAt || new Date().toISOString(),
            createdAt: new Date().toISOString(),
        };
        store.predictions.unshift(doc);
        if (store.predictions.length > 300) {
            store.predictions.length = 300;
        }
        persistMemoryStore();
        return doc;
    },

    async findRecent(limit = 50) {
        const parsedLimit = Math.min(Math.max(Number(limit) || 50, 1), 200);
        if (isMongoConnected()) {
            return Prediction.find().sort({ predictedAt: -1, createdAt: -1 }).limit(parsedLimit);
        }
        return [...getMemoryStore().predictions]
            .sort((a, b) => new Date(b.predictedAt || b.createdAt) - new Date(a.predictedAt || a.createdAt))
            .slice(0, parsedLimit);
    },
};

const incidents = {
    async findAll({ status, severity, q } = {}) {
        const sevRank = { critical: 4, high: 3, medium: 2, low: 1 };
        const closedSet = new Set(['resolved', 'closed']);

        let list;
        if (isMongoConnected()) {
            const query = {};
            if (status) query.status = String(status).toLowerCase();
            if (severity) query.severity = String(severity).toLowerCase();
            if (q) {
                const escaped = String(q).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
                const regex = new RegExp(escaped, 'i');
                query.$or = [{ caseNumber: regex }, { title: regex }, { linkedIndicator: regex }, { description: regex }];
            }
            list = await Incident.find(query).limit(200);
        } else {
            list = [...getMemoryStore().incidents];
            if (status) list = list.filter((i) => i.status === String(status).toLowerCase());
            if (severity) list = list.filter((i) => i.severity === String(severity).toLowerCase());
            if (q) {
                const needle = String(q).toLowerCase();
                list = list.filter((i) =>
                    [i.caseNumber, i.title, i.linkedIndicator, i.description]
                        .filter(Boolean)
                        .some((v) => String(v).toLowerCase().includes(needle))
                );
            }
        }

        return list.sort((a, b) => {
            const aClosed = closedSet.has(a.status) ? 1 : 0;
            const bClosed = closedSet.has(b.status) ? 1 : 0;
            if (aClosed !== bClosed) return aClosed - bClosed;
            const sDiff = (sevRank[b.severity] || 0) - (sevRank[a.severity] || 0);
            if (sDiff !== 0) return sDiff;
            return new Date(b.updatedAt || b.createdAt || 0) - new Date(a.updatedAt || a.createdAt || 0);
        });
    },

    async create(payload) {
        if (isMongoConnected()) {
            return Incident.create(payload);
        }
        const store = getMemoryStore();
        const now = new Date().toISOString();
        const doc = {
            _id: generateId(),
            ...payload,
            createdAt: now,
            updatedAt: now,
        };
        store.incidents.unshift(doc);
        persistMemoryStore();
        return doc;
    },

    async addNote(id, { author, content }) {
        if (!isValidId(id)) return { invalidId: true };
        const now = new Date().toISOString();
        const note = { _id: generateId(), author, content, createdAt: now };
        const event = {
            _id: generateId(),
            eventType: 'note_added',
            message: `Analyst note added: "${content.slice(0, 120)}${content.length > 120 ? '...' : ''}"`,
            actor: author,
            createdAt: now,
        };

        if (isMongoConnected()) {
            const doc = await Incident.findByIdAndUpdate(
                id,
                { $push: { notes: note, timeline: event } },
                { new: true }
            );
            return doc ? { data: doc } : { notFound: true };
        }

        const store = getMemoryStore();
        const inc = store.incidents.find((i) => i._id === id);
        if (!inc) return { notFound: true };
        inc.notes = Array.isArray(inc.notes) ? [...inc.notes, note] : [note];
        inc.timeline = Array.isArray(inc.timeline) ? [...inc.timeline, event] : [event];
        inc.updatedAt = now;
        persistMemoryStore();
        return { data: inc };
    },

    async updateStatus(id, { status, actor }) {
        if (!isValidId(id)) return { invalidId: true };
        const now = new Date().toISOString();
        const event = {
            _id: generateId(),
            eventType: 'status_change',
            message: `Status transitioned to "${status}".`,
            actor,
            createdAt: now,
        };

        if (isMongoConnected()) {
            const doc = await Incident.findByIdAndUpdate(
                id,
                { $set: { status }, $push: { timeline: event } },
                { new: true }
            );
            return doc ? { data: doc } : { notFound: true };
        }

        const store = getMemoryStore();
        const inc = store.incidents.find((i) => i._id === id);
        if (!inc) return { notFound: true };
        inc.status = status;
        inc.timeline = Array.isArray(inc.timeline) ? [...inc.timeline, event] : [event];
        inc.updatedAt = now;
        persistMemoryStore();
        return { data: inc };
    },

    async approveAction(id, { actor }) {
        if (!isValidId(id)) return { invalidId: true };
        const now = new Date().toISOString();
        const event = {
            _id: generateId(),
            eventType: 'action_approved',
            message: `Administrator (${actor}) approved simulated containment action; case marked contained.`,
            actor,
            createdAt: now,
        };

        if (isMongoConnected()) {
            const doc = await Incident.findByIdAndUpdate(
                id,
                {
                    $set: {
                        status: 'contained',
                        'pendingContainmentAction.executed': true,
                        'pendingContainmentAction.approvedBy': actor,
                        'pendingContainmentAction.approvedAt': new Date(now),
                    },
                    $push: { timeline: event },
                },
                { new: true }
            );
            return doc ? { data: doc } : { notFound: true };
        }

        const store = getMemoryStore();
        const inc = store.incidents.find((i) => i._id === id);
        if (!inc) return { notFound: true };
        inc.status = 'contained';
        inc.pendingContainmentAction = {
            ...(inc.pendingContainmentAction || {}),
            requiresAdminApproval: true,
            executed: true,
            approvedBy: actor,
            approvedAt: now,
        };
        inc.timeline = Array.isArray(inc.timeline) ? [...inc.timeline, event] : [event];
        inc.updatedAt = now;
        persistMemoryStore();
        return { data: inc };
    },
};

module.exports = {
    isMongoConnected,
    users,
    threats,
    vulnerabilities,
    cves,
    feeds,
    logs,
    predictions,
    incidents,
};
