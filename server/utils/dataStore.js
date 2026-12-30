const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const bcrypt = require('bcryptjs');
const mongoose = require('mongoose');

const User = require('../models/User');
const Threat = require('../models/Threat');
const Vulnerability = require('../models/Vulnerability');
const Log = require('../models/Log');

const STORE_FILE = path.join(__dirname, '..', 'data', 'fallback-store.json');

const SEED_THREATS = [
    {
        type: 'SQL Injection',
        severity: 'high',
        source_ip: '192.168.1.55',
        lat: 34.0522,
        lon: -118.2437,
        country: 'USA (Los Angeles)',
        status: 'active',
    },
    {
        type: 'DDoS Attack',
        severity: 'high',
        source_ip: '45.33.2.14',
        lat: 51.5074,
        lon: -0.1278,
        country: 'UK (London)',
        status: 'active',
    },
    {
        type: 'Brute Force',
        severity: 'medium',
        source_ip: '103.22.4.5',
        lat: 28.6139,
        lon: 77.2090,
        country: 'India (New Delhi)',
        status: 'active',
    },
    {
        type: 'Malware Transmission',
        severity: 'low',
        source_ip: '31.13.72.36',
        lat: -33.8688,
        lon: 151.2093,
        country: 'Australia (Sydney)',
        status: 'active',
    },
    {
        type: 'Phishing Attempt',
        severity: 'medium',
        source_ip: '8.8.8.8',
        lat: 35.6895,
        lon: 139.6917,
        country: 'Japan (Tokyo)',
        status: 'active',
    },
    {
        type: 'Unauthorized Access',
        severity: 'high',
        source_ip: '172.217.16.14',
        lat: -23.5505,
        lon: -46.6333,
        country: 'Brazil (Sao Paulo)',
        status: 'active',
    },
    {
        type: 'Session Hijacking',
        severity: 'high',
        source_ip: '185.199.108.153',
        lat: 55.7558,
        lon: 37.6173,
        country: 'Russia (Moscow)',
        status: 'active',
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
    };
}

let memoryStore = null;

function getMemoryStore() {
    if (memoryStore) return memoryStore;
    try {
        if (fs.existsSync(STORE_FILE)) {
            const parsed = JSON.parse(fs.readFileSync(STORE_FILE, 'utf8'));
            if (parsed && Array.isArray(parsed.users) && Array.isArray(parsed.threats)) {
                memoryStore = parsed;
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
    async findAll() {
        if (isMongoConnected()) {
            return Threat.find().sort({ timestamp: -1 });
        }
        return [...getMemoryStore().threats].sort(
            (a, b) => new Date(b.timestamp) - new Date(a.timestamp)
        );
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
            timestamp: new Date().toISOString(),
        };
        store.threats.unshift(doc);
        persistMemoryStore();
        return doc;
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

module.exports = {
    isMongoConnected,
    users,
    threats,
    vulnerabilities,
    logs,
};
