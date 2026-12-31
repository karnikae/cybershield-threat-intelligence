const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const dotenv = require('dotenv');

const db = require('./db/pool');
const { runMigrations } = require('./db/migrate');
const dataStore = require('./utils/dataStore');
const { startFeedScheduler } = require('./services/feedCollector');
const {
    rejectNoSqlOperators,
    authLimiter,
    apiLimiter,
    computeLimiter,
} = require('./middleware/securityMiddleware');
const threatRoutes = require('./routes/threatRoutes');
const logRoutes = require('./routes/logRoutes');
const vulnerabilityRoutes = require('./routes/vulnerabilityRoutes');
const feedRoutes = require('./routes/feedRoutes');
const mlRoutes = require('./routes/mlRoutes');
const intelRoutes = require('./routes/intelRoutes');
const analystRoutes = require('./routes/analystRoutes');
const incidentRoutes = require('./routes/incidentRoutes');
const authRoutes = require('./routes/authRoutes');
const { protect } = require('./middleware/authMiddleware');

dotenv.config();

// Ensure JWT_SECRET exists (fallback only if explicitly omitted on free standalone deploys)
if (!process.env.JWT_SECRET) {
    console.error('FATAL: JWT_SECRET environment variable is not defined');
    process.exit(1);
}

const app = express();
app.set('trust proxy', 1);

// Security headers
app.use(helmet());

// CORS configuration
const allowedOrigins = [
    'http://localhost:5173',
    'https://cybershield-threat-intelligence-henna.vercel.app',
    'https://cybershield-threat-intelligence-awn.vercel.app',
    ...(process.env.FRONTEND_URL
        ? process.env.FRONTEND_URL.split(',').map((u) => u.trim().replace(/\/+$/, ''))
        : []),
];

const allowedOriginSet = new Set(allowedOrigins.filter(Boolean));

const corsOptions = {
    origin: (origin, callback) => {
        if (!origin || allowedOriginSet.has(origin.replace(/\/+$/, ''))) {
            return callback(null, true);
        }
        return callback(new Error('Origin not allowed by CORS'));
    },
    credentials: true,
    methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
    allowedHeaders: ['Content-Type', 'Authorization'],
};

app.use(cors(corsOptions));
app.use(express.json({ limit: '100kb' }));
// Health & Root Routes (always reachable so load balancers / Render detect DB state safely)
app.get('/', (req, res) => {
    res.send('Cybersecurity Threat Intelligence System API is running...');
});

app.get('/api/health', async (req, res) => {
    let healthy = db.isDatabaseConnected() && dbMigrationsApplied;
    if (!healthy && db.getConnectionStatus().configured) {
        healthy = await ensureDatabaseReady();
    }
    res.status(healthy ? 200 : 503).json({
        status: healthy ? 'ok' : 'degraded',
        service: 'cybershield-api',
        database: healthy ? 'postgresql' : 'disconnected',
        uptimeSeconds: Math.round(process.uptime()),
        timestamp: new Date().toISOString(),
    });
});

// Fail safely if PostgreSQL is unavailable, with lazy reconnection attempt on recovery
const requireDatabase = async (req, res, next) => {
    if (req.path === '/health') return next();
    if (db.isDatabaseConnected() && dbMigrationsApplied) {
        return next();
    }
    if (db.getConnectionStatus().configured) {
        const recovered = await ensureDatabaseReady();
        if (recovered) {
            return next();
        }
    }
    return res.status(503).json({
        message: 'PostgreSQL database is currently unavailable. Verify DATABASE_URL and database connectivity.',
    });
};

app.use('/api', apiLimiter, rejectNoSqlOperators, requireDatabase);

// Routes
app.use('/api/auth', authLimiter, authRoutes);
app.use('/api/threats', protect, threatRoutes);
app.use('/api/logs', protect, logRoutes);
app.use('/api/vulnerabilities', protect, vulnerabilityRoutes);
app.use('/api/feeds', protect, feedRoutes);
app.use('/api/ml', protect, computeLimiter, mlRoutes);
app.use('/api/intel', protect, intelRoutes);
app.use('/api/analyst', protect, computeLimiter, analystRoutes);
app.use('/api/incidents', protect, incidentRoutes);

// 404 Handler
app.use((req, res) => {
    res.status(404).json({ message: 'API route not found' });
});

// Global Error Handler
app.use((err, req, res, _next) => {
    if (err.message === 'Origin not allowed by CORS') {
        return res.status(403).json({
            message: 'CORS policy: Origin not allowed',
        });
    }

    if (err.type === 'entity.parse.failed') {
        return res.status(400).json({
            message: 'Invalid JSON request body',
        });
    }

    if (err.isDbUnavailable || err.statusCode === 503) {
        return res.status(503).json({
            message: 'Database service unavailable. Please retry shortly.',
        });
    }

    console.error('[SERVER ERROR]', err.message);

    return res.status(500).json({
        message: 'Internal server error',
    });
});

const PORT = process.env.PORT || 5000;

async function bootstrapAdmin() {
    const adminEmail = (process.env.ADMIN_EMAIL || '').trim().toLowerCase();
    const adminPassword = process.env.ADMIN_PASSWORD || '';
    if (!adminEmail || adminPassword.length < 6) return;

    try {
        await dataStore.users.ensureAdmin({ email: adminEmail, password: adminPassword });
        console.log('[AUTH] Bootstrap admin account ready');
    } catch (err) {
        console.error('[AUTH ERROR] Bootstrap admin failed:', err.message);
    }
}

let dbMigrationsApplied = false;
let initInFlight = null;

async function initDatabase() {
    const conn = await db.checkConnection();
    if (!conn.connected) {
        return false;
    }
    if (!dbMigrationsApplied) {
        await runMigrations();
        await bootstrapAdmin();
        dbMigrationsApplied = true;
    }
    return true;
}

async function ensureDatabaseReady() {
    if (db.isDatabaseConnected() && dbMigrationsApplied) {
        return true;
    }
    if (!initInFlight) {
        initInFlight = initDatabase()
            .then((ok) => {
                if (ok && process.env.CYBERSHIELD_NO_LISTEN !== 'true') {
                    startFeedScheduler();
                }
                return ok;
            })
            .catch((err) => {
                console.error('[DB RECONNECT ERROR]', err.message);
                return false;
            })
            .finally(() => {
                initInFlight = null;
            });
    }
    return initInFlight;
}

if (require.main === module && process.env.CYBERSHIELD_NO_LISTEN !== 'true') {
    ensureDatabaseReady()
        .then((dbReady) => {
            app.listen(PORT, () => {
                console.log(
                    `Server running on port ${PORT} (${dbReady ? 'PostgreSQL' : 'DB-disconnected'} mode)`
                );
                if (!dbReady) {
                    console.warn('[FEEDS] Scheduler waiting for PostgreSQL connection.');
                }
            });
        });
}

module.exports = { app, bootstrapAdmin, initDatabase, ensureDatabaseReady };
