const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const dotenv = require('dotenv');

const connectDB = require('./config/db');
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
app.use('/api', apiLimiter, rejectNoSqlOperators);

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

// Health & Root Routes
app.get('/', (req, res) => {
    res.send('Cybersecurity Threat Intelligence System API is running...');
});

app.get('/api/health', (req, res) => {
    res.json({
        status: 'ok',
        service: 'cybershield-api',
        database: dataStore.isMongoConnected() ? 'mongodb' : 'standalone-fallback',
        uptimeSeconds: Math.round(process.uptime()),
        timestamp: new Date().toISOString(),
    });
});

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

connectDB()
    .then(() => bootstrapAdmin())
    .finally(() => {
        app.listen(PORT, () => {
            console.log(
                `Server running on port ${PORT} (${dataStore.isMongoConnected() ? 'MongoDB' : 'standalone-fallback'} mode)`
            );
            startFeedScheduler();
        });
    });
