const axios = require('axios');

function getMlBaseUrl() {
    const raw = (process.env.ML_SERVICE_URL || 'http://127.0.0.1:8000').trim().replace(/\/+$/, '');
    return raw || 'http://127.0.0.1:8000';
}

function createHttpClient(timeout = 12000) {
    const baseURL = getMlBaseUrl();
    let isLoopback = false;
    try {
        const host = new URL(baseURL).hostname;
        isLoopback = host === '127.0.0.1' || host === 'localhost' || host === '::1';
    } catch {
        isLoopback = false;
    }

    return axios.create({
        baseURL,
        timeout,
        ...(isLoopback ? { proxy: false } : {}),
        headers: { 'Content-Type': 'application/json' },
    });
}

function normalizeMlError(err) {
    if (err.response) {
        const status = err.response.status;
        const detail = err.response.data?.detail || err.response.data?.message || err.message;
        const wrapped = new Error(typeof detail === 'string' ? detail : JSON.stringify(detail));
        wrapped.statusCode = status;
        return wrapped;
    }

    const wrapped = new Error(
        `ML prediction engine is unreachable at ${getMlBaseUrl()} (${err.code || err.message}).`
    );
    wrapped.statusCode = 503;
    wrapped.isOffline = true;
    return wrapped;
}

async function getMlHealth() {
    try {
        const res = await createHttpClient(25000).get('/health');
        return {
            online: true,
            serviceUrl: getMlBaseUrl(),
            ...res.data,
        };
    } catch (err) {
        const normalized = normalizeMlError(err);
        return {
            online: false,
            serviceUrl: getMlBaseUrl(),
            status: 'offline',
            models_loaded: false,
            error: normalized.message,
        };
    }
}

async function getMlMetrics() {
    try {
        const res = await createHttpClient(25000).get('/metrics');
        return res.data;
    } catch (err) {
        throw normalizeMlError(err);
    }
}

async function predictIndicator({ indicator, source }) {
    try {
        const res = await createHttpClient(30000).post('/predict/indicator', {
            indicator,
            source: source || 'cybershield-dashboard',
        });
        return res.data;
    } catch (err) {
        throw normalizeMlError(err);
    }
}

async function predictVulnerability({ cve_id, description, cvss_vector, is_kev }) {
    try {
        const res = await createHttpClient(30000).post('/predict/vulnerability', {
            cve_id: cve_id || null,
            description,
            cvss_vector: cvss_vector || null,
            is_kev: Boolean(is_kev),
        });
        return res.data;
    } catch (err) {
        throw normalizeMlError(err);
    }
}

async function forecastVolume(horizon = 4) {
    try {
        const res = await createHttpClient(25000).get('/forecast/volume', {
            params: { horizon },
        });
        return res.data;
    } catch (err) {
        throw normalizeMlError(err);
    }
}

async function retrainModels({ fetch_fresh = false, version = null } = {}) {
    try {
        const res = await createHttpClient(120000).post('/retrain', {
            fetch_fresh: Boolean(fetch_fresh),
            version: version || null,
        });
        return res.data;
    } catch (err) {
        throw normalizeMlError(err);
    }
}

module.exports = {
    getMlBaseUrl,
    getMlHealth,
    getMlMetrics,
    predictIndicator,
    predictVulnerability,
    forecastVolume,
    retrainModels,
};
