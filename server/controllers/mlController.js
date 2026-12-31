const dataStore = require('../utils/dataStore');
const mlClient = require('../services/mlClient');
const { recordActivity } = require('../utils/activityLogger');

function handleMlError(res, context, err) {
    const status = err.statusCode || 500;
    if (status >= 500) {
        console.error(`[ML ERROR] ${context}:`, err.message);
    }
    return res.status(status).json({
        message: err.message || 'ML service request failed',
        mlOffline: Boolean(err.isOffline || status === 503),
    });
}

// @desc    Check FastAPI ML Service health & loaded model version
// @route   GET /api/ml/health
exports.getHealth = async (req, res) => {
    const health = await mlClient.getMlHealth();
    return res.status(200).json(health);
};

// @desc    Get evaluation metrics & dataset provenance for all trained models
// @route   GET /api/ml/metrics
exports.getMetrics = async (req, res) => {
    try {
        const metrics = await mlClient.getMlMetrics();
        return res.status(200).json(metrics);
    } catch (err) {
        return handleMlError(res, 'getMetrics', err);
    }
};

// @desc    Get stored AI prediction history
// @route   GET /api/ml/history
exports.getHistory = async (req, res) => {
    try {
        const limit = Math.min(Math.max(Number(req.query?.limit) || 50, 1), 200);
        const history = await dataStore.predictions.findRecent(limit);
        return res.status(200).json(history);
    } catch (err) {
        console.error('[ML ERROR] getHistory:', err.message);
        return res.status(500).json({ message: 'Failed to load prediction history' });
    }
};

// @desc    Forecast weekly CISA KEV vulnerability volume
// @route   GET /api/ml/forecast
exports.getForecast = async (req, res) => {
    try {
        const horizon = Math.min(Math.max(Number(req.query?.horizon) || 4, 1), 8);
        const forecast = await mlClient.forecastVolume(horizon);
        return res.status(200).json(forecast);
    } catch (err) {
        return handleMlError(res, 'getForecast', err);
    }
};

// @desc    Run real-time ML prediction on a domain, URL, or IP indicator & store history
// @route   POST /api/ml/predict/indicator
exports.predictIndicator = async (req, res) => {
    try {
        const indicator = typeof req.body?.indicator === 'string' ? req.body.indicator.trim() : '';
        const source = typeof req.body?.source === 'string' ? req.body.source.trim() : undefined;

        if (indicator.length < 2 || indicator.length > 2048) {
            return res.status(400).json({ message: 'Please provide a valid indicator (domain, URL, or IP address).' });
        }

        const prediction = await mlClient.predictIndicator({ indicator, source });

        const saved = await dataStore.predictions.create({
            targetType: 'indicator',
            targetValue: prediction.extracted_host || indicator,
            predictionCategory: prediction.prediction_category,
            probability: prediction.malicious_probability,
            riskLevel: prediction.risk_level,
            modelName: prediction.model_name,
            modelVersion: prediction.model_version,
            topContributingFeatures: prediction.top_contributing_features || [],
            threatFamily: prediction.threat_family,
            anomaly: prediction.anomaly,
            explanation: prediction.explanation,
            recommendedAction: prediction.recommended_action,
            predictedAt: prediction.predicted_at,
            requestedBy: req.user?.email || 'system',
            userId: req.user?._id,
        });

        await recordActivity({
            activity: `AI indicator scan: ${prediction.extracted_host || indicator} -> ${prediction.prediction_category} (${prediction.risk_level}, ${Math.round(prediction.malicious_probability * 100)}%)`,
            status: 'ANALYZED',
            actor: req.user?.email || 'system',
            level: ['critical', 'high'].includes(prediction.risk_level) ? 'warning' : 'info',
            userId: req.user?._id,
        });

        return res.status(200).json({
            ...prediction,
            historyId: saved._id,
        });
    } catch (err) {
        return handleMlError(res, 'predictIndicator', err);
    }
};

// @desc    Run real-time ML vulnerability prioritization & store history
// @route   POST /api/ml/predict/vulnerability
exports.predictVulnerability = async (req, res) => {
    try {
        const cve_id = typeof req.body?.cve_id === 'string' ? req.body.cve_id.trim() : undefined;
        const description = typeof req.body?.description === 'string' ? req.body.description.trim() : '';
        const cvss_vector = typeof req.body?.cvss_vector === 'string' ? req.body.cvss_vector.trim() : undefined;
        const is_kev = Boolean(req.body?.is_kev);

        if (description.length < 5 || description.length > 8000) {
            return res.status(400).json({ message: 'Vulnerability description must be between 5 and 8000 characters.' });
        }

        const prediction = await mlClient.predictVulnerability({
            cve_id,
            description,
            cvss_vector,
            is_kev,
        });

        const targetLabel = cve_id || description.slice(0, 60);
        const saved = await dataStore.predictions.create({
            targetType: 'vulnerability',
            targetValue: targetLabel,
            cveId: cve_id || undefined,
            predictionCategory: `vuln_${prediction.priority_level}`,
            probability: prediction.high_critical_probability,
            riskLevel: prediction.priority_level,
            modelName: prediction.model_name,
            modelVersion: prediction.model_version,
            topContributingFeatures: prediction.top_contributing_features || [],
            explanation: prediction.explanation,
            recommendedAction: prediction.recommended_action,
            predictedAt: prediction.predicted_at,
            requestedBy: req.user?.email || 'system',
            userId: req.user?._id,
        });

        await recordActivity({
            activity: `AI vulnerability triage: ${targetLabel} -> ${prediction.priority_level} (${Math.round(prediction.high_critical_probability * 100)}%)`,
            status: 'ANALYZED',
            actor: req.user?.email || 'system',
            level: ['critical', 'high'].includes(prediction.priority_level) ? 'warning' : 'info',
            userId: req.user?._id,
        });

        return res.status(200).json({
            ...prediction,
            historyId: saved._id,
        });
    } catch (err) {
        return handleMlError(res, 'predictVulnerability', err);
    }
};

// @desc    Trigger ML model retraining (Admin only)
// @route   POST /api/ml/retrain
exports.retrainModels = async (req, res) => {
    try {
        const fetch_fresh = Boolean(req.body?.fetch_fresh);
        const version = typeof req.body?.version === 'string' && req.body.version.trim()
            ? req.body.version.trim()
            : undefined;

        const result = await mlClient.retrainModels({ fetch_fresh, version });

        await recordActivity({
            activity: `ML models retrained (${result.model_version}, fetch_fresh=${fetch_fresh})`,
            status: 'RETRAINED',
            actor: req.user?.email || 'admin',
            level: 'info',
            userId: req.user?._id,
        });

        return res.status(200).json(result);
    } catch (err) {
        return handleMlError(res, 'retrainModels', err);
    }
};
