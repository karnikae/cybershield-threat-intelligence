const aiAnalyst = require('../services/aiAnalyst');

exports.chatAnalyst = async (req, res) => {
    try {
        const message = typeof req.body?.message === 'string' ? req.body.message.trim() : '';
        const mode = typeof req.body?.mode === 'string' ? req.body.mode.trim() : 'auto';
        if (!message) {
            return res.status(400).json({ message: 'Query message cannot be empty' });
        }
        const result = await aiAnalyst.investigate({ query: message, mode });
        return res.status(200).json(result);
    } catch (err) {
        console.error('[ANALYST ERROR] chatAnalyst:', err.message);
        return res.status(500).json({ message: 'Unable to complete AI Analyst investigation right now' });
    }
};

exports.searchEvidence = async (req, res) => {
    try {
        const q = typeof req.query?.q === 'string' ? req.query.q.trim() : '';
        if (!q) {
            return res.status(400).json({ message: 'Search query (q) is required' });
        }
        const result = await aiAnalyst.investigate({ query: q, mode: 'search' });
        return res.status(200).json(result);
    } catch (err) {
        console.error('[ANALYST ERROR] searchEvidence:', err.message);
        return res.status(500).json({ message: 'Unable to search threat evidence right now' });
    }
};

exports.getThreatReport = async (req, res) => {
    try {
        const report = await aiAnalyst.generateThreatReport({
            requestedBy: req.user?.email || 'analyst',
        });
        return res.status(200).json(report);
    } catch (err) {
        console.error('[ANALYST ERROR] getThreatReport:', err.message);
        return res.status(500).json({ message: 'Unable to generate threat intelligence report' });
    }
};
