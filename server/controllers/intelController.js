const intelService = require('../services/intelService');

exports.getIntelOverview = async (req, res) => {
    try {
        const overview = await intelService.getOverview();
        return res.status(200).json(overview);
    } catch (err) {
        console.error('[INTEL ERROR] getIntelOverview:', err.message);
        return res.status(500).json({ message: 'Failed to compute threat intelligence overview' });
    }
};

exports.getIocRelationships = async (req, res) => {
    try {
        const query = typeof req.query?.q === 'string' ? req.query.q : '';
        const limit = req.query?.limit;
        const graph = await intelService.getIocRelationships({ query, limit });
        return res.status(200).json(graph);
    } catch (err) {
        console.error('[INTEL ERROR] getIocRelationships:', err.message);
        return res.status(500).json({ message: 'Failed to compute IOC relationships' });
    }
};

exports.getEnhancedCves = async (req, res) => {
    try {
        const { kevOnly, severity, ransomwareOnly, q, limit } = req.query || {};
        const result = await intelService.getEnhancedCves({ kevOnly, severity, ransomwareOnly, q, limit });
        return res.status(200).json(result);
    } catch (err) {
        console.error('[INTEL ERROR] getEnhancedCves:', err.message);
        return res.status(500).json({ message: 'Failed to load CVE & KEV intelligence' });
    }
};

exports.browseMitreCatalog = async (req, res) => {
    try {
        const type = typeof req.query?.type === 'string' ? req.query.type : 'techniques';
        const q = typeof req.query?.q === 'string' ? req.query.q : '';
        const limit = req.query?.limit;
        const data = intelService.browseMitre({ type, q, limit });
        return res.status(200).json(data);
    } catch (err) {
        console.error('[INTEL ERROR] browseMitreCatalog:', err.message);
        return res.status(500).json({ message: 'Failed to query MITRE ATT&CK catalog' });
    }
};
