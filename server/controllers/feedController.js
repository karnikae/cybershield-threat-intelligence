const dataStore = require('../utils/dataStore');
const { FEED_REGISTRY, syncAllFeeds } = require('../services/feedCollector');

// @desc    Get threat intelligence feed health & metadata
// @route   GET /api/feeds/status
exports.getFeedStatus = async (req, res) => {
    try {
        const stored = await dataStore.feeds.getAllStatuses();
        const byId = new Map(stored.map((s) => [s.feedId, s]));

        const statuses = FEED_REGISTRY.map((def) => {
            const existing = byId.get(def.feedId);
            if (existing) return existing;
            return {
                feedId: def.feedId,
                name: def.name,
                provider: def.provider,
                category: def.category,
                requiresKey: def.requiresKey,
                configured: !def.requiresKey,
                status: def.requiresKey ? 'unconfigured' : 'idle',
                itemsFetched: 0,
                itemsInserted: 0,
                itemsDeduplicated: 0,
            };
        });

        return res.status(200).json({
            databaseMode: dataStore.isMongoConnected() ? 'mongodb' : 'standalone-fallback',
            feeds: statuses,
        });
    } catch (err) {
        console.error('[FEEDS ERROR] getFeedStatus:', err.message);
        return res.status(500).json({ message: 'Server error while reading feed statuses' });
    }
};

// @desc    Trigger manual feed refresh (Admin only)
// @route   POST /api/feeds/refresh
exports.triggerFeedRefresh = async (req, res) => {
    try {
        const feedId = typeof req.query?.feed === 'string' ? req.query.feed.trim() : undefined;
        const result = await syncAllFeeds({
            feedId,
            actor: req.user?.email || 'admin',
        });

        if (result.notFound) {
            return res.status(404).json({ message: result.message });
        }
        if (result.skipped) {
            return res.status(409).json({ message: result.message });
        }

        return res.status(200).json({
            message: 'Feed synchronization complete',
            results: result.results,
        });
    } catch (err) {
        console.error('[FEEDS ERROR] triggerFeedRefresh:', err.message);
        return res.status(500).json({ message: 'Server error while refreshing feeds' });
    }
};

// @desc    Get live CVE & CISA KEV records
// @route   GET /api/feeds/cves
exports.getCveRecords = async (req, res) => {
    try {
        const { kevOnly, severity, q, limit } = req.query;
        const records = await dataStore.cves.findFiltered({ kevOnly, severity, q, limit });
        return res.status(200).json(records);
    } catch (err) {
        console.error('[FEEDS ERROR] getCveRecords:', err.message);
        return res.status(500).json({ message: 'Server error while fetching CVE records' });
    }
};
