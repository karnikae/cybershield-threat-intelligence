const dataStore = require('../utils/dataStore');

// @desc    Get recent activity logs
// @route   GET /api/logs
exports.getLogs = async (req, res) => {
    try {
        const logs = await dataStore.logs.findRecent(100);
        return res.status(200).json(logs);
    } catch (err) {
        console.error('[LOG ERROR] getLogs:', err.message);
        return res.status(500).json({ message: 'Server error while fetching activity logs' });
    }
};

// @desc    Add an activity log entry
// @route   POST /api/logs | POST /api/logs/addLog
exports.addLog = async (req, res) => {
    try {
        const activity = typeof req.body?.activity === 'string' ? req.body.activity.trim() : '';
        const status = typeof req.body?.status === 'string' ? req.body.status.trim() : '';
        const level = ['info', 'warning', 'critical'].includes(req.body?.level) ? req.body.level : 'info';

        if (!activity || !status) {
            return res.status(400).json({ message: 'Activity and status are required' });
        }

        const newLog = await dataStore.logs.create({
            activity,
            status,
            level,
            actor: req.user?.email || 'system',
            userId: req.user?._id,
        });

        return res.status(201).json({ message: 'Log stored successfully', data: newLog });
    } catch (err) {
        console.error('[LOG ERROR] addLog:', err.message);
        return res.status(500).json({ message: 'Server error while storing activity log' });
    }
};
