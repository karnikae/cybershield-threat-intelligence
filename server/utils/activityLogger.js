const Log = require('../models/Log');

/**
 * Safely persist an activity log entry without interrupting the caller flow.
 */
async function recordActivity({ activity, status = 'SUCCESS', actor = 'system', level = 'info', userId }) {
    try {
        await Log.create({ activity, status, actor, level, userId });
    } catch (err) {
        console.error('[LOG ERROR]', err.message);
    }
}

module.exports = { recordActivity };
