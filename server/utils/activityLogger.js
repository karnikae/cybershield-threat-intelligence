const dataStore = require('./dataStore');

/**
 * Safely persist an activity log entry without interrupting the caller flow.
 */
async function recordActivity({ activity, status = 'SUCCESS', actor = 'system', level = 'info', userId }) {
    try {
        await dataStore.logs.create({ activity, status, actor, level, userId });
    } catch (err) {
        console.error('[LOG ERROR]', err.message);
    }
}

module.exports = { recordActivity };
