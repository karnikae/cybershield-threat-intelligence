const mongoose = require('mongoose');

const feedStatusSchema = new mongoose.Schema({
    feedId: { type: String, required: true, unique: true, trim: true },
    name: { type: String, required: true },
    provider: { type: String, required: true },
    category: { type: String, default: 'ioc' },
    requiresKey: { type: Boolean, default: false },
    configured: { type: Boolean, default: true },
    status: {
        type: String,
        enum: ['healthy', 'degraded', 'unconfigured', 'error', 'idle'],
        default: 'idle',
    },
    lastAttemptAt: { type: Date },
    lastSuccessAt: { type: Date },
    lastError: { type: String, default: '' },
    itemsFetched: { type: Number, default: 0 },
    itemsInserted: { type: Number, default: 0 },
    itemsDeduplicated: { type: Number, default: 0 },
    refreshIntervalMinutes: { type: Number, default: 30 },
});

module.exports = mongoose.model('FeedStatus', feedStatusSchema);
