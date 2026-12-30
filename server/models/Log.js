const mongoose = require('mongoose');

const logSchema = new mongoose.Schema({
    activity: { type: String, required: true, trim: true },
    status: { type: String, required: true, trim: true },
    actor: { type: String, trim: true, default: 'system' },
    level: { type: String, enum: ['info', 'warning', 'critical'], default: 'info' },
    userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
    time: { type: Date, default: Date.now },
});

module.exports = mongoose.model('Log', logSchema);
