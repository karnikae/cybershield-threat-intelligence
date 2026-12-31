const mongoose = require('mongoose');

const threatSchema = new mongoose.Schema({
    type: { type: String, required: true, trim: true },
    severity: { type: String, enum: ['low', 'medium', 'high'], required: true },
    source_ip: { type: String, required: true, trim: true },
    indicator: { type: String, trim: true, default: '' },
    indicatorType: { type: String, enum: ['ip', 'url', 'domain', 'hash', 'other'], default: 'ip' },
    lat: { type: Number, default: 0 },
    lon: { type: Number, default: 0 },
    country: { type: String, default: 'Unknown' },
    status: { type: String, enum: ['active', 'resolved'], default: 'active' },
    source: { type: String, default: 'Manual Entry' },
    dataOrigin: { type: String, enum: ['live', 'cached', 'historical', 'manual', 'demo'], default: 'manual' },
    confidence: { type: Number, min: 0, max: 100, default: 75 },
    malwareFamily: { type: String, default: '' },
    tags: { type: [String], default: [] },
    dedupeKey: { type: String, index: true, sparse: true },
    firstSeen: { type: Date },
    lastSeen: { type: Date },
    userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
    timestamp: { type: Date, default: Date.now },
});

module.exports = mongoose.model('Threat', threatSchema);
