const mongoose = require('mongoose');

const cveRecordSchema = new mongoose.Schema({
    cveId: { type: String, required: true, unique: true, trim: true },
    title: { type: String, default: '' },
    description: { type: String, default: '' },
    cvssScore: { type: Number, default: null },
    severity: { type: String, enum: ['low', 'medium', 'high', 'critical', 'unknown'], default: 'unknown' },
    publishedAt: { type: Date },
    lastModifiedAt: { type: Date },
    isKev: { type: Boolean, default: false },
    kevVendor: { type: String, default: '' },
    kevProduct: { type: String, default: '' },
    kevDueDate: { type: String, default: '' },
    requiredAction: { type: String, default: '' },
    ransomwareUse: { type: String, default: 'Unknown' },
    source: { type: String, default: 'NVD' },
    dataOrigin: { type: String, enum: ['live', 'cached', 'historical'], default: 'live' },
    references: { type: [String], default: [] },
    updatedAt: { type: Date, default: Date.now },
});

module.exports = mongoose.model('CveRecord', cveRecordSchema);
