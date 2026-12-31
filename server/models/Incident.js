const mongoose = require('mongoose');

const NoteSchema = new mongoose.Schema(
    {
        author: { type: String, required: true },
        content: { type: String, required: true, trim: true },
        createdAt: { type: Date, default: Date.now },
    },
    { _id: true }
);

const TimelineEventSchema = new mongoose.Schema(
    {
        eventType: {
            type: String,
            enum: ['created', 'status_change', 'note_added', 'action_proposed', 'action_approved'],
            required: true,
        },
        message: { type: String, required: true },
        actor: { type: String, default: 'system' },
        createdAt: { type: Date, default: Date.now },
    },
    { _id: true }
);

const IncidentSchema = new mongoose.Schema(
    {
        caseNumber: { type: String, required: true, unique: true, trim: true },
        title: { type: String, required: true, trim: true },
        description: { type: String, default: '' },
        severity: {
            type: String,
            enum: ['low', 'medium', 'high', 'critical'],
            default: 'medium',
        },
        priorityScore: { type: Number, min: 0, max: 100, default: 50 },
        status: {
            type: String,
            enum: ['open', 'investigating', 'contained', 'resolved', 'closed'],
            default: 'open',
        },
        linkedIndicator: { type: String, default: '', trim: true },
        linkedThreatId: { type: String, default: '' },
        source: { type: String, default: 'Manual Investigation' },
        assignedTo: { type: String, default: 'unassigned' },
        mitreTechniques: { type: [String], default: [] },
        recommendedActions: { type: [String], default: [] },
        pendingContainmentAction: {
            actionType: { type: String, default: '' },
            target: { type: String, default: '' },
            requiresAdminApproval: { type: Boolean, default: true },
            executed: { type: Boolean, default: false },
            approvedBy: { type: String, default: '' },
            approvedAt: { type: Date, default: null },
        },
        notes: { type: [NoteSchema], default: [] },
        timeline: { type: [TimelineEventSchema], default: [] },
        createdBy: { type: String, default: 'system' },
    },
    { timestamps: true }
);

module.exports = mongoose.model('Incident', IncidentSchema);
