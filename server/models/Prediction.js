const mongoose = require('mongoose');

const ContributingFeatureSchema = new mongoose.Schema(
    {
        feature: { type: String, required: true },
        value: { type: mongoose.Schema.Types.Mixed },
        model_importance: { type: Number },
    },
    { _id: false }
);

const PredictionSchema = new mongoose.Schema(
    {
        targetType: {
            type: String,
            enum: ['indicator', 'vulnerability'],
            required: true,
        },
        targetValue: {
            type: String,
            required: true,
            trim: true,
        },
        cveId: {
            type: String,
            trim: true,
        },
        predictionCategory: {
            type: String,
            required: true,
        },
        probability: {
            type: Number,
            required: true,
            min: 0,
            max: 1,
        },
        riskLevel: {
            type: String,
            enum: ['low', 'medium', 'high', 'critical'],
            required: true,
        },
        modelName: {
            type: String,
            required: true,
        },
        modelVersion: {
            type: String,
            required: true,
        },
        topContributingFeatures: {
            type: [ContributingFeatureSchema],
            default: [],
        },
        threatFamily: {
            type: mongoose.Schema.Types.Mixed,
        },
        anomaly: {
            type: mongoose.Schema.Types.Mixed,
        },
        explanation: {
            type: String,
            required: true,
        },
        recommendedAction: {
            type: String,
            required: true,
        },
        predictedAt: {
            type: Date,
            default: Date.now,
        },
        requestedBy: {
            type: String,
            default: 'system',
        },
        userId: {
            type: mongoose.Schema.Types.ObjectId,
            ref: 'User',
        },
    },
    { timestamps: true }
);

module.exports = mongoose.model('Prediction', PredictionSchema);
