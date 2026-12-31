const express = require('express');
const router = express.Router();
const { protect, admin } = require('../middleware/authMiddleware');
const {
    getHealth,
    getMetrics,
    getHistory,
    getForecast,
    predictIndicator,
    predictVulnerability,
    retrainModels,
} = require('../controllers/mlController');

router.get('/health', protect, getHealth);
router.get('/metrics', protect, getMetrics);
router.get('/history', protect, getHistory);
router.get('/forecast', protect, getForecast);
router.post('/predict/indicator', protect, predictIndicator);
router.post('/predict/vulnerability', protect, predictVulnerability);
router.post('/retrain', protect, admin, retrainModels);

module.exports = router;
