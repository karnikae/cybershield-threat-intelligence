const express = require('express');
const router = express.Router();
const { protect, admin } = require('../middleware/authMiddleware');
const {
    addThreat,
    getThreats,
    getHighRiskThreats,
    getPredictions,
    getRiskScore,
    getRecommendations,
    getChatbotResponse,
    deleteThreat,
    resolveThreat,
    blockIp,
} = require('../controllers/threatController');

router.get('/', protect, getThreats);
router.post('/', protect, addThreat);
router.post('/addThreat', protect, addThreat);
router.get('/getThreats', protect, getThreats);

router.get('/highRisk', protect, getHighRiskThreats);
router.get('/risk-score', protect, getRiskScore);
router.post('/chatbot', protect, getChatbotResponse);

router.get('/predictions', protect, admin, getPredictions);
router.get('/recommendations', protect, admin, getRecommendations);
router.put('/:id/resolve', protect, admin, resolveThreat);
router.post('/block-ip', protect, admin, blockIp);
router.delete('/:id', protect, admin, deleteThreat);

module.exports = router;
