const express = require('express');
const router = express.Router();
const { protect } = require('../middleware/authMiddleware');
const {
    chatAnalyst,
    searchEvidence,
    getThreatReport,
} = require('../controllers/analystController');

router.post('/chat', protect, chatAnalyst);
router.get('/search', protect, searchEvidence);
router.get('/report', protect, getThreatReport);

module.exports = router;
