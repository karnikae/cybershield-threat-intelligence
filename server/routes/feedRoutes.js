const express = require('express');
const router = express.Router();
const { protect, admin } = require('../middleware/authMiddleware');
const { getFeedStatus, triggerFeedRefresh, getCveRecords } = require('../controllers/feedController');

router.get('/status', protect, getFeedStatus);
router.post('/refresh', protect, admin, triggerFeedRefresh);
router.get('/cves', protect, getCveRecords);

module.exports = router;
