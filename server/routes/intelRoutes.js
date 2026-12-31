const express = require('express');
const router = express.Router();
const { protect } = require('../middleware/authMiddleware');
const {
    getIntelOverview,
    getIocRelationships,
    getEnhancedCves,
    browseMitreCatalog,
} = require('../controllers/intelController');

router.get('/overview', protect, getIntelOverview);
router.get('/iocs/relationships', protect, getIocRelationships);
router.get('/cves', protect, getEnhancedCves);
router.get('/mitre', protect, browseMitreCatalog);

module.exports = router;
