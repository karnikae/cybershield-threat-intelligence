const express = require('express');
const router = express.Router();
const { protect } = require('../middleware/authMiddleware');
const { getLogs, addLog } = require('../controllers/logController');

router.get('/', protect, getLogs);
router.post('/', protect, addLog);
router.post('/addLog', protect, addLog);

module.exports = router;
