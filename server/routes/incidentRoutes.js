const express = require('express');
const router = express.Router();
const { protect, admin } = require('../middleware/authMiddleware');
const {
    getAlertNotifications,
    getIncidents,
    createIncident,
    addIncidentNote,
    updateIncidentStatus,
    approveContainmentAction,
} = require('../controllers/incidentController');

router.get('/alerts', protect, getAlertNotifications);
router.get('/', protect, getIncidents);
router.post('/', protect, createIncident);
router.post('/:id/notes', protect, addIncidentNote);
router.patch('/:id/status', protect, admin, updateIncidentStatus);
router.post('/:id/approve-action', protect, admin, approveContainmentAction);

module.exports = router;
