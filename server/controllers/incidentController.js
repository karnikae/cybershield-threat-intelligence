const net = require('net');
const dataStore = require('../utils/dataStore');
const intelService = require('../services/intelService');
const { recordActivity } = require('../utils/activityLogger');

const SEVERITY_PRIORITY = { critical: 4, high: 3, medium: 2, low: 1 };
const VALID_SEVERITIES = new Set(['low', 'medium', 'high', 'critical']);
const VALID_STATUSES = new Set(['open', 'investigating', 'contained', 'resolved', 'closed']);

function computePriorityScore(severity, linkedIndicator = '') {
    let base = { critical: 92, high: 75, medium: 52, low: 25 }[severity] || 50;
    if (linkedIndicator && net.isIP(linkedIndicator.trim())) base = Math.min(100, base + 4);
    if (/CVE-\d{4}-\d+/i.test(linkedIndicator)) base = Math.min(100, base + 5);
    return base;
}

function buildRecommendations(severity, title, indicator) {
    const recs = [];
    if (net.isIP(String(indicator || '').trim())) {
        recs.push(`Inspect firewall & netflow logs for ${indicator}; stage simulated block pending administrator approval.`);
    } else if (/CVE-\d{4}-\d+/i.test(String(indicator || ''))) {
        recs.push(`Verify patch exposure for ${indicator} across public-facing and critical assets.`);
    } else if (indicator) {
        recs.push(`Search proxy, DNS, and EDR telemetry for occurrences of "${indicator}".`);
    }

    if (['critical', 'high'].includes(severity)) {
        recs.push('Escalate to on-call SOC lead and preserve volatile host/network evidence before containment.');
        recs.push('Verify MFA and session integrity on potentially exposed accounts.');
    } else {
        recs.push('Correlate indicator with MITRE ATT&CK and recent NVD/KEV feeds before closing.');
    }
    return recs;
}

function makeCaseNumber() {
    const year = new Date().getFullYear();
    const rand = Math.floor(1000 + Math.random() * 9000);
    return `INC-${year}-${rand}`;
}

// @desc    Get real-time prioritized alert notifications across threats, incidents, KEV CVEs & ML scans
// @route   GET /api/incidents/alerts
exports.getAlertNotifications = async (req, res) => {
    try {
        const [threats, incidents, cves, predictions] = await Promise.all([
            dataStore.threats.findAll({ limit: 150 }),
            dataStore.incidents.findAll({}),
            dataStore.cves.findFiltered({ kevOnly: true, limit: 25 }),
            dataStore.predictions.findRecent(30),
        ]);

        const alerts = [];

        for (const inc of incidents) {
            if (['open', 'investigating'].includes(inc.status) && ['critical', 'high'].includes(inc.severity)) {
                alerts.push({
                    alertId: `inc-${inc._id}`,
                    sourceKind: 'incident',
                    severity: inc.severity,
                    priorityScore: inc.priorityScore || computePriorityScore(inc.severity, inc.linkedIndicator),
                    title: `${inc.caseNumber}: ${inc.title}`,
                    detail: `Status: ${inc.status} • Indicator: ${inc.linkedIndicator || 'N/A'}`,
                    indicator: inc.linkedIndicator || '',
                    timestamp: inc.updatedAt || inc.createdAt,
                    escalated: true,
                    incidentId: inc._id,
                });
            }
        }

        const existingIndicators = new Set(
            incidents.map((i) => String(i.linkedIndicator || '').toLowerCase()).filter(Boolean)
        );

        for (const t of threats) {
            if (t.status === 'resolved' || t.severity !== 'high') continue;
            const target = t.indicator || t.source_ip;
            alerts.push({
                alertId: `thr-${t._id}`,
                sourceKind: 'threat',
                severity: t.dataOrigin === 'live' ? 'critical' : 'high',
                priorityScore: t.dataOrigin === 'live' ? 88 : 74,
                title: `${t.type} (${t.source || 'Manual'})`,
                detail: `${target} • ${t.country || 'Unknown'} • ${t.dataOrigin || 'manual'}`,
                indicator: target,
                linkedThreatId: String(t._id),
                timestamp: t.timestamp || t.lastSeen,
                escalated: existingIndicators.has(String(target || '').toLowerCase()),
            });
        }

        for (const p of predictions) {
            if (!['critical', 'high'].includes(p.riskLevel)) continue;
            alerts.push({
                alertId: `ml-${p._id}`,
                sourceKind: 'ai_prediction',
                severity: p.riskLevel,
                priorityScore: Math.round((p.probability || 0.7) * 100),
                title: `AI Alert: ${p.targetValue} (${p.predictionCategory})`,
                detail: `${Math.round((p.probability || 0) * 100)}% probability • ${p.modelVersion}`,
                indicator: p.targetValue,
                timestamp: p.predictedAt || p.createdAt,
                escalated: existingIndicators.has(String(p.targetValue || '').toLowerCase()),
            });
        }

        for (const c of cves.slice(0, 6)) {
            alerts.push({
                alertId: `kev-${c.cveId}`,
                sourceKind: 'cisa_kev',
                severity: c.severity === 'critical' ? 'critical' : 'high',
                priorityScore: c.severity === 'critical' ? 92 : 78,
                title: `CISA KEV: ${c.cveId}`,
                detail: `${c.kevVendor || ''} ${c.kevProduct || ''} • Due ${c.kevDueDate || 'N/A'}`.trim(),
                indicator: c.cveId,
                timestamp: c.lastModifiedAt || c.updatedAt,
                escalated: existingIndicators.has(c.cveId.toLowerCase()),
            });
        }

        alerts.sort(
            (a, b) =>
                (SEVERITY_PRIORITY[b.severity] || 0) - (SEVERITY_PRIORITY[a.severity] || 0) ||
                b.priorityScore - a.priorityScore ||
                new Date(b.timestamp || 0) - new Date(a.timestamp || 0)
        );

        const topAlerts = alerts.slice(0, 25);
        return res.status(200).json({
            unreadCriticalCount: topAlerts.filter((a) => a.severity === 'critical' && !a.escalated).length,
            totalAlerts: topAlerts.length,
            alerts: topAlerts,
            generatedAt: new Date().toISOString(),
        });
    } catch (err) {
        console.error('[INCIDENT ERROR] getAlertNotifications:', err.message);
        return res.status(500).json({ message: 'Failed to load real-time alert notifications' });
    }
};

// @desc    List incident cases prioritized by severity & status
// @route   GET /api/incidents
exports.getIncidents = async (req, res) => {
    try {
        const { status, severity, q } = req.query || {};
        const list = await dataStore.incidents.findAll({ status, severity, q });
        return res.status(200).json(list);
    } catch (err) {
        console.error('[INCIDENT ERROR] getIncidents:', err.message);
        return res.status(500).json({ message: 'Failed to load incident cases' });
    }
};

// @desc    Create a new incident response case (from manual input or alert escalation)
// @route   POST /api/incidents
exports.createIncident = async (req, res) => {
    try {
        const title = typeof req.body?.title === 'string' ? req.body.title.trim() : '';
        const description = typeof req.body?.description === 'string' ? req.body.description.trim() : '';
        const rawSeverity = typeof req.body?.severity === 'string' ? req.body.severity.trim().toLowerCase() : 'medium';
        const severity = VALID_SEVERITIES.has(rawSeverity) ? rawSeverity : 'medium';
        const linkedIndicator = typeof req.body?.linkedIndicator === 'string' ? req.body.linkedIndicator.trim() : '';
        const linkedThreatId = typeof req.body?.linkedThreatId === 'string' ? req.body.linkedThreatId.trim() : '';
        const source = typeof req.body?.source === 'string' ? req.body.source.trim() : 'Analyst Escalation';

        if (title.length < 3) {
            return res.status(400).json({ message: 'Incident title must be at least 3 characters long' });
        }

        const priorityScore = computePriorityScore(severity, linkedIndicator);
        const mitre = intelService
            .mapRecordToMitreTechniques(`${title} ${description} ${linkedIndicator}`)
            .map((m) => m.techniqueId);
        const recommendedActions = buildRecommendations(severity, title, linkedIndicator);
        const actor = req.user?.email || 'analyst';

        const isIp = net.isIP(linkedIndicator) > 0;
        const pendingContainmentAction = {
            actionType: isIp ? 'simulate_block_ip' : 'quarantine_review',
            target: linkedIndicator || title,
            requiresAdminApproval: true,
            executed: false,
            approvedBy: '',
            approvedAt: null,
        };

        const incident = await dataStore.incidents.create({
            caseNumber: makeCaseNumber(),
            title,
            description,
            severity,
            priorityScore,
            status: 'open',
            linkedIndicator,
            linkedThreatId,
            source,
            assignedTo: req.user?.role === 'admin' ? actor : 'unassigned',
            mitreTechniques: mitre,
            recommendedActions,
            pendingContainmentAction,
            notes: [],
            timeline: [
                {
                    eventType: 'created',
                    message: `Case opened (${severity.toUpperCase()}, priority ${priorityScore}/100)${linkedIndicator ? ` for ${linkedIndicator}` : ''}. Pending containment awaits administrator approval.`,
                    actor,
                    createdAt: new Date().toISOString(),
                },
            ],
            createdBy: actor,
        });

        await recordActivity({
            activity: `Incident opened: ${incident.caseNumber} (${severity}) — ${title}`,
            status: 'INCIDENT_OPENED',
            actor,
            level: ['critical', 'high'].includes(severity) ? 'warning' : 'info',
            userId: req.user?._id,
        });

        return res.status(201).json(incident);
    } catch (err) {
        console.error('[INCIDENT ERROR] createIncident:', err.message);
        return res.status(500).json({ message: 'Failed to create incident case' });
    }
};

// @desc    Add an analyst investigation note (appends to timeline + audit log)
// @route   POST /api/incidents/:id/notes
exports.addIncidentNote = async (req, res) => {
    try {
        const content = typeof req.body?.content === 'string' ? req.body.content.trim() : '';
        if (content.length < 2 || content.length > 2000) {
            return res.status(400).json({ message: 'Analyst note must be between 2 and 2000 characters' });
        }

        const actor = req.user?.email || 'analyst';
        const result = await dataStore.incidents.addNote(req.params.id, { author: actor, content });
        if (result.invalidId) return res.status(400).json({ message: 'Invalid incident ID' });
        if (result.notFound) return res.status(404).json({ message: 'Incident not found' });

        await recordActivity({
            activity: `Note added to ${result.data.caseNumber} by ${actor}`,
            status: 'INCIDENT_NOTE',
            actor,
            level: 'info',
            userId: req.user?._id,
        });

        return res.status(200).json(result.data);
    } catch (err) {
        console.error('[INCIDENT ERROR] addIncidentNote:', err.message);
        return res.status(500).json({ message: 'Failed to save analyst note' });
    }
};

// @desc    Update incident workflow status (Admin only)
// @route   PATCH /api/incidents/:id/status
exports.updateIncidentStatus = async (req, res) => {
    try {
        const status = typeof req.body?.status === 'string' ? req.body.status.trim().toLowerCase() : '';
        if (!VALID_STATUSES.has(status)) {
            return res.status(400).json({ message: 'Invalid status. Use open, investigating, contained, resolved, or closed.' });
        }

        const actor = req.user?.email || 'admin';
        const result = await dataStore.incidents.updateStatus(req.params.id, { status, actor });
        if (result.invalidId) return res.status(400).json({ message: 'Invalid incident ID' });
        if (result.notFound) return res.status(404).json({ message: 'Incident not found' });

        await recordActivity({
            activity: `${result.data.caseNumber} status changed to "${status}" by ${actor}`,
            status: 'INCIDENT_UPDATED',
            actor,
            level: 'info',
            userId: req.user?._id,
        });

        return res.status(200).json(result.data);
    } catch (err) {
        console.error('[INCIDENT ERROR] updateIncidentStatus:', err.message);
        return res.status(500).json({ message: 'Failed to update incident status' });
    }
};

// @desc    Explicitly approve and execute simulated containment action (Admin only)
// @route   POST /api/incidents/:id/approve-action
exports.approveContainmentAction = async (req, res) => {
    try {
        if (!req.body?.confirm) {
            return res.status(400).json({ message: 'Explicit administrator confirmation (`confirm: true`) is required.' });
        }

        const actor = req.user?.email || 'admin';
        const result = await dataStore.incidents.approveAction(req.params.id, { actor });
        if (result.invalidId) return res.status(400).json({ message: 'Invalid incident ID' });
        if (result.notFound) return res.status(404).json({ message: 'Incident not found' });

        const targetIp = result.data.pendingContainmentAction?.target || '';
        if (net.isIP(targetIp)) {
            await dataStore.threats.resolveActiveByIp(targetIp);
        }

        await recordActivity({
            activity: `Admin ${actor} approved simulated containment on ${result.data.caseNumber} (${targetIp || result.data.title})`,
            status: 'CONTAINMENT_APPROVED',
            actor,
            level: 'warning',
            userId: req.user?._id,
        });

        return res.status(200).json({
            message: `Administrator-approved simulated containment executed for ${result.data.caseNumber}.`,
            simulated: true,
            incident: result.data,
        });
    } catch (err) {
        console.error('[INCIDENT ERROR] approveContainmentAction:', err.message);
        return res.status(500).json({ message: 'Failed to approve containment action' });
    }
};
