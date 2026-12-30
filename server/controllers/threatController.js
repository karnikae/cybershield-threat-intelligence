const net = require('net');
const mongoose = require('mongoose');
const axios = require('axios');
const Threat = require('../models/Threat');
const { recordActivity } = require('../utils/activityLogger');

const VALID_SEVERITIES = new Set(['low', 'medium', 'high']);

function isPrivateOrReservedIP(ip) {
    if (net.isIPv4(ip)) {
        const parts = ip.split('.').map(Number);
        const [a, b] = parts;
        return (
            a === 10 ||
            a === 127 ||
            a === 0 ||
            (a === 169 && b === 254) ||
            (a === 172 && b >= 16 && b <= 31) ||
            (a === 192 && b === 168)
        );
    }
    return ip === '::1' || ip.startsWith('fe80:') || ip.startsWith('fc') || ip.startsWith('fd');
}

// @desc    Add a new threat
// @route   POST /api/threats | POST /api/threats/addThreat
exports.addThreat = async (req, res) => {
    try {
        const type = typeof req.body?.type === 'string' ? req.body.type.trim() : '';
        const severity = typeof req.body?.severity === 'string' ? req.body.severity.trim().toLowerCase() : '';
        const source_ip = typeof req.body?.source_ip === 'string' ? req.body.source_ip.trim() : '';

        if (!type) {
            return res.status(400).json({ message: 'Threat type is required' });
        }
        if (!VALID_SEVERITIES.has(severity)) {
            return res.status(400).json({ message: 'Severity must be low, medium, or high' });
        }
        if (!net.isIP(source_ip)) {
            return res.status(400).json({ message: 'Please provide a valid IPv4 or IPv6 address' });
        }

        let geo = { lat: 0, lon: 0, country: isPrivateOrReservedIP(source_ip) ? 'Internal Network' : 'Unknown' };
        if (!isPrivateOrReservedIP(source_ip)) {
            try {
                const geoRes = await axios.get(`http://ip-api.com/json/${encodeURIComponent(source_ip)}`, {
                    timeout: 2000,
                });
                if (geoRes.data && geoRes.data.status === 'success') {
                    geo = {
                        lat: geoRes.data.lat,
                        lon: geoRes.data.lon,
                        country: geoRes.data.country || 'Unknown',
                    };
                }
            } catch (err) {
                console.error('GeoIP fetch failed:', err.message);
            }
        }

        const ipCount = await Threat.countDocuments({ source_ip });
        const finalSeverity = ipCount >= 3 ? 'high' : severity;

        const newThreat = await Threat.create({
            type,
            severity: finalSeverity,
            source_ip,
            ...geo,
            userId: req.user?._id,
        });

        await recordActivity({
            activity: `Threat logged: ${type} (${finalSeverity}) from ${source_ip}`,
            status: 'LOGGED',
            actor: req.user?.email || 'system',
            level: finalSeverity === 'high' ? 'critical' : 'warning',
            userId: req.user?._id,
        });

        return res.status(201).json({ message: 'Threat stored successfully', data: newThreat });
    } catch (err) {
        console.error('[THREAT ERROR] addThreat:', err.message);
        return res.status(500).json({ message: 'Server error while storing threat' });
    }
};

// @desc    Get all threats
// @route   GET /api/threats | GET /api/threats/getThreats
exports.getThreats = async (req, res) => {
    try {
        const threats = await Threat.find().sort({ timestamp: -1 });
        return res.status(200).json(threats);
    } catch (err) {
        console.error('[THREAT ERROR] getThreats:', err.message);
        return res.status(500).json({ message: 'Server error while loading threats' });
    }
};

// @desc    Get high risk threats
// @route   GET /api/threats/highRisk
exports.getHighRiskThreats = async (req, res) => {
    try {
        const highRiskThreats = await Threat.find({ severity: 'high' }).sort({ timestamp: -1 });
        return res.status(200).json(highRiskThreats);
    } catch (err) {
        console.error('[THREAT ERROR] getHighRiskThreats:', err.message);
        return res.status(500).json({ message: 'Server error while loading high-risk threats' });
    }
};

// @desc    Get threat predictions
// @route   GET /api/threats/predictions
exports.getPredictions = async (req, res) => {
    try {
        const threats = await Threat.find();
        const predictions = [];

        const ipFreq = {};
        threats.forEach((t) => {
            ipFreq[t.source_ip] = (ipFreq[t.source_ip] || 0) + 1;
        });

        Object.keys(ipFreq).forEach((ip) => {
            if (ipFreq[ip] > 3) {
                predictions.push({
                    type: 'Possible Attack',
                    target: ip,
                    reason: `IP ${ip} has repeated ${ipFreq[ip]} times.`,
                    level: 'High',
                });
            }
        });

        const highRisk = threats.filter((t) => t.severity === 'high' && t.status !== 'resolved');
        if (highRisk.length > 0) {
            predictions.push({
                type: 'System Alert',
                reason: `${highRisk.length} high-severity threats active.`,
                level: 'Critical',
            });
        }

        return res.status(200).json(predictions);
    } catch (err) {
        console.error('[THREAT ERROR] getPredictions:', err.message);
        return res.status(500).json({ message: 'Server error while computing predictions' });
    }
};

// @desc    Calculate global safety risk score
// @route   GET /api/threats/risk-score
exports.getRiskScore = async (req, res) => {
    try {
        const threats = await Threat.find();
        const activeThreats = threats.filter((t) => t.status !== 'resolved');
        if (activeThreats.length === 0) {
            return res.json({ score: 0, level: 'Low', message: 'No active threats detected' });
        }

        const highCount = activeThreats.filter((t) => t.severity === 'high').length;
        let baseScore = highCount * 12;

        const ipFreq = {};
        activeThreats.forEach((t) => {
            ipFreq[t.source_ip] = (ipFreq[t.source_ip] || 0) + 1;
        });
        const repeatingIps = Object.values(ipFreq).filter((v) => v > 2).length;
        baseScore += repeatingIps * 15;

        const score = Math.min(baseScore, 100);
        let level = 'Low';
        let message = 'System Secure';

        if (score > 70) {
            level = 'High';
            message = 'Possible Critical Intrusion Detected';
        } else if (score > 40) {
            level = 'Medium';
            message = 'Heightened Alert Level';
        }

        return res.status(200).json({ score, level, message });
    } catch (err) {
        console.error('[THREAT ERROR] getRiskScore:', err.message);
        return res.status(500).json({ message: 'Server error while computing risk score' });
    }
};

// @desc    Generate smart security recommendations
// @route   GET /api/threats/recommendations
exports.getRecommendations = async (req, res) => {
    try {
        const threats = await Threat.find({ status: { $ne: 'resolved' } });
        const recommendations = [];

        const ipFreq = {};
        threats.forEach((t) => {
            ipFreq[t.source_ip] = (ipFreq[t.source_ip] || 0) + 1;
        });
        Object.entries(ipFreq).forEach(([ip, count]) => {
            if (count >= 3) {
                recommendations.push({
                    id: `block-${ip}`,
                    priority: 'critical',
                    icon: 'ban',
                    title: `Block IP: ${ip}`,
                    description: `This IP has triggered ${count} active incursions. Immediate simulated blacklisting recommended.`,
                    action: 'Block in Firewall',
                    ip,
                });
            }
        });

        const highCount = threats.filter((t) => t.severity === 'high').length;
        if (highCount > 0) {
            recommendations.push({
                id: 'firewall',
                priority: 'high',
                icon: 'shield',
                title: 'Strengthen Firewall Rules',
                description: `${highCount} high-severity threats detected. Tighten ingress/egress filtering rules immediately.`,
                action: 'Review Firewall Config',
            });
        }

        const ddosCount = threats.filter((t) => t.type.toLowerCase().includes('ddos')).length;
        if (ddosCount > 0) {
            recommendations.push({
                id: 'rate-limit',
                priority: 'high',
                icon: 'activity',
                title: 'Implement Rate Limiting',
                description: `${ddosCount} DDoS attempts detected. Deploy rate-limiting and traffic scrubbing.`,
                action: 'Enable Rate Limiting',
            });
        }

        const phishCount = threats.filter((t) => t.type.toLowerCase().includes('phish')).length;
        if (phishCount > 0) {
            recommendations.push({
                id: 'phishing-training',
                priority: 'medium',
                icon: 'users',
                title: 'Conduct Security Awareness Training',
                description: `${phishCount} phishing attempts logged. Train staff to identify social engineering attacks.`,
                action: 'Schedule Training',
            });
        }

        recommendations.push({
            id: 'update-system',
            priority: 'low',
            icon: 'refresh',
            title: 'Run System Patch Cycle',
            description: 'Ensure all OS and software packages are up to date to close known vulnerability windows.',
            action: 'Run Updates',
        });

        return res.status(200).json(recommendations);
    } catch (err) {
        console.error('[THREAT ERROR] getRecommendations:', err.message);
        return res.status(500).json({ message: 'Server error while generating recommendations' });
    }
};

// @desc    Rule-based chatbot response
// @route   POST /api/threats/chatbot
exports.getChatbotResponse = async (req, res) => {
    try {
        const rawMessage = typeof req.body?.message === 'string' ? req.body.message.trim() : '';
        if (!rawMessage) {
            return res.status(400).json({ message: 'Message cannot be empty' });
        }

        const q = rawMessage.toLowerCase();
        const threats = await Threat.find();
        const activeThreats = threats.filter((t) => t.status !== 'resolved');
        const highCount = activeThreats.filter((t) => t.severity === 'high').length;
        const ipFreq = {};
        activeThreats.forEach((t) => {
            ipFreq[t.source_ip] = (ipFreq[t.source_ip] || 0) + 1;
        });
        const repeatingIps = Object.keys(ipFreq).filter((ip) => ipFreq[ip] >= 3);
        const isHighRisk = highCount > 2 || repeatingIps.length > 0;

        let reply = '';
        if (q.includes('safe') || q.includes('status') || q.includes('system')) {
            reply = isHighRisk
                ? `🚨 System Status: CRITICAL. ${highCount} active high-severity threats detected. Immediate intervention recommended.`
                : `✅ System Status: SECURE. ${activeThreats.length} active threats monitored; no critical anomalies.`;
        } else if (q.includes('ip') || q.includes('block') || q.includes('address')) {
            reply = repeatingIps.length > 0
                ? `⚠️ Suspicious repeating IPs detected: ${repeatingIps.slice(0, 5).join(', ')}. Recommend simulated blacklisting.`
                : `✅ No suspicious repeating IP patterns detected in active threats.`;
        } else if (q.includes('ddos') || q.includes('attack') || q.includes('threat')) {
            const ddos = activeThreats.filter((t) => t.type.toLowerCase().includes('ddos')).length;
            reply = `📊 Threat Breakdown — Active DDoS: ${ddos}, Active High Severity: ${highCount}, Total Logged: ${threats.length}.`;
        } else if (q.includes('recommend') || q.includes('do') || q.includes('action') || q.includes('fix')) {
            reply = isHighRisk
                ? `🛡️ Recommended Actions:\n1. Flag/block repeating IPs\n2. Tighten firewall rules\n3. Enable rate limiting\n4. Audit activity logs\n5. Patch reported vulnerabilities`
                : `✅ System looks stable. Recommended Routine:\n1. Run system updates\n2. Review activity logs weekly\n3. Audit vulnerability reports\n4. Keep monitoring active`;
        } else if (q.includes('hello') || q.includes('hi') || q.includes('hey')) {
            reply = `👋 CyberShield AI online. Ask me about system safety, active threats, suspicious IPs, or security recommendations.`;
        } else if (q.includes('total') || q.includes('count') || q.includes('how many')) {
            reply = `📈 Total threats logged: ${threats.length} (${activeThreats.length} active, ${highCount} high-severity, ${repeatingIps.length} repeating IPs).`;
        } else {
            reply = `🤖 I can help with system status, threat breakdowns, suspicious IPs, and recommendations. Try asking "Is my system safe?" or "Any suspicious IPs?".`;
        }

        return res.json({ reply });
    } catch (err) {
        console.error('[THREAT ERROR] chatbot:', err.message);
        return res.status(500).json({ message: 'Unable to analyze threat data right now' });
    }
};

// @desc    Delete a threat (Admin only)
// @route   DELETE /api/threats/:id
exports.deleteThreat = async (req, res) => {
    if (!mongoose.Types.ObjectId.isValid(req.params.id)) {
        return res.status(400).json({ message: 'Invalid threat ID' });
    }
    try {
        const threat = await Threat.findById(req.params.id);
        if (!threat) {
            return res.status(404).json({ message: 'Threat not found' });
        }

        await threat.deleteOne();
        await recordActivity({
            activity: `Threat erased: ${threat.type} (${threat.source_ip})`,
            status: 'DELETED',
            actor: req.user?.email || 'admin',
            level: 'warning',
            userId: req.user?._id,
        });

        return res.json({ message: 'Threat removed' });
    } catch (err) {
        console.error('[THREAT ERROR] deleteThreat:', err.message);
        return res.status(500).json({ message: 'Server error while removing threat' });
    }
};

// @desc    Mark a threat as resolved (Admin only)
// @route   PUT /api/threats/:id/resolve
exports.resolveThreat = async (req, res) => {
    if (!mongoose.Types.ObjectId.isValid(req.params.id)) {
        return res.status(400).json({ message: 'Invalid threat ID' });
    }
    try {
        const threat = await Threat.findById(req.params.id);
        if (!threat) {
            return res.status(404).json({ message: 'Threat not found' });
        }

        threat.status = 'resolved';
        await threat.save();

        await recordActivity({
            activity: `Threat resolved: ${threat.type} (${threat.source_ip})`,
            status: 'RESOLVED',
            actor: req.user?.email || 'admin',
            level: 'info',
            userId: req.user?._id,
        });

        return res.json({ message: 'Threat marked as resolved', data: threat });
    } catch (err) {
        console.error('[THREAT ERROR] resolveThreat:', err.message);
        return res.status(500).json({ message: 'Server error while resolving threat' });
    }
};

// @desc    Safely simulate blocking an IP address (Admin only)
// @route   POST /api/threats/block-ip
exports.blockIp = async (req, res) => {
    try {
        const ip = typeof req.body?.ip === 'string' ? req.body.ip.trim() : '';
        if (!net.isIP(ip)) {
            return res.status(400).json({ message: 'Please provide a valid IP address to block' });
        }

        // Safely simulate blocking in platform records without altering host OS firewall
        await Threat.updateMany({ source_ip: ip, status: 'active' }, { $set: { status: 'resolved' } });

        await recordActivity({
            activity: `Simulated firewall block applied for IP ${ip}`,
            status: 'BLOCKED_SIMULATED',
            actor: req.user?.email || 'admin',
            level: 'warning',
            userId: req.user?._id,
        });

        return res.json({
            message: `Simulated block recorded for IP ${ip} and active threats marked resolved.`,
            ip,
            simulated: true,
        });
    } catch (err) {
        console.error('[THREAT ERROR] blockIp:', err.message);
        return res.status(500).json({ message: 'Server error while processing IP block' });
    }
};
