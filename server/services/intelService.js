const fs = require('fs');
const path = require('path');
const dataStore = require('../utils/dataStore');

const MITRE_SNAPSHOT_PATH = path.join(__dirname, '..', 'knowledge', 'mitre-attack-snapshot.json');

let cachedSnapshot = null;

function getMitreSnapshot() {
    if (cachedSnapshot) return cachedSnapshot;
    const raw = fs.readFileSync(MITRE_SNAPSHOT_PATH, 'utf8');
    const parsed = JSON.parse(raw);

    const techById = new Map();
    for (const t of parsed.techniques || []) {
        techById.set(t.id, t);
    }

    const malwareByName = new Map();
    for (const m of parsed.malware || []) {
        malwareByName.set(m.name.toLowerCase(), m);
        for (const alias of m.aliases || []) {
            if (!malwareByName.has(alias.toLowerCase())) {
                malwareByName.set(alias.toLowerCase(), m);
            }
        }
    }

    cachedSnapshot = {
        ...parsed,
        techById,
        malwareByName,
    };
    return cachedSnapshot;
}

const THREAT_MITRE_RULES = [
    {
        techniqueId: 'T1566',
        keywords: ['phish', 'credential harvest', 'spoof'],
        reason: 'Phishing / credential lure indicator',
    },
    {
        techniqueId: 'T1071',
        keywords: ['botnet', 'c2', 'feodo', 'beacon'],
        reason: 'Botnet command-and-control communication channel',
    },
    {
        techniqueId: 'T1498',
        keywords: ['ddos', 'denial of service', 'flood'],
        reason: 'Network denial-of-service vector',
    },
    {
        techniqueId: 'T1110',
        keywords: ['brute force', 'password spray', 'ssh', 'rdp'],
        reason: 'Credential brute-force / spraying activity',
    },
    {
        techniqueId: 'T1190',
        keywords: ['sql injection', 'sql inject', 'xss', 'rce', 'exploit', 'cve-'],
        reason: 'Public-facing application exploitation vector',
    },
    {
        techniqueId: 'T1486',
        keywords: ['ransomware', 'encrypt'],
        reason: 'Ransomware / impact encryption behavior',
    },
    {
        techniqueId: 'T1105',
        keywords: ['malware', 'trojan', 'urlhaus', 'payload', 'loader', 'emotet', 'qakbot', 'dridex', 'pikabot'],
        reason: 'Malware payload delivery / ingress tool transfer',
    },
    {
        techniqueId: 'T1078',
        keywords: ['unauthorized', 'hijack', 'valid account', 'session'],
        reason: 'Suspicious account / session access',
    },
    {
        techniqueId: 'T1595',
        keywords: ['scan', 'probe', 'recon'],
        reason: 'Active external scanning activity',
    },
];

function mapRecordToMitreTechniques(textBlob) {
    const snap = getMitreSnapshot();
    const hay = String(textBlob || '').toLowerCase();
    const matches = [];

    for (const rule of THREAT_MITRE_RULES) {
        const matchedKw = rule.keywords.find((kw) => hay.includes(kw));
        if (!matchedKw) continue;
        const tech = snap.techById.get(rule.techniqueId);
        if (!tech) continue;
        matches.push({
            techniqueId: tech.id,
            name: tech.name,
            tactics: tech.tactics,
            url: tech.url,
            matchedKeyword: matchedKw,
            evidenceReason: rule.reason,
        });
    }

    return matches;
}

function extractHost(indicator) {
    const val = String(indicator || '').trim();
    if (!val) return '';
    try {
        if (/^https?:\/\//i.test(val)) {
            return new URL(val).hostname.toLowerCase();
        }
    } catch {
        // Fallback below
    }
    return val.split('/')[0].split(':')[0].toLowerCase();
}

function computeCvePriorityScore(cve, mlVulnPrediction) {
    let score = typeof cve.cvssScore === 'number' ? Math.round(cve.cvssScore * 6.5) : 30;
    if (cve.isKev) score += 25;
    if (String(cve.ransomwareUse || '').toLowerCase() === 'known') score += 10;
    if (cve.kevDueDate) {
        const dueMs = new Date(cve.kevDueDate).getTime() - Date.now();
        if (Number.isFinite(dueMs) && dueMs <= 14 * 86400000) score += 5;
    }
    if (mlVulnPrediction && typeof mlVulnPrediction.probability === 'number') {
        score = Math.round(score * 0.75 + mlVulnPrediction.probability * 100 * 0.25);
    }
    return Math.min(100, Math.max(0, score));
}

async function getOverview() {
    const snap = getMitreSnapshot();
    const [threats, cves, predictions] = await Promise.all([
        dataStore.threats.findAll({ limit: 500 }),
        dataStore.cves.findFiltered({ limit: 300 }),
        dataStore.predictions.findRecent(100),
    ]);

    // 1. Evidence-based MITRE ATT&CK Technique Mapping
    const techniqueHits = new Map();
    const addHit = (match, item) => {
        if (!techniqueHits.has(match.techniqueId)) {
            techniqueHits.set(match.techniqueId, {
                techniqueId: match.techniqueId,
                name: match.name,
                tactics: match.tactics,
                url: match.url,
                evidenceReason: match.evidenceReason,
                hitCount: 0,
                liveCount: 0,
                sources: new Set(),
                samples: [],
            });
        }
        const entry = techniqueHits.get(match.techniqueId);
        entry.hitCount += 1;
        if (item.dataOrigin === 'live') entry.liveCount += 1;
        if (item.source) entry.sources.add(item.source);
        if (entry.samples.length < 4) {
            entry.samples.push({
                label: item.label,
                source: item.source,
                origin: item.dataOrigin || 'manual',
                matchedKeyword: match.matchedKeyword,
            });
        }
    };

    for (const t of threats) {
        const text = [t.type, t.malwareFamily, ...(Array.isArray(t.tags) ? t.tags : [])].join(' ');
        const matches = mapRecordToMitreTechniques(text);
        for (const m of matches) {
            addHit(m, {
                label: t.indicator || t.source_ip || t.type,
                source: t.source || 'Manual Entry',
                dataOrigin: t.dataOrigin || 'manual',
            });
        }
    }

    for (const c of cves) {
        const text = `cve- ${c.title || ''} ${c.description || ''} ${c.ransomwareUse === 'Known' ? 'ransomware' : ''}`;
        const matches = mapRecordToMitreTechniques(text);
        for (const m of matches) {
            addHit(m, {
                label: c.cveId,
                source: c.source || 'NVD',
                dataOrigin: c.dataOrigin || 'live',
            });
        }
    }

    const mitreMappings = Array.from(techniqueHits.values())
        .map((m) => ({
            ...m,
            sources: Array.from(m.sources),
        }))
        .sort((a, b) => b.hitCount - a.hitCount);

    const tacticCounts = {};
    for (const m of mitreMappings) {
        for (const tac of m.tactics || []) {
            tacticCounts[tac] = (tacticCounts[tac] || 0) + m.hitCount;
        }
    }

    // 2. Malware Intelligence (grounded in live DB malwareFamily values + MITRE Sxxxx profiles)
    const malwareMap = new Map();
    for (const t of threats) {
        const fam = String(t.malwareFamily || '').trim();
        if (!fam) continue;
        const key = fam.toLowerCase();
        if (!malwareMap.has(key)) {
            const mitreMatch = snap.malwareByName.get(key) || null;
            malwareMap.set(key, {
                family: fam,
                iocCount: 0,
                activeCount: 0,
                confidenceSum: 0,
                sources: new Set(),
                countries: new Set(),
                sampleIndicators: [],
                mitre: mitreMatch
                    ? {
                        id: mitreMatch.id,
                        name: mitreMatch.name,
                        platforms: mitreMatch.platforms,
                        description: mitreMatch.description,
                        techniqueIds: mitreMatch.techniqueIds,
                        url: mitreMatch.url,
                    }
                    : null,
            });
        }
        const entry = malwareMap.get(key);
        entry.iocCount += 1;
        if (t.status !== 'resolved') entry.activeCount += 1;
        entry.confidenceSum += Number(t.confidence) || 75;
        if (t.source) entry.sources.add(t.source);
        if (t.country && t.country !== 'Unknown') entry.countries.add(t.country);
        if (entry.sampleIndicators.length < 4) {
            entry.sampleIndicators.push(t.indicator || t.source_ip);
        }
    }

    const malwareIntel = Array.from(malwareMap.values())
        .map((m) => ({
            family: m.family,
            iocCount: m.iocCount,
            activeCount: m.activeCount,
            avgConfidence: Math.round(m.confidenceSum / m.iocCount),
            sources: Array.from(m.sources),
            countries: Array.from(m.countries),
            sampleIndicators: m.sampleIndicators,
            mitre: m.mitre,
        }))
        .sort((a, b) => b.iocCount - a.iocCount);

    // 3. Threat Actor Profiles correlated by verified MITRE TTP overlap with observed DB techniques
    const observedTechIds = new Set(mitreMappings.map((m) => m.techniqueId));
    const observedMalwareTechIds = new Set();
    for (const mw of malwareIntel) {
        for (const tid of mw.mitre?.techniqueIds || []) {
            observedMalwareTechIds.add(tid);
        }
    }

    const correlatedActors = (snap.actors || [])
        .map((actor) => {
            const matchedTechs = (actor.techniqueIds || []).filter((tid) => observedTechIds.has(tid));
            const malwareOverlap = (actor.techniqueIds || []).filter((tid) => observedMalwareTechIds.has(tid));
            return {
                ...actor,
                matchedTechniqueIds: matchedTechs,
                matchedCount: matchedTechs.length,
                malwareTtpOverlapCount: malwareOverlap.length,
                correlationBasis:
                    matchedTechs.length > 0
                        ? `Shares ${matchedTechs.length} MITRE ATT&CK technique(s) observed in active platform telemetry (${matchedTechs.join(', ')}).`
                        : 'MITRE ATT&CK profile catalog entry (no direct TTP overlap detected in current telemetry).',
            };
        })
        .sort((a, b) => b.matchedCount - a.matchedCount || b.malwareTtpOverlapCount - a.malwareTtpOverlapCount)
        .slice(0, 18);

    // 4. Historical Threat Trends (strictly from stored timestamps & real origins)
    const trendsByDay = new Map();
    for (const t of threats) {
        const dt = new Date(t.timestamp || t.lastSeen || Date.now());
        if (Number.isNaN(dt.getTime())) continue;
        const day = dt.toISOString().slice(0, 10);
        if (!trendsByDay.has(day)) {
            trendsByDay.set(day, { date: day, total: 0, live: 0, manual: 0, demo: 0, high: 0, medium: 0, low: 0 });
        }
        const bucket = trendsByDay.get(day);
        bucket.total += 1;
        const origin = t.dataOrigin === 'live' ? 'live' : t.dataOrigin === 'demo' ? 'demo' : 'manual';
        bucket[origin] += 1;
        if (['high', 'medium', 'low'].includes(t.severity)) {
            bucket[t.severity] += 1;
        }
    }
    const historicalTrends = Array.from(trendsByDay.values())
        .sort((a, b) => a.date.localeCompare(b.date))
        .slice(-21);

    // 5. Geographic Threat Distribution
    const geoMap = new Map();
    for (const t of threats) {
        const country = String(t.country || 'Unknown').trim() || 'Unknown';
        if (!geoMap.has(country)) {
            geoMap.set(country, {
                country,
                total: 0,
                high: 0,
                medium: 0,
                low: 0,
                liveCount: 0,
                sources: new Set(),
            });
        }
        const g = geoMap.get(country);
        g.total += 1;
        if (['high', 'medium', 'low'].includes(t.severity)) g[t.severity] += 1;
        if (t.dataOrigin === 'live') g.liveCount += 1;
        if (t.source) g.sources.add(t.source);
    }
    const geoSummary = Array.from(geoMap.values())
        .map((g) => ({ ...g, sources: Array.from(g.sources) }))
        .sort((a, b) => b.total - a.total)
        .slice(0, 15);

    const kevCount = cves.filter((c) => c.isKev).length;
    const criticalCves = cves.filter((c) => c.severity === 'critical').length;
    const liveThreatsCount = threats.filter((t) => t.dataOrigin === 'live').length;

    return {
        provenance: {
            mitreSource: snap.source,
            mitreUrl: snap.sourceUrl,
            mitreLicense: snap.license,
            mitreGeneratedAt: snap.generatedAt,
            mitreCounts: snap.counts,
        },
        summary: {
            totalThreats: threats.length,
            liveThreats: liveThreatsCount,
            mappedTechniqueCount: mitreMappings.length,
            observedMalwareFamilies: malwareIntel.length,
            totalCves: cves.length,
            kevCves: kevCount,
            criticalCves,
            recentAiScans: predictions.length,
        },
        mitreMappings,
        tacticCounts,
        malwareIntel,
        correlatedActors,
        historicalTrends,
        geoSummary,
    };
}

async function getIocRelationships({ query = '', limit = 60 } = {}) {
    const q = String(query || '').trim().toLowerCase();
    const maxItems = Math.min(Math.max(Number(limit) || 60, 10), 150);

    const [allThreats, allPredictions, allCves] = await Promise.all([
        dataStore.threats.findAll({ limit: 400 }),
        dataStore.predictions.findRecent(100),
        dataStore.cves.findFiltered({ limit: 150 }),
    ]);

    const threats = q
        ? allThreats.filter((t) =>
            [t.indicator, t.source_ip, t.type, t.malwareFamily, t.country, t.source]
                .filter(Boolean)
                .some((v) => String(v).toLowerCase().includes(q))
        )
        : allThreats;

    const slicedThreats = threats.slice(0, maxItems);

    const byIp = new Map();
    const byFamily = new Map();
    const byHost = new Map();

    for (const t of slicedThreats) {
        if (t.source_ip && t.source_ip !== '0.0.0.0') {
            if (!byIp.has(t.source_ip)) byIp.set(t.source_ip, []);
            byIp.get(t.source_ip).push(t);
        }
        if (t.malwareFamily) {
            if (!byFamily.has(t.malwareFamily)) byFamily.set(t.malwareFamily, []);
            byFamily.get(t.malwareFamily).push(t);
        }
        const host = extractHost(t.indicator || t.source_ip);
        if (host) {
            if (!byHost.has(host)) byHost.set(host, []);
            byHost.get(host).push(t);
        }
    }

    const clusters = [];

    for (const [fam, members] of byFamily.entries()) {
        if (members.length < 2 && !q) continue;
        clusters.push({
            clusterType: 'malware_family',
            key: fam,
            count: members.length,
            sources: Array.from(new Set(members.map((m) => m.source).filter(Boolean))),
            countries: Array.from(new Set(members.map((m) => m.country).filter((c) => c && c !== 'Unknown'))),
            mitreTechniques: mapRecordToMitreTechniques(fam).map((m) => m.techniqueId),
            indicators: members.slice(0, 8).map((m) => ({
                indicator: m.indicator || m.source_ip,
                ip: m.source_ip,
                severity: m.severity,
                source: m.source,
                origin: m.dataOrigin,
            })),
        });
    }

    for (const [ip, members] of byIp.entries()) {
        if (members.length < 2 && !q) continue;
        clusters.push({
            clusterType: 'shared_ip',
            key: ip,
            count: members.length,
            sources: Array.from(new Set(members.map((m) => m.source).filter(Boolean))),
            countries: Array.from(new Set(members.map((m) => m.country).filter((c) => c && c !== 'Unknown'))),
            mitreTechniques: Array.from(
                new Set(members.flatMap((m) => mapRecordToMitreTechniques(m.type).map((r) => r.techniqueId)))
            ),
            indicators: members.slice(0, 8).map((m) => ({
                indicator: m.indicator || m.type,
                ip: m.source_ip,
                severity: m.severity,
                source: m.source,
                origin: m.dataOrigin,
            })),
        });
    }

    const crossLinks = [];
    for (const p of allPredictions) {
        const host = extractHost(p.targetValue);
        if (q && !String(p.targetValue || '').toLowerCase().includes(q)) continue;
        const relatedThreats = host && byHost.has(host) ? byHost.get(host) : [];
        crossLinks.push({
            target: p.targetValue,
            targetType: p.targetType,
            aiCategory: p.predictionCategory,
            aiRiskLevel: p.riskLevel,
            aiProbability: p.probability,
            modelVersion: p.modelVersion,
            matchedFeedRecords: relatedThreats.length,
            matchedSources: Array.from(new Set(relatedThreats.map((r) => r.source))),
        });
    }

    const matchedCves = q
        ? allCves.filter((c) =>
            [c.cveId, c.title, c.description, c.kevVendor, c.kevProduct]
                .filter(Boolean)
                .some((v) => String(v).toLowerCase().includes(q))
        )
        : allCves.filter((c) => c.isKev).slice(0, 10);

    return {
        query: query || null,
        matchedThreatsCount: threats.length,
        clusters: clusters.sort((a, b) => b.count - a.count).slice(0, 20),
        aiCrossLinks: crossLinks.slice(0, 15),
        relatedCves: matchedCves.slice(0, 12),
    };
}

async function getEnhancedCves({ kevOnly, severity, ransomwareOnly, q, limit = 100 } = {}) {
    const [records, predictions] = await Promise.all([
        dataStore.cves.findFiltered({ kevOnly, severity, q, limit }),
        dataStore.predictions.findRecent(100),
    ]);

    const mlByCve = new Map();
    for (const p of predictions) {
        if (p.cveId && !mlByCve.has(p.cveId.toUpperCase())) {
            mlByCve.set(p.cveId.toUpperCase(), p);
        }
    }

    let enriched = records.map((c) => {
        const plain = typeof c.toObject === 'function' ? c.toObject() : { ...c };
        const mlPred = mlByCve.get(String(plain.cveId || '').toUpperCase()) || null;
        const mitre = mapRecordToMitreTechniques(`cve- ${plain.title || ''} ${plain.description || ''}`);
        const priorityScore = computeCvePriorityScore(plain, mlPred);
        return {
            ...plain,
            priorityScore,
            mlPrediction: mlPred
                ? {
                    riskLevel: mlPred.riskLevel,
                    probability: mlPred.probability,
                    modelVersion: mlPred.modelVersion,
                    predictedAt: mlPred.predictedAt,
                }
                : null,
            mitreTechniques: mitre.map((m) => ({ techniqueId: m.techniqueId, name: m.name, url: m.url })),
        };
    });

    if (ransomwareOnly === true || ransomwareOnly === 'true') {
        enriched = enriched.filter((c) => String(c.ransomwareUse || '').toLowerCase() === 'known');
    }

    enriched.sort((a, b) => b.priorityScore - a.priorityScore);

    return {
        summary: {
            total: enriched.length,
            kevCount: enriched.filter((c) => c.isKev).length,
            criticalCount: enriched.filter((c) => c.severity === 'critical').length,
            highCount: enriched.filter((c) => c.severity === 'high').length,
            ransomwareCount: enriched.filter((c) => String(c.ransomwareUse || '').toLowerCase() === 'known').length,
        },
        records: enriched,
    };
}

function browseMitre({ type = 'techniques', q = '', limit = 50 } = {}) {
    const snap = getMitreSnapshot();
    const needle = String(q || '').trim().toLowerCase();
    const parsedLimit = Math.min(Math.max(Number(limit) || 50, 1), 150);

    const collection =
        type === 'actors' ? snap.actors : type === 'malware' ? snap.malware : snap.techniques;

    const filtered = needle
        ? collection.filter((item) =>
            [item.id, item.name, item.description, ...(item.aliases || []), ...(item.tactics || [])]
                .filter(Boolean)
                .some((v) => String(v).toLowerCase().includes(needle))
        )
        : collection;

    return {
        type,
        provenance: {
            source: snap.source,
            sourceUrl: snap.sourceUrl,
            license: snap.license,
            generatedAt: snap.generatedAt,
            counts: snap.counts,
        },
        totalMatched: filtered.length,
        items: filtered.slice(0, parsedLimit),
    };
}

module.exports = {
    mapRecordToMitreTechniques,
    getOverview,
    getIocRelationships,
    getEnhancedCves,
    browseMitre,
};
