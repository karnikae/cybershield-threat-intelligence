const axios = require('axios');
const dataStore = require('../utils/dataStore');
const intelService = require('./intelService');

const CVE_ID_REGEX = /\bCVE-\d{4}-\d{4,7}\b/i;
const IPV4_REGEX = /\b(?:\d{1,3}\.){3}\d{1,3}\b/;
const MITRE_ID_REGEX = /\b(?:T\d{4}|G\d{4}|S\d{4})\b/i;

function tokenize(text) {
    return String(text || '')
        .toLowerCase()
        .replace(/[^a-z0-9._:-]+/g, ' ')
        .split(/\s+/)
        .filter((w) => w.length >= 2 && !['the', 'and', 'for', 'with', 'are', 'what', 'show', 'give', 'tell', 'about', 'how', 'any', 'from', 'that', 'this'].includes(w));
}

function scoreMatch(haystack, tokens, exactNeedle = '') {
    const h = String(haystack || '').toLowerCase();
    let score = 0;
    if (exactNeedle && h.includes(exactNeedle.toLowerCase())) score += 10;
    for (const tok of tokens) {
        if (h.includes(tok)) score += 2;
    }
    return score;
}

async function retrieveEvidence(query) {
    const q = String(query || '').trim();
    const tokens = tokenize(q);
    const cveMatch = q.match(CVE_ID_REGEX)?.[0]?.toUpperCase() || null;
    const ipMatch = q.match(IPV4_REGEX)?.[0] || null;
    const mitreMatch = q.match(MITRE_ID_REGEX)?.[0]?.toUpperCase() || null;

    const [allThreats, allCves, allPredictions, allVulns, allLogs] = await Promise.all([
        dataStore.threats.findAll({ limit: 400 }),
        dataStore.cves.findFiltered({ limit: 250 }),
        dataStore.predictions.findRecent(60),
        dataStore.vulnerabilities.findAll(),
        dataStore.logs.findRecent(40),
    ]);

    const exactKey = cveMatch || ipMatch || mitreMatch || '';

    const matchedThreats = allThreats
        .map((t) => ({
            doc: t,
            score: scoreMatch(
                `${t.type} ${t.indicator} ${t.source_ip} ${t.country} ${t.severity} ${t.source} ${t.malwareFamily} ${(t.tags || []).join(' ')}`,
                tokens,
                exactKey
            ),
        }))
        .filter((x) => x.score > 0)
        .sort((a, b) => b.score - a.score)
        .slice(0, 8)
        .map((x) => x.doc);

    let matchedCves = allCves
        .map((c) => ({
            doc: c,
            score: scoreMatch(
                `${c.cveId} ${c.title} ${c.description} ${c.severity} ${c.kevVendor} ${c.kevProduct} ${c.isKev ? 'kev' : ''}`,
                tokens,
                exactKey
            ),
        }))
        .filter((x) => x.score > 0)
        .sort((a, b) => b.score - a.score)
        .slice(0, 6)
        .map((x) => x.doc);

    // On-demand NVD lookup if user asked about a specific CVE not yet cached locally
    let liveNvdLookup = null;
    if (cveMatch && !matchedCves.some((c) => c.cveId.toUpperCase() === cveMatch)) {
        try {
            const nvdRes = await axios.get('https://services.nvd.nist.gov/rest/json/cves/2.0', {
                params: { cveId: cveMatch },
                timeout: 4500,
                headers: { 'User-Agent': 'CyberShield-CTI/1.0' },
            });
            const vuln = nvdRes.data?.vulnerabilities?.[0]?.cve;
            if (vuln) {
                const descObj = (vuln.descriptions || []).find((d) => d.lang === 'en') || vuln.descriptions?.[0];
                const v3 = (vuln.metrics?.cvssMetricV31 || vuln.metrics?.cvssMetricV30 || [{}])[0]?.cvssData || {};
                liveNvdLookup = {
                    cveId: vuln.id,
                    title: `${vuln.id} (Live NVD Lookup)`,
                    description: descObj?.value || 'No description provided.',
                    cvssScore: typeof v3.baseScore === 'number' ? v3.baseScore : null,
                    severity: String(v3.baseSeverity || 'unknown').toLowerCase(),
                    isKev: false,
                    source: 'NVD Live Lookup',
                    dataOrigin: 'live',
                };
                matchedCves = [liveNvdLookup, ...matchedCves].slice(0, 6);
            }
        } catch {
            // Network unavailable or NVD rate-limited; proceed honestly using stored records
        }
    }

    const matchedPredictions = allPredictions
        .map((p) => ({
            doc: p,
            score: scoreMatch(
                `${p.targetValue} ${p.cveId || ''} ${p.predictionCategory} ${p.riskLevel} ${p.explanation}`,
                tokens,
                exactKey
            ),
        }))
        .filter((x) => x.score > 0)
        .sort((a, b) => b.score - a.score)
        .slice(0, 5)
        .map((x) => x.doc);

    const matchedVulns = allVulns
        .map((v) => ({
            doc: v,
            score: scoreMatch(`${v.system_name} ${v.weakness_type} ${v.risk_level} ${v.description}`, tokens, exactKey),
        }))
        .filter((x) => x.score > 0)
        .sort((a, b) => b.score - a.score)
        .slice(0, 5)
        .map((x) => x.doc);

    const mitreTechniques = intelService.browseMitre({ type: 'techniques', q: mitreMatch || tokens.slice(0, 2).join(' '), limit: 4 }).items;
    const mitreActors = intelService.browseMitre({ type: 'actors', q: mitreMatch || tokens[0] || '', limit: 3 }).items;
    const mitreMalware = intelService.browseMitre({ type: 'malware', q: mitreMatch || tokens[0] || '', limit: 3 }).items;

    return {
        entities: { cveMatch, ipMatch, mitreMatch },
        stats: {
            totalThreats: allThreats.length,
            activeThreats: allThreats.filter((t) => t.status !== 'resolved').length,
            liveThreats: allThreats.filter((t) => t.dataOrigin === 'live').length,
            highSeverityThreats: allThreats.filter((t) => t.status !== 'resolved' && t.severity === 'high').length,
            totalCves: allCves.length,
            kevCount: allCves.filter((c) => c.isKev).length,
            totalVulns: allVulns.length,
            totalPredictions: allPredictions.length,
            recentLogsCount: allLogs.length,
        },
        allThreats,
        allCves,
        allVulns,
        allPredictions,
        matchedThreats,
        matchedCves,
        matchedPredictions,
        matchedVulns,
        mitreTechniques,
        mitreActors,
        mitreMalware,
    };
}

function buildCitations(evidence) {
    const citations = [];

    for (const t of evidence.matchedThreats.slice(0, 4)) {
        citations.push({
            sourceType: 'threat',
            id: String(t._id || t.source_ip),
            title: `${t.type}: ${t.indicator || t.source_ip}`,
            detail: `${t.severity} severity • ${t.country || 'Unknown'} • source: ${t.source || 'Manual'} (${t.dataOrigin || 'manual'})`,
        });
    }
    for (const c of evidence.matchedCves.slice(0, 4)) {
        citations.push({
            sourceType: 'cve',
            id: c.cveId,
            title: `${c.cveId}${c.isKev ? ' [CISA KEV]' : ''}`,
            detail: `Severity: ${c.severity}${c.cvssScore !== null && c.cvssScore !== undefined ? ` (${c.cvssScore})` : ''} • ${c.source}`,
            url: `https://nvd.nist.gov/vuln/detail/${c.cveId}`,
        });
    }
    for (const p of evidence.matchedPredictions.slice(0, 3)) {
        citations.push({
            sourceType: 'prediction',
            id: String(p._id),
            title: `ML Scan: ${p.targetValue}`,
            detail: `${p.predictionCategory} (${Math.round((p.probability || 0) * 100)}%, ${p.riskLevel}, ${p.modelVersion})`,
        });
    }
    for (const m of evidence.mitreTechniques.slice(0, 3)) {
        citations.push({
            sourceType: 'mitre',
            id: m.id,
            title: `MITRE ${m.id}: ${m.name}`,
            detail: `Tactics: ${(m.tactics || []).join(', ') || 'enterprise'}`,
            url: m.url,
        });
    }

    return citations;
}

async function tryGeminiSynthesis(promptText, evidence) {
    const apiKey = (process.env.GEMINI_API_KEY || '').trim();
    if (!apiKey) return null;

    const contextBundle = {
        platformStats: evidence.stats,
        matchedThreats: evidence.matchedThreats.map((t) => ({
            id: t._id,
            type: t.type,
            indicator: t.indicator || t.source_ip,
            severity: t.severity,
            status: t.status,
            country: t.country,
            source: t.source,
            dataOrigin: t.dataOrigin,
            malwareFamily: t.malwareFamily,
        })),
        matchedCves: evidence.matchedCves.map((c) => ({
            cveId: c.cveId,
            severity: c.severity,
            cvssScore: c.cvssScore,
            isKev: c.isKev,
            vendor: c.kevVendor,
            product: c.kevProduct,
            requiredAction: c.requiredAction,
            description: String(c.description || '').slice(0, 320),
            source: c.source,
        })),
        matchedPredictions: evidence.matchedPredictions.map((p) => ({
            target: p.targetValue,
            category: p.predictionCategory,
            probability: p.probability,
            riskLevel: p.riskLevel,
            modelVersion: p.modelVersion,
            recommendedAction: p.recommendedAction,
        })),
        matchedMitreTechniques: evidence.mitreTechniques.map((m) => ({
            id: m.id,
            name: m.name,
            tactics: m.tactics,
            url: m.url,
        })),
    };

    try {
        const res = await axios.post(
            'https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent',
            {
                systemInstruction: {
                    parts: [
                        {
                            text: 'You are the CyberShield AI Cybersecurity Analyst. Answer concisely using ONLY the retrieved CyberShield database records and MITRE ATT&CK references provided in context. Never invent threat actors, CVEs, IP addresses, or incidents. Always cite matching record IDs or data sources, and distinguish live feeds from demo seed records when relevant.',
                        },
                    ],
                },
                contents: [
                    {
                        role: 'user',
                        parts: [
                            {
                                text: `User Question: ${promptText}\n\nRetrieved Evidence Context (JSON):\n${JSON.stringify(contextBundle)}`,
                            },
                        ],
                    },
                ],
                generationConfig: {
                    temperature: 0.2,
                    maxOutputTokens: 650,
                },
            },
            {
                params: { key: apiKey },
                timeout: 12000,
            }
        );

        const text = res.data?.candidates?.[0]?.content?.parts?.[0]?.text;
        return text ? text.trim() : null;
    } catch {
        return null;
    }
}

function buildGroundedReply(query, mode, evidence) {
    const q = query.toLowerCase();
    const { stats, entities, allThreats, allCves, matchedThreats, matchedCves, matchedPredictions, matchedVulns } = evidence;

    const activeThreats = allThreats.filter((t) => t.status !== 'resolved');
    const ipFreq = {};
    for (const t of activeThreats) {
        if (t.source_ip && t.source_ip !== '0.0.0.0') {
            ipFreq[t.source_ip] = (ipFreq[t.source_ip] || 0) + 1;
        }
    }
    const repeatingIps = Object.entries(ipFreq).filter(([, c]) => c >= 3).map(([ip, c]) => `${ip} (${c}x)`);

    // 1. Explicit CVE explanation
    if (mode === 'cve' || entities.cveMatch) {
        if (entities.cveMatch) {
            const cve = matchedCves.find((c) => c.cveId.toUpperCase() === entities.cveMatch);
            if (!cve) {
                return `No record for ${entities.cveMatch} was found in CyberShield's stored NVD/CISA KEV feeds (and live NVD lookup could not retrieve it right now). Run a feed sync or check the exact CVE identifier before taking remediation steps.`;
            }
            const mitre = intelService.mapRecordToMitreTechniques(`cve- ${cve.title || ''} ${cve.description || ''}`);
            return [
                `CVE Analysis: ${cve.cveId} (${cve.source})`,
                `- Severity / CVSS: ${String(cve.severity).toUpperCase()}${cve.cvssScore !== null && cve.cvssScore !== undefined ? ` (${cve.cvssScore})` : ''}`,
                `- CISA KEV Status: ${cve.isKev ? `YES — Known Exploited (${cve.kevVendor || ''} ${cve.kevProduct || ''}, due ${cve.kevDueDate || 'N/A'}, ransomware=${cve.ransomwareUse || 'Unknown'})` : 'Not listed in cached CISA KEV catalog'}`,
                `- Summary: ${cve.description || cve.title || 'No description stored.'}`,
                mitre.length ? `- Mapped MITRE ATT&CK: ${mitre.map((m) => `${m.techniqueId} (${m.name})`).join(', ')}` : null,
                cve.requiredAction ? `- Recommended Remediation: ${cve.requiredAction}` : `- Recommended Action: Prioritize patch validation if exposed on public-facing assets.`,
            ]
                .filter(Boolean)
                .join('\n');
        }
    }

    // 2. Incident Summarization / Executive Briefing
    if (mode === 'summary' || q.includes('summarize') || q.includes('summary') || q.includes('incident') || q.includes('brief')) {
        const highActive = activeThreats.filter((t) => t.severity === 'high');
        const kevList = allCves.filter((c) => c.isKev).slice(0, 3);
        return [
            `CyberShield Incident & Exposure Summary (Grounded in Live DB):`,
            `- Threat Telemetry: ${stats.totalThreats} stored indicators (${stats.activeThreats} active, ${stats.highSeverityThreats} high severity, ${stats.liveThreats} from live OSINT feeds).`,
            highActive.length
                ? `- Priority Active Threats: ${highActive.slice(0, 4).map((t) => `${t.type} [${t.indicator || t.source_ip}, ${t.country || 'Unknown'}, ${t.source}]`).join('; ')}.`
                : `- Priority Active Threats: Zero active high-severity alerts currently open.`,
            repeatingIps.length
                ? `- Repeating Source IPs (>=3 hits): ${repeatingIps.slice(0, 5).join(', ')}`
                : `- Repeating Source IPs: None exceeding threshold.`,
            `- Vulnerabilities & KEVs: ${stats.totalVulns} internal findings logged; ${stats.kevCount} CISA KEV records out of ${stats.totalCves} tracked CVEs${kevList.length ? ` (e.g., ${kevList.map((k) => k.cveId).join(', ')})` : ''}.`,
            `- AI Scans Recorded: ${stats.totalPredictions} ML predictions stored.`,
        ].join('\n');
    }

    // 3. Natural-Language Search Results
    if (mode === 'search' || q.startsWith('search ') || q.startsWith('find ') || q.startsWith('list ')) {
        const parts = [`Evidence Search Results for "${query}":`];
        if (matchedThreats.length) {
            parts.push(
                `Threats (${matchedThreats.length} matches):\n` +
                matchedThreats.slice(0, 5).map((t) => `• ${t.type} | ${t.indicator || t.source_ip} | ${t.severity} | ${t.source} (${t.dataOrigin || 'manual'})`).join('\n')
            );
        }
        if (matchedCves.length) {
            parts.push(
                `CVEs / CISA KEV (${matchedCves.length} matches):\n` +
                matchedCves.slice(0, 4).map((c) => `• ${c.cveId} | ${c.severity}${c.isKev ? ' [KEV]' : ''} | ${String(c.description || c.title || '').slice(0, 120)}`).join('\n')
            );
        }
        if (matchedPredictions.length) {
            parts.push(
                `AI Predictions (${matchedPredictions.length} matches):\n` +
                matchedPredictions.slice(0, 3).map((p) => `• ${p.targetValue} -> ${p.predictionCategory} (${Math.round((p.probability || 0) * 100)}%, ${p.riskLevel})`).join('\n')
            );
        }
        if (parts.length === 1) {
            parts.push('No matching records found in stored threats, CVEs, predictions, or internal vulnerabilities for those terms.');
        }
        return parts.join('\n\n');
    }

    // 4. Preserve & enrich classic status / IP / DDoS / recommendations queries
    if (q.includes('safe') || q.includes('status') || q.includes('system')) {
        const criticalRisk = stats.highSeverityThreats > 2 || repeatingIps.length > 0;
        return [
            criticalRisk
                ? `System Status: HEIGHTENED / CRITICAL — ${stats.highSeverityThreats} active high-severity threats and ${repeatingIps.length} repeating IPs detected.`
                : `System Status: STABLE — ${stats.activeThreats} active threats monitored (${stats.highSeverityThreats} high severity).`,
            `Data Breakdown: ${stats.liveThreats} live OSINT feed records out of ${stats.totalThreats} total stored threats; ${stats.kevCount} tracked CISA KEV CVEs.`,
            repeatingIps.length ? `Flagged Repeating IPs: ${repeatingIps.join(', ')}` : null,
        ].filter(Boolean).join('\n');
    }

    if (q.includes('ip') || q.includes('block') || entities.ipMatch) {
        if (entities.ipMatch && matchedThreats.length) {
            return `Found ${matchedThreats.length} record(s) matching ${entities.ipMatch}:\n` +
                matchedThreats.map((t) => `• ${t.type} (${t.severity}, status=${t.status}, country=${t.country || 'Unknown'}, source=${t.source})`).join('\n') +
                `\nRecommended Action: Verify logs for ${entities.ipMatch}; administrators can apply a simulated block only after review.`;
        }
        return repeatingIps.length
            ? `Suspicious repeating IPs detected: ${repeatingIps.slice(0, 5).join(', ')}. Review in Command Center before applying administrator-approved blocks.`
            : 'No suspicious repeating IP patterns currently exceed threshold in active threats.';
    }

    if (q.includes('recommend') || q.includes('action') || q.includes('fix')) {
        const topKev = allCves.filter((c) => c.isKev).slice(0, 2);
        return [
            'Evidence-Based Security Recommendations:',
            repeatingIps.length
                ? `1. Investigate & contain repeating source IPs (${repeatingIps.slice(0, 3).join(', ')}) with admin approval.`
                : '1. Continue monitoring active ingress IPs; no repeating IP spikes right now.',
            stats.highSeverityThreats > 0
                ? `2. Triage ${stats.highSeverityThreats} active high-severity threat alert(s) in Command Center / Threats.`
                : '2. Zero active high-severity alerts pending triage.',
            topKev.length
                ? `3. Verify patch coverage for CISA KEV advisories (${topKev.map((c) => c.cveId).join(', ')}).`
                : '3. Keep NVD/CISA KEV feeds synced regularly.',
            stats.totalVulns > 0
                ? `4. Review ${stats.totalVulns} logged internal vulnerability report(s).`
                : '4. No pending internal vulnerability reports.',
        ].join('\n');
    }

    // 5. Fallback general RAG response citing whatever matched, or honest empty state
    if (matchedThreats.length || matchedCves.length || matchedPredictions.length || matchedVulns.length || evidence.mitreTechniques.length) {
        const lines = [`Retrieved Evidence Summary (${stats.activeThreats} active threats, ${stats.kevCount} CISA KEV CVEs in store):`];
        if (matchedThreats.length) {
            lines.push(`- Matching Threats (${matchedThreats.length}): ${matchedThreats.slice(0, 3).map((t) => `${t.type} [${t.indicator || t.source_ip}, ${t.severity}]`).join('; ')}`);
        }
        if (matchedCves.length) {
            lines.push(`- Matching CVEs (${matchedCves.length}): ${matchedCves.slice(0, 3).map((c) => `${c.cveId} (${c.severity}${c.isKev ? ', KEV' : ''})`).join('; ')}`);
        }
        if (matchedPredictions.length) {
            lines.push(`- Matching ML Scans (${matchedPredictions.length}): ${matchedPredictions.slice(0, 2).map((p) => `${p.targetValue}: ${p.predictionCategory} (${Math.round(p.probability * 100)}%)`).join('; ')}`);
        }
        if (evidence.mitreTechniques.length) {
            lines.push(`- Related MITRE ATT&CK: ${evidence.mitreTechniques.slice(0, 3).map((m) => `${m.id} ${m.name}`).join('; ')}`);
        }
        return lines.join('\n');
    }

    return `CyberShield RAG Analyst is monitoring ${stats.totalThreats} stored threats (${stats.liveThreats} live OSINT), ${stats.totalCves} CVEs (${stats.kevCount} CISA KEV), and ${stats.totalPredictions} ML predictions. Ask about system status, suspicious IPs, any CVE-YYYY-NNNN ID, MITRE technique/actor, incident summary, or threat report generation.`;
}

async function investigate({ query, mode = 'auto' }) {
    const cleanQuery = String(query || '').trim();
    const evidence = await retrieveEvidence(cleanQuery);
    const citations = buildCitations(evidence);

    const geminiText = await tryGeminiSynthesis(cleanQuery, evidence);
    const engine = geminiText ? 'gemini-rag' : 'grounded-rag';
    const reply = geminiText || buildGroundedReply(cleanQuery, mode, evidence);

    return {
        reply,
        engine,
        citations,
        stats: evidence.stats,
        matchedCounts: {
            threats: evidence.matchedThreats.length,
            cves: evidence.matchedCves.length,
            predictions: evidence.matchedPredictions.length,
            vulnerabilities: evidence.matchedVulns.length,
            mitreTechniques: evidence.mitreTechniques.length,
        },
        generatedAt: new Date().toISOString(),
    };
}

async function generateThreatReport({ requestedBy = 'analyst' } = {}) {
    const [overview, enhancedCves, threats, vulns, predictions] = await Promise.all([
        intelService.getOverview(),
        intelService.getEnhancedCves({ limit: 15 }),
        dataStore.threats.findAll({ limit: 100 }),
        dataStore.vulnerabilities.findAll(),
        dataStore.predictions.findRecent(20),
    ]);

    const activeHigh = threats.filter((t) => t.status !== 'resolved' && t.severity === 'high');
    const topKevs = (enhancedCves.records || []).filter((c) => c.isKev).slice(0, 5);
    const topMitre = (overview.mitreMappings || []).slice(0, 6);
    const topMalware = (overview.malwareIntel || []).slice(0, 5);
    const pendingVulns = vulns.filter((v) => v.status !== 'mitigated');
    const generatedAt = new Date().toISOString();

    const mdLines = [
        `# CyberShield Threat Intelligence & Incident Report`,
        `- **Generated At (UTC)**: ${generatedAt}`,
        `- **Requested By**: ${requestedBy}`,
        `- **Datastore Mode**: ${dataStore.isMongoConnected() ? 'MongoDB Atlas' : 'Standalone Fallback Store'}`,
        ``,
        `## 1. Executive Summary`,
        `- **Stored Threat Indicators**: ${overview.summary.totalThreats} (${overview.summary.liveThreats} from live OSINT feeds)`,
        `- **Active High-Severity Threats**: ${activeHigh.length}`,
        `- **Tracked CVEs**: ${overview.summary.totalCves} (${overview.summary.kevCves} CISA KEV, ${overview.summary.criticalCves} Critical CVSS)`,
        `- **Open Internal Vulnerabilities**: ${pendingVulns.length}`,
        `- **Recorded AI Predictions**: ${predictions.length}`,
        ``,
        `## 2. Mapped MITRE ATT&CK Techniques (Evidence-Backed)`,
        topMitre.length
            ? topMitre.map((m) => `- **${m.techniqueId} — ${m.name}** (${m.hitCount} hits): ${m.evidenceReason} ([Reference](${m.url}))`).join('\n')
            : `- No MITRE technique correlations in current store.`,
        ``,
        `## 3. Observed Malware Intelligence`,
        topMalware.length
            ? topMalware.map((mw) => `- **${mw.family}**: ${mw.iocCount} IOCs (${mw.activeCount} active), sources: ${mw.sources.join(', ')}${mw.mitre ? ` — MITRE ${mw.mitre.id}` : ''}`).join('\n')
            : `- No named malware families recorded in active store.`,
        ``,
        `## 4. Priority CISA KEV / Critical CVEs`,
        topKevs.length
            ? topKevs.map((c) => `- **${c.cveId}** (Priority ${c.priorityScore}/100, CVSS ${c.cvssScore ?? 'N/A'}, Vendor: ${c.kevVendor || 'N/A'}): ${c.requiredAction || String(c.description || '').slice(0, 140)}`).join('\n')
            : `- No cached CISA KEV records loaded yet. Run feed synchronization to fetch latest KEVs.`,
        ``,
        `## 5. Active High-Severity Threats`,
        activeHigh.length
            ? activeHigh.slice(0, 10).map((t) => `- **${t.type}** | \`${t.indicator || t.source_ip}\` | ${t.country || 'Unknown'} | Source: ${t.source} (${t.dataOrigin || 'manual'})`).join('\n')
            : `- Zero active high-severity threat records open.`,
        ``,
        `> *Provenance Note: All figures above are queried directly from CyberShield's stored databases and official MITRE ATT&CK STIX / NVD / CISA KEV datasets.*`,
    ];

    return {
        generatedAt,
        summary: overview.summary,
        reportMarkdown: mdLines.join('\n'),
        sections: {
            activeHighCount: activeHigh.length,
            topMitre,
            topMalware,
            topKevs,
            pendingVulnsCount: pendingVulns.length,
            recentAiPredictionsCount: predictions.length,
        },
    };
}

module.exports = {
    investigate,
    generateThreatReport,
};
