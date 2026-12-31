const axios = require('axios');
const net = require('net');
const dataStore = require('../utils/dataStore');
const { recordActivity } = require('../utils/activityLogger');

const DEFAULT_TIMEOUT_MS = 15000;
const REFRESH_MINUTES = Math.max(5, Number(process.env.FEED_REFRESH_MINUTES) || 30);

// Lightweight country-centroid lookup so real feed IOCs render on Leaflet without hammering GeoIP APIs
const COUNTRY_CENTROIDS = {
    US: { name: 'United States', lat: 37.0902, lon: -95.7129 },
    CN: { name: 'China', lat: 35.8617, lon: 104.1954 },
    RU: { name: 'Russia', lat: 61.524, lon: 105.3188 },
    DE: { name: 'Germany', lat: 51.1657, lon: 10.4515 },
    GB: { name: 'United Kingdom', lat: 55.3781, lon: -3.436 },
    FR: { name: 'France', lat: 46.2276, lon: 2.2137 },
    NL: { name: 'Netherlands', lat: 52.1326, lon: 5.2913 },
    IN: { name: 'India', lat: 20.5937, lon: 78.9629 },
    BR: { name: 'Brazil', lat: -14.235, lon: -51.9253 },
    JP: { name: 'Japan', lat: 36.2048, lon: 138.2529 },
    KR: { name: 'South Korea', lat: 35.9078, lon: 127.7669 },
    CA: { name: 'Canada', lat: 56.1304, lon: -106.3468 },
    AU: { name: 'Australia', lat: -25.2744, lon: 133.7751 },
    SG: { name: 'Singapore', lat: 1.3521, lon: 103.8198 },
    HK: { name: 'Hong Kong', lat: 22.3193, lon: 114.1694 },
    UA: { name: 'Ukraine', lat: 48.3794, lon: 31.1656 },
    PL: { name: 'Poland', lat: 51.9194, lon: 19.1451 },
    TR: { name: 'Turkey', lat: 38.9637, lon: 35.2433 },
    VN: { name: 'Vietnam', lat: 14.0583, lon: 108.2772 },
    ID: { name: 'Indonesia', lat: -0.7893, lon: 113.9213 },
    IR: { name: 'Iran', lat: 32.4279, lon: 53.688 },
    RO: { name: 'Romania', lat: 45.9432, lon: 24.9668 },
    SE: { name: 'Sweden', lat: 60.1282, lon: 18.6435 },
    FI: { name: 'Finland', lat: 61.9241, lon: 25.7482 },
    CH: { name: 'Switzerland', lat: 46.8182, lon: 8.2275 },
    ZA: { name: 'South Africa', lat: -30.5595, lon: 22.9375 },
    IT: { name: 'Italy', lat: 41.8719, lon: 12.5674 },
    ES: { name: 'Spain', lat: 40.4637, lon: -3.7492 },
    LT: { name: 'Lithuania', lat: 55.1694, lon: 23.8813 },
    BG: { name: 'Bulgaria', lat: 42.7339, lon: 25.4858 },
};

function resolveCountryCoords(countryCode, countryName) {
    const code = String(countryCode || '').trim().toUpperCase();
    if (code && COUNTRY_CENTROIDS[code]) {
        return {
            country: countryName || COUNTRY_CENTROIDS[code].name,
            lat: COUNTRY_CENTROIDS[code].lat,
            lon: COUNTRY_CENTROIDS[code].lon,
        };
    }
    return { country: countryName || code || 'Unknown', lat: 0, lon: 0 };
}

function sleep(ms) {
    return new Promise((resolve) => setTimeout(resolve, ms));
}

async function fetchWithRetry(requestConfig, retries = 2) {
    let lastErr;
    for (let attempt = 0; attempt <= retries; attempt += 1) {
        try {
            return await axios({
                timeout: DEFAULT_TIMEOUT_MS,
                ...requestConfig,
                headers: {
                    'User-Agent': 'CyberShield-CTI/1.0',
                    ...(requestConfig.headers || {}),
                },
            });
        } catch (err) {
            lastErr = err;
            const status = err.response?.status;
            const retryable = !status || status === 429 || status >= 500;
            if (!retryable || attempt === retries) break;
            const retryAfterSec = Number(err.response?.headers?.['retry-after']) || (attempt + 1) * 2;
            await sleep(Math.min(retryAfterSec, 10) * 1000);
        }
    }
    throw lastErr;
}

async function collectFeodoTracker() {
    const res = await fetchWithRetry({
        method: 'GET',
        url: 'https://feodotracker.abuse.ch/downloads/ipblocklist.json',
    });
    const rows = Array.isArray(res.data) ? res.data : [];
    const slice = rows.slice(0, 60);

    const normalized = slice
        .filter((r) => r.ip_address && net.isIP(String(r.ip_address)))
        .map((r) => {
            const geo = resolveCountryCoords(r.country);
            const isOnline = String(r.status).toLowerCase() === 'online';
            const malware = r.malware || 'Botnet C2';
            return {
                type: `Botnet C2 (${malware})`,
                severity: isOnline ? 'high' : 'medium',
                source_ip: String(r.ip_address),
                indicator: String(r.ip_address),
                indicatorType: 'ip',
                ...geo,
                status: 'active',
                source: 'Feodo Tracker (abuse.ch)',
                dataOrigin: 'live',
                confidence: isOnline ? 92 : 78,
                malwareFamily: malware,
                tags: ['botnet', 'c2', String(r.status || 'unknown')],
                dedupeKey: `feodo:${r.ip_address}`,
                firstSeen: r.first_seen ? new Date(r.first_seen) : new Date(),
                lastSeen: r.last_online ? new Date(r.last_online) : new Date(),
                timestamp: r.last_online ? new Date(r.last_online) : new Date(),
            };
        });

    const { inserted, deduplicated } = await dataStore.threats.upsertBatchByDedupeKey(normalized);
    return { fetched: slice.length, inserted, deduplicated };
}

async function collectPhishStats() {
    const res = await fetchWithRetry({
        method: 'GET',
        url: 'https://phishstats.info:2096/api/phishing?_sort=-id&_size=30',
    });
    const rows = Array.isArray(res.data) ? res.data : [];

    const normalized = rows
        .filter((r) => r.url)
        .map((r) => {
            const ip = r.ip && net.isIP(String(r.ip)) ? String(r.ip) : '0.0.0.0';
            const geo = resolveCountryCoords(r.countrycode, r.countryname);
            const score = Number(r.score) || 5;
            const severity = score >= 7 ? 'high' : score >= 4 ? 'medium' : 'low';
            return {
                type: 'Phishing URL',
                severity,
                source_ip: ip,
                indicator: String(r.url).slice(0, 300),
                indicatorType: 'url',
                ...geo,
                status: 'active',
                source: 'PhishStats',
                dataOrigin: 'live',
                confidence: Math.min(95, Math.max(55, Math.round(score * 10))),
                malwareFamily: 'Phishing',
                tags: ['phishing', r.tld || 'web'].filter(Boolean),
                dedupeKey: `phishstats:${r.id || r.url}`,
                firstSeen: r.date ? new Date(r.date) : new Date(),
                lastSeen: r.date ? new Date(r.date) : new Date(),
                timestamp: r.date ? new Date(r.date) : new Date(),
            };
        });

    const { inserted, deduplicated } = await dataStore.threats.upsertBatchByDedupeKey(normalized);
    return { fetched: rows.length, inserted, deduplicated };
}

async function collectOpenPhish() {
    const res = await fetchWithRetry({
        method: 'GET',
        url: 'https://openphish.com/feed.txt',
        responseType: 'text',
    });
    const lines = String(res.data || '')
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter((l) => l.startsWith('http'))
        .slice(0, 30);

    const normalized = lines.map((url) => ({
        type: 'Phishing',
        severity: 'medium',
        source_ip: '0.0.0.0',
        indicator: url.slice(0, 300),
        indicatorType: 'url',
        country: 'Unknown',
        lat: 0,
        lon: 0,
        status: 'active',
        source: 'OpenPhish',
        dataOrigin: 'live',
        confidence: 82,
        malwareFamily: 'Phishing',
        tags: ['phishing', 'openphish'],
        dedupeKey: `openphish:${url}`,
        firstSeen: new Date(),
        lastSeen: new Date(),
        timestamp: new Date(),
    }));

    const { inserted, deduplicated } = await dataStore.threats.upsertBatchByDedupeKey(normalized);
    return { fetched: lines.length, inserted, deduplicated };
}

async function collectUrlhaus() {
    const authKey = (process.env.ABUSECH_AUTH_KEY || '').trim();
    if (!authKey) {
        return { unconfigured: true, reason: 'Set ABUSECH_AUTH_KEY (free from auth.abuse.ch) to enable URLhaus.' };
    }

    const res = await fetchWithRetry({
        method: 'GET',
        url: 'https://urlhaus-api.abuse.ch/v1/urls/recent/limit/40/',
        headers: { 'Auth-Key': authKey },
    });
    const rows = Array.isArray(res.data?.urls) ? res.data.urls : [];

    const normalized = rows.map((r) => ({
        type: `Malicious URL (${r.threat || 'malware_download'})`,
        severity: r.url_status === 'online' ? 'high' : 'medium',
        source_ip: r.host && net.isIP(r.host) ? r.host : '0.0.0.0',
        indicator: String(r.url || '').slice(0, 300),
        indicatorType: 'url',
        country: 'Unknown',
        lat: 0,
        lon: 0,
        status: 'active',
        source: 'URLhaus (abuse.ch)',
        dataOrigin: 'live',
        confidence: r.url_status === 'online' ? 92 : 75,
        malwareFamily: r.threat || 'malware',
        tags: Array.isArray(r.tags) ? r.tags : [],
        dedupeKey: `urlhaus:${r.id || r.url}`,
        firstSeen: r.date_added ? new Date(r.date_added) : new Date(),
        lastSeen: r.date_added ? new Date(r.date_added) : new Date(),
        timestamp: r.date_added ? new Date(r.date_added) : new Date(),
    }));

    const { inserted, deduplicated } = await dataStore.threats.upsertBatchByDedupeKey(normalized);
    return { fetched: rows.length, inserted, deduplicated };
}

async function collectThreatFox() {
    const authKey = (process.env.ABUSECH_AUTH_KEY || '').trim();
    if (!authKey) {
        return { unconfigured: true, reason: 'Set ABUSECH_AUTH_KEY (free from auth.abuse.ch) to enable ThreatFox.' };
    }

    const res = await fetchWithRetry({
        method: 'POST',
        url: 'https://threatfox-api.abuse.ch/api/v1/',
        headers: { 'Auth-Key': authKey, 'Content-Type': 'application/json' },
        data: { query: 'get_iocs', days: 1 },
    });
    const rows = Array.isArray(res.data?.data) ? res.data.data.slice(0, 50) : [];

    const normalized = rows.map((r) => {
        const iocVal = String(r.ioc || '');
        const ipPart = iocVal.split(':')[0];
        const isIp = net.isIP(ipPart) > 0;
        const conf = Number(r.confidence_level) || 75;
        return {
            type: r.threat_type_desc || r.threat_type || 'Malware IOC',
            severity: conf >= 80 ? 'high' : conf >= 50 ? 'medium' : 'low',
            source_ip: isIp ? ipPart : '0.0.0.0',
            indicator: iocVal.slice(0, 300),
            indicatorType: isIp ? 'ip' : String(r.ioc_type || '').includes('url') ? 'url' : 'domain',
            country: 'Unknown',
            lat: 0,
            lon: 0,
            status: 'active',
            source: 'ThreatFox (abuse.ch)',
            dataOrigin: 'live',
            confidence: conf,
            malwareFamily: r.malware_printable || r.malware || '',
            tags: Array.isArray(r.tags) ? r.tags : [],
            dedupeKey: `threatfox:${r.id || iocVal}`,
            firstSeen: r.first_seen ? new Date(r.first_seen) : new Date(),
            lastSeen: r.last_seen ? new Date(r.last_seen) : new Date(),
            timestamp: r.first_seen ? new Date(r.first_seen) : new Date(),
        };
    });

    const { inserted, deduplicated } = await dataStore.threats.upsertBatchByDedupeKey(normalized);
    return { fetched: rows.length, inserted, deduplicated };
}

async function collectAlienVaultOtx() {
    const apiKey = (process.env.OTX_API_KEY || '').trim();
    if (!apiKey) {
        return { unconfigured: true, reason: 'Set OTX_API_KEY to enable AlienVault OTX pulses.' };
    }

    const res = await fetchWithRetry({
        method: 'GET',
        url: 'https://otx.alienvault.com/api/v1/pulses/subscribed?limit=5',
        headers: { 'X-OTX-API-KEY': apiKey },
    });
    const pulses = Array.isArray(res.data?.results) ? res.data.results : [];
    const normalized = [];

    for (const pulse of pulses) {
        const indicators = Array.isArray(pulse.indicators) ? pulse.indicators.slice(0, 10) : [];
        for (const ind of indicators) {
            const val = String(ind.indicator || '');
            const isIp = net.isIP(val) > 0;
            normalized.push({
                type: pulse.name ? `OTX: ${String(pulse.name).slice(0, 60)}` : 'OTX Pulse IOC',
                severity: 'medium',
                source_ip: isIp ? val : '0.0.0.0',
                indicator: val.slice(0, 300),
                indicatorType: isIp ? 'ip' : ind.type === 'URL' ? 'url' : 'domain',
                country: 'Unknown',
                lat: 0,
                lon: 0,
                status: 'active',
                source: 'AlienVault OTX',
                dataOrigin: 'live',
                confidence: 80,
                malwareFamily: (pulse.malware_families || [])[0] || '',
                tags: Array.isArray(pulse.tags) ? pulse.tags.slice(0, 5) : [],
                dedupeKey: `otx:${pulse.id}:${val}`,
                firstSeen: ind.created ? new Date(ind.created) : new Date(),
                lastSeen: new Date(),
                timestamp: ind.created ? new Date(ind.created) : new Date(),
            });
        }
    }

    const { inserted, deduplicated } = await dataStore.threats.upsertBatchByDedupeKey(normalized);
    return { fetched: normalized.length, inserted, deduplicated };
}

async function collectCisaKev() {
    const res = await fetchWithRetry({
        method: 'GET',
        url: 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
        timeout: 20000,
    });
    const vulns = Array.isArray(res.data?.vulnerabilities) ? res.data.vulnerabilities : [];
    const recent = [...vulns]
        .sort((a, b) => new Date(b.dateAdded) - new Date(a.dateAdded))
        .slice(0, 40);

    const items = recent.map((v) => ({
        cveId: v.cveID,
        title: v.vulnerabilityName || v.cveID,
        description: v.shortDescription || '',
        cvssScore: null,
        severity: v.knownRansomwareCampaignUse === 'Known' ? 'critical' : 'high',
        publishedAt: v.dateAdded ? new Date(v.dateAdded) : new Date(),
        lastModifiedAt: v.dateAdded ? new Date(v.dateAdded) : new Date(),
        isKev: true,
        kevVendor: v.vendorProject || '',
        kevProduct: v.product || '',
        kevDueDate: v.dueDate || '',
        requiredAction: v.requiredAction || '',
        ransomwareUse: v.knownRansomwareCampaignUse || 'Unknown',
        source: 'CISA KEV',
        dataOrigin: 'live',
        references: ['https://www.cisa.gov/known-exploited-vulnerabilities-catalog'],
    }));

    const { inserted, updated } = await dataStore.cves.upsertBatch(items);
    return { fetched: recent.length, inserted, deduplicated: updated };
}

async function collectNvdCves() {
    const headers = {};
    if (process.env.NVD_API_KEY) {
        headers.apiKey = process.env.NVD_API_KEY.trim();
    }
    const now = new Date();
    const sevenDaysAgo = new Date(now.getTime() - 7 * 24 * 60 * 60 * 1000);
    const fmt = (d) => d.toISOString().replace(/\.\d{3}Z$/, '.000Z');

    const res = await fetchWithRetry({
        method: 'GET',
        url: `https://services.nvd.nist.gov/rest/json/cves/2.0?pubStartDate=${encodeURIComponent(fmt(sevenDaysAgo))}&pubEndDate=${encodeURIComponent(fmt(now))}&resultsPerPage=25`,
        headers,
        timeout: 20000,
    });
    const list = Array.isArray(res.data?.vulnerabilities) ? res.data.vulnerabilities : [];

    const items = list.map((entry) => {
        const cve = entry.cve || {};
        const desc = (cve.descriptions || []).find((d) => d.lang === 'en')?.value || '';
        const metrics = cve.metrics || {};
        const v31 = metrics.cvssMetricV31?.[0]?.cvssData || metrics.cvssMetricV30?.[0]?.cvssData;
        const v2 = metrics.cvssMetricV2?.[0]?.cvssData;
        const score = v31?.baseScore ?? v2?.baseScore ?? null;
        const rawSev = (v31?.baseSeverity || metrics.cvssMetricV2?.[0]?.baseSeverity || 'unknown').toLowerCase();
        const severity = ['low', 'medium', 'high', 'critical'].includes(rawSev) ? rawSev : 'unknown';

        return {
            cveId: cve.id,
            title: cve.id,
            description: desc.slice(0, 800),
            cvssScore: score,
            severity,
            publishedAt: cve.published ? new Date(cve.published) : new Date(),
            lastModifiedAt: cve.lastModified ? new Date(cve.lastModified) : new Date(),
            source: 'NVD CVE API v2',
            dataOrigin: 'live',
            references: (cve.references || []).slice(0, 3).map((r) => r.url).filter(Boolean),
        };
    });

    const { inserted, updated } = await dataStore.cves.upsertBatch(items);
    return { fetched: list.length, inserted, deduplicated: updated };
}

const FEED_REGISTRY = [
    {
        feedId: 'feodo-tracker',
        name: 'Feodo Tracker Botnet C2',
        provider: 'abuse.ch',
        category: 'ioc',
        requiresKey: false,
        collector: collectFeodoTracker,
    },
    {
        feedId: 'phishstats',
        name: 'PhishStats Live Feed',
        provider: 'PhishStats',
        category: 'phishing',
        requiresKey: false,
        collector: collectPhishStats,
    },
    {
        feedId: 'openphish',
        name: 'OpenPhish Community Feed',
        provider: 'OpenPhish',
        category: 'phishing',
        requiresKey: false,
        collector: collectOpenPhish,
    },
    {
        feedId: 'cisa-kev',
        name: 'CISA Known Exploited Vulnerabilities',
        provider: 'CISA',
        category: 'vulnerability',
        requiresKey: false,
        collector: collectCisaKev,
    },
    {
        feedId: 'nvd-cve',
        name: 'NVD CVE v2 Recent',
        provider: 'NIST NVD',
        category: 'vulnerability',
        requiresKey: false,
        collector: collectNvdCves,
    },
    {
        feedId: 'urlhaus',
        name: 'URLhaus Malicious URLs',
        provider: 'abuse.ch',
        category: 'malware',
        requiresKey: true,
        collector: collectUrlhaus,
    },
    {
        feedId: 'threatfox',
        name: 'ThreatFox IOCs',
        provider: 'abuse.ch',
        category: 'ioc',
        requiresKey: true,
        collector: collectThreatFox,
    },
    {
        feedId: 'alienvault-otx',
        name: 'AlienVault OTX Pulses',
        provider: 'AT&T Alien Labs',
        category: 'ioc',
        requiresKey: true,
        collector: collectAlienVaultOtx,
    },
];

let syncInProgress = false;

async function runSingleFeed(def) {
    const attemptTime = new Date().toISOString();
    try {
        const result = await def.collector();
        if (result.unconfigured) {
            return await dataStore.feeds.upsertStatus({
                feedId: def.feedId,
                name: def.name,
                provider: def.provider,
                category: def.category,
                requiresKey: def.requiresKey,
                configured: false,
                status: 'unconfigured',
                lastAttemptAt: attemptTime,
                lastError: result.reason,
                itemsFetched: 0,
                itemsInserted: 0,
                itemsDeduplicated: 0,
                refreshIntervalMinutes: REFRESH_MINUTES,
            });
        }

        return await dataStore.feeds.upsertStatus({
            feedId: def.feedId,
            name: def.name,
            provider: def.provider,
            category: def.category,
            requiresKey: def.requiresKey,
            configured: true,
            status: 'healthy',
            lastAttemptAt: attemptTime,
            lastSuccessAt: new Date().toISOString(),
            lastError: '',
            itemsFetched: result.fetched || 0,
            itemsInserted: result.inserted || 0,
            itemsDeduplicated: result.deduplicated || 0,
            refreshIntervalMinutes: REFRESH_MINUTES,
        });
    } catch (err) {
        return await dataStore.feeds.upsertStatus({
            feedId: def.feedId,
            name: def.name,
            provider: def.provider,
            category: def.category,
            requiresKey: def.requiresKey,
            configured: true,
            status: 'error',
            lastAttemptAt: attemptTime,
            lastError: err.response?.status ? `HTTP ${err.response.status}: ${err.message}` : err.message,
            itemsFetched: 0,
            itemsInserted: 0,
            itemsDeduplicated: 0,
            refreshIntervalMinutes: REFRESH_MINUTES,
        });
    }
}

async function syncAllFeeds({ feedId, actor = 'scheduler' } = {}) {
    if (syncInProgress) {
        return { skipped: true, message: 'Feed synchronization already in progress' };
    }
    syncInProgress = true;
    try {
        const targets = feedId
            ? FEED_REGISTRY.filter((f) => f.feedId === feedId)
            : FEED_REGISTRY;

        if (!targets.length) {
            return { notFound: true, message: `Unknown feedId: ${feedId}` };
        }

        const results = [];
        for (const def of targets) {
            results.push(await runSingleFeed(def));
        }

        const totalInserted = results.reduce((sum, r) => sum + (r.itemsInserted || 0), 0);
        await recordActivity({
            activity: `Threat feeds synced (${targets.map((t) => t.feedId).join(', ')}): ${totalInserted} new records`,
            status: 'SYNCED',
            actor,
            level: 'info',
        });

        return { skipped: false, results };
    } finally {
        syncInProgress = false;
    }
}

let schedulerTimer = null;

function startFeedScheduler() {
    if (process.env.DISABLE_FEED_SCHEDULER === 'true' || schedulerTimer) {
        return;
    }
    const intervalMs = REFRESH_MINUTES * 60 * 1000;
    setTimeout(() => {
        syncAllFeeds({ actor: 'startup-scheduler' }).catch((err) => {
            console.error('[FEEDS] Initial sync error:', err.message);
        });
    }, 5000);

    schedulerTimer = setInterval(() => {
        syncAllFeeds({ actor: 'interval-scheduler' }).catch((err) => {
            console.error('[FEEDS] Scheduled sync error:', err.message);
        });
    }, intervalMs);
}

module.exports = {
    FEED_REGISTRY,
    syncAllFeeds,
    startFeedScheduler,
};
