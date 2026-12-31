import React, { useState, useEffect, useCallback } from 'react';
import {
    Radar,
    ShieldAlert,
    Bug,
    Users,
    Network,
    Search,
    ExternalLink,
    Globe,
    TrendingUp,
    Database,
    Cpu,
    CheckCircle2,
    Filter,
    Download,
} from 'lucide-react';
import {
    ResponsiveContainer,
    BarChart,
    Bar,
    XAxis,
    YAxis,
    CartesianGrid,
    Tooltip,
    Legend,
} from 'recharts';
import {
    getIntelOverview,
    getIocRelationships,
    getEnhancedCves,
    browseMitreCatalog,
    getThreats,
    predictVulnerability,
} from '../api';
import ThreatMap from '../components/ThreatMap';
import { exportToCsv, exportToJson } from '../utils/exportHelpers';

const TABS = [
    { id: 'mitre', label: 'MITRE ATT&CK' },
    { id: 'actors', label: 'Actors & Malware' },
    { id: 'relationships', label: 'IOC Relationships' },
    { id: 'cves', label: 'CVE & CISA KEV' },
    { id: 'trends', label: 'Trends & Geo Map' },
];

const SEVERITY_BADGE = {
    critical: 'bg-red-50 text-red-700 border-red-200',
    high: 'bg-orange-50 text-orange-700 border-orange-200',
    medium: 'bg-amber-50 text-amber-700 border-amber-200',
    low: 'bg-emerald-50 text-emerald-700 border-emerald-200',
    unknown: 'bg-slate-100 text-slate-600 border-slate-200',
};

const ThreatIntel = () => {
    const [activeTab, setActiveTab] = useState('mitre');
    const [overview, setOverview] = useState(null);
    const [threats, setThreats] = useState([]);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState('');

    const [catalogType, setCatalogType] = useState('techniques');
    const [catalogQuery, setCatalogQuery] = useState('');
    const [catalogResults, setCatalogResults] = useState(null);

    const [iocQuery, setIocQuery] = useState('');
    const [iocGraph, setIocGraph] = useState(null);
    const [loadingGraph, setLoadingGraph] = useState(false);

    const [cveFilter, setCveFilter] = useState({ q: '', severity: '', kevOnly: false, ransomwareOnly: false });
    const [cveData, setCveData] = useState({ summary: {}, records: [] });
    const [loadingCves, setLoadingCves] = useState(false);
    const [mlCveNote, setMlCveNote] = useState('');

    const loadInitial = useCallback(async () => {
        setError('');
        try {
            const [ovRes, threatsRes, iocRes, cveRes] = await Promise.all([
                getIntelOverview(),
                getThreats({ limit: 150 }),
                getIocRelationships({ limit: 80 }),
                getEnhancedCves({ limit: 60 }),
            ]);
            setOverview(ovRes.data);
            setThreats(threatsRes.data || []);
            setIocGraph(iocRes.data);
            setCveData(cveRes.data || { summary: {}, records: [] });
        } catch (err) {
            setError(err.userMessage || 'Unable to load threat intelligence workspace.');
        } finally {
            setLoading(false);
        }
    }, []);

    useEffect(() => {
        loadInitial();
    }, [loadInitial]);

    const runCatalogSearch = useCallback(async (typeVal, qVal) => {
        try {
            const res = await browseMitreCatalog({ type: typeVal, q: qVal, limit: 24 });
            setCatalogResults(res.data);
        } catch (err) {
            setError(err.userMessage || 'MITRE catalog query failed.');
        }
    }, []);

    useEffect(() => {
        if (activeTab === 'mitre' || activeTab === 'actors') {
            const nextType = activeTab === 'actors' && catalogType === 'techniques' ? 'actors' : catalogType;
            runCatalogSearch(nextType, catalogQuery);
        }
    }, [activeTab, catalogType, catalogQuery, runCatalogSearch]);

    const handleIocSearch = async (e) => {
        e.preventDefault();
        setLoadingGraph(true);
        try {
            const res = await getIocRelationships({ q: iocQuery.trim(), limit: 100 });
            setIocGraph(res.data);
        } catch (err) {
            setError(err.userMessage || 'IOC relationship query failed.');
        } finally {
            setLoadingGraph(false);
        }
    };

    const fetchCveList = async (overrides = {}) => {
        const next = { ...cveFilter, ...overrides };
        setCveFilter(next);
        setLoadingCves(true);
        try {
            const res = await getEnhancedCves({
                q: next.q || undefined,
                severity: next.severity || undefined,
                kevOnly: next.kevOnly ? 'true' : undefined,
                ransomwareOnly: next.ransomwareOnly ? 'true' : undefined,
                limit: 80,
            });
            setCveData(res.data || { summary: {}, records: [] });
        } catch (err) {
            setError(err.userMessage || 'Failed to filter CVEs.');
        } finally {
            setLoadingCves(false);
        }
    };

    const handleScoreCveWithMl = async (cve) => {
        setMlCveNote('');
        setError('');
        try {
            const res = await predictVulnerability({
                cve_id: cve.cveId,
                description: cve.description || cve.title || cve.cveId,
                is_kev: Boolean(cve.isKev),
            });
            setMlCveNote(
                `${cve.cveId} scored ${res.data.priority_level.toUpperCase()} (${Math.round(
                    res.data.high_critical_probability * 100
                )}% High/Critical probability) by ${res.data.model_name} (${res.data.model_version}).`
            );
            await fetchCveList();
        } catch (err) {
            setError(err.userMessage || 'ML scoring unavailable (ensure FastAPI ML service is running).');
        }
    };

    if (loading) {
        return (
            <div className="h-[60vh] flex items-center justify-center text-slate-500 gap-3 text-sm font-medium">
                <Radar className="animate-spin text-primary" />
                <span>Aggregating MITRE ATT&CK, Malware & CVE Intelligence...</span>
            </div>
        );
    }

    const summary = overview?.summary || {};
    const provenance = overview?.provenance || {};

    return (
        <div className="space-y-6">
            <header className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
                <div className="flex items-center gap-4">
                    <div className="p-3 rounded-2xl bg-blue-50 border border-blue-200 text-primary">
                        <Radar size={28} />
                    </div>
                    <div>
                        <h1 className="text-3xl font-black tracking-tight text-slate-900">Advanced Threat Intelligence</h1>
                        <p className="text-slate-500 text-sm mt-0.5">
                            Evidence-grounded MITRE ATT&CK mappings, actor/malware profiles, IOC clusters, CISA KEV & geo trends
                        </p>
                    </div>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                    <div className="px-3.5 py-2 rounded-xl bg-white border border-slate-200 text-xs text-slate-700 flex items-center gap-2">
                        <Database size={14} className="text-primary" />
                        <span>
                            {provenance.mitreSource || 'MITRE ATT&CK STIX 2.1'} ({provenance.mitreCounts?.techniques || 0}T /{' '}
                            {provenance.mitreCounts?.actors || 0}G / {provenance.mitreCounts?.malware || 0}S)
                        </span>
                    </div>
                    <button
                        type="button"
                        onClick={() => exportToJson('cybershield-intel-overview.json', overview)}
                        className="px-3.5 py-2 rounded-xl bg-white border border-slate-200 hover:bg-slate-50 text-xs font-bold text-slate-700 flex items-center gap-1.5 cursor-pointer"
                    >
                        <Download size={13} /> Export JSON
                    </button>
                </div>
            </header>

            {error && (
                <div className="p-4 rounded-xl bg-red-50 border border-red-200 text-red-700 text-sm font-semibold">
                    {error}
                </div>
            )}

            <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
                <KpiCard label="Live Feed Indicators" value={`${summary.liveThreats || 0} / ${summary.totalThreats || 0}`} sub="Verified live vs total stored" />
                <KpiCard label="Mapped MITRE Techniques" value={summary.mappedTechniqueCount || 0} sub="Matched from platform telemetry" />
                <KpiCard label="Malware Families" value={summary.observedMalwareFamilies || 0} sub="Observed across feeds" />
                <KpiCard label="CISA KEV / Total CVEs" value={`${summary.kevCves || 0} / ${summary.totalCves || 0}`} sub={`${summary.criticalCves || 0} Critical CVEs`} />
            </div>

            <div className="flex flex-wrap gap-2 border-b border-slate-200 pb-3">
                {TABS.map((t) => (
                    <button
                        key={t.id}
                        type="button"
                        onClick={() => setActiveTab(t.id)}
                        className={`px-4 py-2 rounded-xl text-xs font-bold uppercase tracking-wider transition-colors cursor-pointer ${
                            activeTab === t.id
                                ? 'bg-primary text-white shadow-sm'
                                : 'bg-white border border-slate-200 text-slate-600 hover:bg-slate-50'
                        }`}
                    >
                        {t.label}
                    </button>
                ))}
            </div>

            {activeTab === 'mitre' && (
                <div className="space-y-6">
                    <section className="space-y-4">
                        <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
                            <h2 className="text-lg font-bold text-slate-900 flex items-center gap-2">
                                <ShieldAlert size={18} className="text-primary" /> Observed MITRE ATT&CK Techniques
                            </h2>
                            <div className="flex flex-wrap gap-2">
                                {Object.entries(overview?.tacticCounts || {}).map(([tactic, cnt]) => (
                                    <span key={tactic} className="px-2.5 py-1 rounded-lg bg-white border border-slate-200 text-[11px] text-slate-700">
                                        {tactic}: <strong className="text-primary">{cnt}</strong>
                                    </span>
                                ))}
                            </div>
                        </div>

                        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
                            {(overview?.mitreMappings || []).map((m) => (
                                <div key={m.techniqueId} className="p-5 rounded-3xl card-gradient space-y-3">
                                    <div className="flex items-start justify-between gap-2">
                                        <div>
                                            <span className="font-mono text-xs font-bold text-primary">{m.techniqueId}</span>
                                            <h3 className="font-bold text-base text-slate-900">{m.name}</h3>
                                        </div>
                                        <span className="px-2.5 py-1 rounded-full bg-blue-50 text-primary border border-blue-200 text-xs font-bold">
                                            {m.hitCount} hits
                                        </span>
                                    </div>
                                    <p className="text-xs text-slate-600">{m.evidenceReason}</p>
                                    <div className="flex flex-wrap gap-1.5">
                                        {(m.tactics || []).map((tac) => (
                                            <span key={tac} className="px-2 py-0.5 rounded bg-slate-100 text-[10px] uppercase font-semibold text-slate-600">
                                                {tac}
                                            </span>
                                        ))}
                                    </div>
                                    <div className="text-[11px] text-slate-600 space-y-1 border-t border-slate-100 pt-2">
                                        <p className="uppercase text-[10px] text-slate-400 font-bold">Sample Evidence:</p>
                                        {m.samples.map((s, idx) => (
                                            <div key={idx} className="truncate font-mono">
                                                • {s.label} <span className="text-slate-400">({s.source})</span>
                                            </div>
                                        ))}
                                    </div>
                                    {m.url && (
                                        <a href={m.url} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 text-xs font-semibold text-primary hover:underline">
                                            MITRE Reference <ExternalLink size={12} />
                                        </a>
                                    )}
                                </div>
                            ))}
                        </div>
                    </section>

                    <MitreCatalogBrowser
                        catalogType={catalogType}
                        setCatalogType={setCatalogType}
                        catalogQuery={catalogQuery}
                        setCatalogQuery={setCatalogQuery}
                        catalogResults={catalogResults}
                    />
                </div>
            )}

            {activeTab === 'actors' && (
                <div className="space-y-6">
                    <section className="space-y-4">
                        <h2 className="text-lg font-bold text-slate-900 flex items-center gap-2">
                            <Bug size={18} className="text-danger" /> Observed Malware Intelligence
                        </h2>
                        {overview?.malwareIntel?.length ? (
                            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                                {overview.malwareIntel.map((mw) => (
                                    <div key={mw.family} className="p-5 rounded-3xl card-gradient space-y-3">
                                        <div className="flex items-start justify-between">
                                            <div>
                                                <h3 className="text-lg font-bold text-slate-900">{mw.family}</h3>
                                                <p className="text-xs text-slate-500">
                                                    Sources: {mw.sources.join(', ')} • Avg Confidence {mw.avgConfidence}%
                                                </p>
                                            </div>
                                            <span className="px-2.5 py-1 rounded-full bg-red-50 text-red-700 border border-red-200 text-xs font-bold">
                                                {mw.iocCount} IOCs ({mw.activeCount} active)
                                            </span>
                                        </div>
                                        {mw.mitre ? (
                                            <div className="p-3 rounded-2xl bg-slate-50 border border-slate-200 space-y-1.5 text-xs">
                                                <div className="flex items-center justify-between">
                                                    <span className="font-mono font-bold text-primary">
                                                        MITRE {mw.mitre.id}: {mw.mitre.name}
                                                    </span>
                                                    <a href={mw.mitre.url} target="_blank" rel="noreferrer" className="text-primary hover:underline flex items-center gap-1">
                                                        Details <ExternalLink size={11} />
                                                    </a>
                                                </div>
                                                <p className="text-slate-600 leading-relaxed">{mw.mitre.description}</p>
                                            </div>
                                        ) : (
                                            <p className="text-xs text-slate-500 italic">
                                                Direct threat-feed classification label (not matched to a single MITRE Software entry).
                                            </p>
                                        )}
                                    </div>
                                ))}
                            </div>
                        ) : (
                            <p className="text-sm text-slate-500">No malware-tagged IOCs in database yet.</p>
                        )}
                    </section>

                    <section className="space-y-4">
                        <div>
                            <h2 className="text-lg font-bold text-slate-900 flex items-center gap-2">
                                <Users size={18} className="text-accent" /> MITRE ATT&CK Threat Actor Profiles (TTP Overlap Correlation)
                            </h2>
                            <p className="text-xs text-slate-500 mt-0.5">
                                Correlation indicates MITRE ATT&CK techniques shared with active telemetry; it is not attribution of attacker identity.
                            </p>
                        </div>
                        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
                            {(overview?.correlatedActors || []).slice(0, 9).map((actor) => (
                                <div key={actor.id} className="p-5 rounded-3xl card-gradient space-y-3">
                                    <div className="flex items-start justify-between gap-2">
                                        <div>
                                            <span className="font-mono text-xs text-accent font-bold">{actor.id}</span>
                                            <h3 className="font-bold text-base text-slate-900">{actor.name}</h3>
                                        </div>
                                        <span className="px-2.5 py-0.5 rounded-full bg-violet-50 text-accent border border-violet-200 text-[11px] font-bold">
                                            {actor.matchedCount} TTP match
                                        </span>
                                    </div>
                                    {actor.aliases?.length > 0 && (
                                        <p className="text-[11px] text-slate-500 truncate">Aliases: {actor.aliases.join(', ')}</p>
                                    )}
                                    <p className="text-xs text-slate-600 leading-relaxed">{actor.description}</p>
                                    <p className="text-[11px] text-emerald-800 bg-emerald-50 border border-emerald-200 rounded-xl p-2.5">
                                        {actor.correlationBasis}
                                    </p>
                                    {actor.url && (
                                        <a href={actor.url} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 text-xs font-semibold text-primary hover:underline">
                                            MITRE Group Profile <ExternalLink size={12} />
                                        </a>
                                    )}
                                </div>
                            ))}
                        </div>
                    </section>

                    <MitreCatalogBrowser
                        catalogType={catalogType}
                        setCatalogType={setCatalogType}
                        catalogQuery={catalogQuery}
                        setCatalogQuery={setCatalogQuery}
                        catalogResults={catalogResults}
                    />
                </div>
            )}

            {activeTab === 'relationships' && (
                <div className="space-y-6">
                    <form onSubmit={handleIocSearch} className="flex flex-col sm:flex-row gap-3">
                        <div className="relative flex-1">
                            <Search size={16} className="absolute left-4 top-3.5 text-slate-400" />
                            <input
                                type="text"
                                value={iocQuery}
                                onChange={(e) => setIocQuery(e.target.value)}
                                placeholder="Inspect IOC relationships by IP, domain, malware family, country, or CVE..."
                                className="w-full pl-11 pr-4 py-3 rounded-2xl bg-white border border-slate-200 text-sm text-slate-900 focus:outline-none focus:border-primary"
                            />
                        </div>
                        <button
                            type="submit"
                            disabled={loadingGraph}
                            className="px-6 py-3 rounded-2xl bg-primary hover:bg-blue-700 text-white font-bold text-sm transition-colors cursor-pointer"
                        >
                            {loadingGraph ? 'Correlating...' : 'Analyze Relationships'}
                        </button>
                    </form>

                    {iocGraph && (
                        <div className="space-y-6">
                            <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
                                {(iocGraph.clusters || []).map((cl, idx) => (
                                    <div key={idx} className="p-5 rounded-3xl card-gradient space-y-3">
                                        <div className="flex items-center justify-between">
                                            <div className="flex items-center gap-2">
                                                <Network size={16} className="text-primary" />
                                                <span className="text-[10px] uppercase font-bold tracking-wider px-2 py-0.5 rounded bg-slate-100 text-slate-600">
                                                    {cl.clusterType.replace('_', ' ')}
                                                </span>
                                                <h3 className="font-mono font-bold text-sm text-slate-900">{cl.key}</h3>
                                            </div>
                                            <span className="text-xs font-bold text-primary">{cl.count} linked IOCs</span>
                                        </div>
                                        <p className="text-xs text-slate-500">
                                            Feeds: {cl.sources.join(', ') || 'Internal'}{' '}
                                            {cl.countries.length ? `• Regions: ${cl.countries.join(', ')}` : ''}
                                        </p>
                                        <div className="space-y-1.5 text-xs">
                                            {cl.indicators.map((ind, i) => (
                                                <div key={i} className="flex items-center justify-between p-2.5 rounded-xl bg-slate-50 border border-slate-200 font-mono">
                                                    <span className="truncate max-w-[70%] text-slate-800">{ind.indicator}</span>
                                                    <span className={`px-2 py-0.5 rounded border text-[10px] uppercase ${SEVERITY_BADGE[ind.severity] || SEVERITY_BADGE.low}`}>
                                                        {ind.severity} • {ind.origin}
                                                    </span>
                                                </div>
                                            ))}
                                        </div>
                                    </div>
                                ))}
                            </div>

                            {iocGraph.aiCrossLinks?.length > 0 && (
                                <div className="p-6 rounded-3xl card-gradient space-y-3">
                                    <h3 className="text-base font-bold text-slate-900">Cross-Linked AI Scans & Threat Feeds</h3>
                                    <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
                                        {iocGraph.aiCrossLinks.map((link, i) => (
                                            <div key={i} className="p-3 rounded-xl bg-slate-50 border border-slate-200 flex items-center justify-between">
                                                <div>
                                                    <p className="font-mono font-bold text-slate-900">{link.target}</p>
                                                    <p className="text-slate-500">
                                                        AI: {link.aiCategory} ({Math.round(link.aiProbability * 100)}%) • Feed matches: {link.matchedFeedRecords}
                                                    </p>
                                                </div>
                                                <span className={`px-2.5 py-0.5 rounded-full border text-[10px] uppercase font-bold ${SEVERITY_BADGE[link.aiRiskLevel] || SEVERITY_BADGE.low}`}>
                                                    {link.aiRiskLevel}
                                                </span>
                                            </div>
                                        ))}
                                    </div>
                                </div>
                            )}
                        </div>
                    )}
                </div>
            )}

            {activeTab === 'cves' && (
                <div className="space-y-5">
                    <div className="p-4 rounded-2xl card-gradient flex flex-wrap items-center gap-3">
                        <Filter size={16} className="text-primary" />
                        <input
                            type="text"
                            value={cveFilter.q}
                            onChange={(e) => setCveFilter({ ...cveFilter, q: e.target.value })}
                            placeholder="Search CVE ID, vendor, product..."
                            className="px-3 py-2 rounded-xl bg-slate-50 border border-slate-200 text-xs text-slate-900 flex-1 min-w-[200px]"
                        />
                        <select
                            value={cveFilter.severity}
                            onChange={(e) => fetchCveList({ severity: e.target.value })}
                            className="px-3 py-2 rounded-xl bg-slate-50 border border-slate-200 text-xs text-slate-700"
                        >
                            <option value="">All CVSS Severities</option>
                            <option value="critical">Critical</option>
                            <option value="high">High</option>
                            <option value="medium">Medium</option>
                            <option value="low">Low</option>
                        </select>
                        <label className="flex items-center gap-1.5 text-xs text-slate-700 font-medium cursor-pointer">
                            <input
                                type="checkbox"
                                checked={cveFilter.kevOnly}
                                onChange={(e) => fetchCveList({ kevOnly: e.target.checked })}
                            />
                            CISA KEV Only
                        </label>
                        <label className="flex items-center gap-1.5 text-xs text-slate-700 font-medium cursor-pointer">
                            <input
                                type="checkbox"
                                checked={cveFilter.ransomwareOnly}
                                onChange={(e) => fetchCveList({ ransomwareOnly: e.target.checked })}
                            />
                            Known Ransomware
                        </label>
                        <button type="button" onClick={() => fetchCveList()} className="px-4 py-2 rounded-xl bg-primary text-white text-xs font-bold cursor-pointer">
                            {loadingCves ? 'Filtering...' : 'Apply'}
                        </button>
                        <button
                            type="button"
                            disabled={(cveData.records || []).length === 0}
                            onClick={() =>
                                exportToCsv('cybershield-cves.csv', cveData.records || [], [
                                    { label: 'CVE ID', key: 'cveId' },
                                    { label: 'Severity', key: 'severity' },
                                    { label: 'CVSS Score', key: 'cvssScore' },
                                    { label: 'Priority Score', key: 'priorityScore' },
                                    { label: 'Is KEV', key: 'isKev' },
                                    { label: 'Vendor', key: 'kevVendor' },
                                    { label: 'Product', key: 'kevProduct' },
                                    { label: 'Source', key: 'source' },
                                ])
                            }
                            className="px-3 py-2 rounded-xl bg-slate-100 hover:bg-slate-200 text-slate-700 text-xs font-bold flex items-center gap-1 cursor-pointer disabled:opacity-50"
                        >
                            <Download size={13} /> CSV
                        </button>
                    </div>

                    {mlCveNote && (
                        <div className="p-4 rounded-xl bg-emerald-50 border border-emerald-200 text-emerald-800 text-xs font-semibold flex items-center gap-2">
                            <CheckCircle2 size={16} />
                            <span>{mlCveNote}</span>
                        </div>
                    )}

                    <div className="space-y-3">
                        {(cveData.records || []).map((cve) => (
                            <div key={cve.cveId} className="p-5 rounded-3xl card-gradient space-y-2.5">
                                <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-3">
                                    <div className="flex flex-wrap items-center gap-2">
                                        <span className="font-mono font-bold text-primary text-base">{cve.cveId}</span>
                                        <span className={`px-2.5 py-0.5 rounded-full border text-[10px] font-bold uppercase ${SEVERITY_BADGE[cve.severity] || SEVERITY_BADGE.unknown}`}>
                                            {cve.severity} {cve.cvssScore !== null && cve.cvssScore !== undefined ? `(${cve.cvssScore})` : ''}
                                        </span>
                                        {cve.isKev && (
                                            <span className="px-2.5 py-0.5 rounded-full bg-red-50 text-red-700 border border-red-200 text-[10px] font-bold uppercase">
                                                CISA KEV
                                            </span>
                                        )}
                                        {String(cve.ransomwareUse || '').toLowerCase() === 'known' && (
                                            <span className="px-2.5 py-0.5 rounded-full bg-orange-50 text-orange-700 border border-orange-200 text-[10px] font-bold uppercase">
                                                Ransomware Linked
                                            </span>
                                        )}
                                    </div>
                                    <div className="flex items-center gap-3">
                                        <span className="text-xs text-slate-600">
                                            Priority: <strong className="text-slate-900">{cve.priorityScore}/100</strong>
                                        </span>
                                        <button
                                            type="button"
                                            onClick={() => handleScoreCveWithMl(cve)}
                                            className="px-3 py-1.5 rounded-xl bg-violet-50 hover:bg-violet-100 text-accent border border-violet-200 text-xs font-bold flex items-center gap-1 cursor-pointer"
                                        >
                                            <Cpu size={13} /> ML Triage
                                        </button>
                                    </div>
                                </div>

                                <p className="text-xs text-slate-700 leading-relaxed">{cve.description || cve.title}</p>

                                <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-500">
                                    <span>
                                        Source: {cve.source} {cve.kevVendor ? `• ${cve.kevVendor} ${cve.kevProduct || ''}` : ''}{' '}
                                        {cve.kevDueDate ? `• Due: ${cve.kevDueDate}` : ''}
                                    </span>
                                    {cve.mlPrediction && (
                                        <span className="text-emerald-700 font-mono font-semibold">
                                            ML: {cve.mlPrediction.riskLevel} ({Math.round(cve.mlPrediction.probability * 100)}%, {cve.mlPrediction.modelVersion})
                                        </span>
                                    )}
                                </div>
                            </div>
                        ))}
                    </div>
                </div>
            )}

            {activeTab === 'trends' && (
                <div className="space-y-6">
                    <div className="p-6 rounded-3xl card-gradient space-y-4">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                            <h2 className="text-lg font-bold text-slate-900 flex items-center gap-2">
                                <TrendingUp size={18} className="text-primary" /> Historical Threat Activity by Data Origin
                            </h2>
                            <span className="text-xs text-slate-500">Derived strictly from stored timestamps</span>
                        </div>
                        <div className="h-72 w-full">
                            <ResponsiveContainer width="100%" height="100%">
                                <BarChart data={overview?.historicalTrends || []}>
                                    <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                                    <XAxis dataKey="date" stroke="#64748b" fontSize={11} />
                                    <YAxis stroke="#64748b" fontSize={11} />
                                    <Tooltip contentStyle={{ backgroundColor: '#ffffff', borderColor: '#cbd5e1', borderRadius: '12px', color: '#0f172a' }} />
                                    <Legend />
                                    <Bar dataKey="live" name="Live Feeds" stackId="origin" fill="#2563eb" />
                                    <Bar dataKey="manual" name="Manual Reports" stackId="origin" fill="#7c3aed" />
                                    <Bar dataKey="demo" name="Demo Seed" stackId="origin" fill="#94a3b8" />
                                </BarChart>
                            </ResponsiveContainer>
                        </div>
                    </div>

                    <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
                        <div className="lg:col-span-2 rounded-3xl card-gradient p-4">
                            <h3 className="text-base font-bold text-slate-900 mb-3 flex items-center gap-2">
                                <Globe size={17} className="text-primary" /> Global Threat Distribution
                            </h3>
                            <ThreatMap threats={threats} />
                        </div>

                        <div className="p-6 rounded-3xl card-gradient space-y-3">
                            <h3 className="text-base font-bold text-slate-900">Top Originating Countries</h3>
                            <div className="space-y-2 text-xs max-h-[450px] overflow-y-auto">
                                {(overview?.geoSummary || []).map((g) => (
                                    <div key={g.country} className="p-3 rounded-2xl bg-slate-50 border border-slate-200 flex items-center justify-between">
                                        <div>
                                            <p className="font-bold text-slate-900">{g.country}</p>
                                            <p className="text-[11px] text-slate-500">
                                                High: {g.high} • Med: {g.medium} • Live: {g.liveCount}
                                            </p>
                                        </div>
                                        <span className="font-mono font-bold text-primary">{g.total}</span>
                                    </div>
                                ))}
                            </div>
                        </div>
                    </div>
                </div>
            )}
        </div>
    );
};

const KpiCard = ({ label, value, sub }) => (
    <div className="p-5 rounded-2xl card-gradient">
        <p className="text-[11px] font-bold uppercase tracking-wider text-slate-500">{label}</p>
        <p className="text-2xl font-black text-slate-900 mt-1">{value}</p>
        <p className="text-[11px] text-slate-500 mt-1">{sub}</p>
    </div>
);

const MitreCatalogBrowser = ({ catalogType, setCatalogType, catalogQuery, setCatalogQuery, catalogResults }) => (
    <section className="p-6 rounded-3xl card-gradient space-y-4">
        <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-3">
            <div>
                <h2 className="text-base font-bold text-slate-900">MITRE ATT&CK Enterprise Reference Browser</h2>
                <p className="text-xs text-slate-500">Search official MITRE techniques, actor groups (Gxxxx), and malware (Sxxxx)</p>
            </div>
            <div className="flex flex-wrap gap-2">
                {['techniques', 'actors', 'malware'].map((t) => (
                    <button
                        key={t}
                        type="button"
                        onClick={() => setCatalogType(t)}
                        className={`px-3 py-1.5 rounded-xl text-xs font-bold capitalize cursor-pointer ${
                            catalogType === t ? 'bg-primary text-white' : 'bg-slate-100 text-slate-700 hover:bg-slate-200'
                        }`}
                    >
                        {t}
                    </button>
                ))}
            </div>
        </div>

        <input
            type="text"
            value={catalogQuery}
            onChange={(e) => setCatalogQuery(e.target.value)}
            placeholder={`Search MITRE ${catalogType} (e.g. T1566, APT28, Emotet, Ransomware)...`}
            className="w-full px-4 py-2.5 rounded-xl bg-slate-50 border border-slate-200 text-xs text-slate-900 focus:outline-none focus:border-primary"
        />

        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3 text-xs">
            {(catalogResults?.items || []).map((item) => (
                <div key={item.id} className="p-4 rounded-2xl bg-slate-50 border border-slate-200 space-y-1.5">
                    <div className="flex items-center justify-between">
                        <span className="font-mono font-bold text-primary">{item.id}</span>
                        {item.url && (
                            <a href={item.url} target="_blank" rel="noreferrer" className="text-slate-400 hover:text-primary">
                                <ExternalLink size={12} />
                            </a>
                        )}
                    </div>
                    <p className="font-bold text-slate-900">{item.name}</p>
                    <p className="text-slate-600 leading-relaxed line-clamp-3">{item.description}</p>
                </div>
            ))}
        </div>
    </section>
);

export default ThreatIntel;
