import React, { useState, useEffect, useCallback } from 'react';
import { AreaChart, Area, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer } from 'recharts';
import { Activity, ShieldCheck, AlertTriangle, Cpu, TrendingUp, Globe, AlertCircle, Download, RefreshCw } from 'lucide-react';
import { getThreats, getRiskScore, deleteThreat, resolveThreat, blockIp, getFeedStatuses, refreshFeeds } from '../api';
import ThreatMap from '../components/ThreatMap';
import { buildSevenDayChartData } from '../utils/threatHelpers';
import { exportToCsv, exportToJson } from '../utils/exportHelpers';

const STAT_ICON_BOX = {
    primary: 'bg-blue-50 border border-blue-200 text-primary',
    danger: 'bg-red-50 border border-red-200 text-danger',
    accent: 'bg-violet-50 border border-violet-200 text-accent',
    emerald: 'bg-emerald-50 border border-emerald-200 text-emerald-600',
};

const AdminDashboard = () => {
    const [stats, setStats] = useState({ total: 0, high: 0, medium: 0, low: 0, live: 0 });
    const [chartData, setChartData] = useState([]);
    const [threats, setThreats] = useState([]);
    const [feeds, setFeeds] = useState([]);
    const [risk, setRisk] = useState({ score: 0, level: 'Low', message: 'Analyzing...' });
    const [alertBanner, setAlertBanner] = useState(null);
    const [actionMessage, setActionMessage] = useState('');
    const [error, setError] = useState('');
    const [loading, setLoading] = useState(true);
    const [syncingFeeds, setSyncingFeeds] = useState(false);

    const fetchData = useCallback(async () => {
        setError('');
        try {
            const [res, riskRes, feedRes] = await Promise.allSettled([
                getThreats(),
                getRiskScore(),
                getFeedStatuses(),
            ]);

            if (res.status === 'fulfilled') {
                const data = res.value.data || [];
                setThreats(data);

                const latestHigh = data.find((t) => t.severity === 'high' && t.status === 'active');
                if (latestHigh && (new Date() - new Date(latestHigh.timestamp)) < 15000) {
                    setAlertBanner(`High Risk Threat Detected: ${latestHigh.type} from ${latestHigh.source_ip}`);
                }

                const statsMap = data.reduce((acc, curr) => {
                    acc[curr.severity] = (acc[curr.severity] || 0) + 1;
                    return acc;
                }, {});

                setStats({
                    total: data.length,
                    high: statsMap.high || 0,
                    medium: statsMap.medium || 0,
                    low: statsMap.low || 0,
                    live: data.filter((t) => t.dataOrigin === 'live').length,
                });

                setChartData(buildSevenDayChartData(data));
            } else {
                setError(res.reason?.userMessage || 'Unable to load threats.');
            }

            if (riskRes.status === 'fulfilled') {
                setRisk(riskRes.value.data);
            }
            if (feedRes.status === 'fulfilled') {
                setFeeds(feedRes.value.data?.feeds || []);
            }
        } catch (err) {
            setError(err.userMessage || 'Unable to load dashboard intelligence.');
        } finally {
            setLoading(false);
        }
    }, []);

    useEffect(() => {
        fetchData();
        const interval = setInterval(fetchData, 15000);
        return () => clearInterval(interval);
    }, [fetchData]);

    const showNotice = (msg) => {
        setActionMessage(msg);
        setTimeout(() => setActionMessage(''), 3500);
    };

    const handleSyncFeeds = async () => {
        setSyncingFeeds(true);
        setError('');
        try {
            await refreshFeeds();
            showNotice('Threat intelligence feeds synchronized.');
            await fetchData();
        } catch (err) {
            setError(err.userMessage || 'Feed refresh failed.');
        } finally {
            setSyncingFeeds(false);
        }
    };

    const handleDelete = async (id) => {
        if (!window.confirm('Erase this threat signature permanently?')) return;
        try {
            await deleteThreat(id);
            showNotice('Threat signature erased.');
            fetchData();
        } catch (err) {
            setError(err.userMessage || 'Failed to delete threat.');
        }
    };

    const handleResolve = async (id) => {
        try {
            await resolveThreat(id);
            showNotice('Threat marked as resolved.');
            fetchData();
        } catch (err) {
            setError(err.userMessage || 'Failed to resolve threat.');
        }
    };

    const handleBlockIP = async (ip) => {
        if (!window.confirm(`Administrator confirmation required:\n\nApply simulated firewall block for IP ${ip}?`)) return;
        try {
            const res = await blockIp(ip);
            showNotice(res.data?.message || `Simulated block recorded for ${ip}.`);
            fetchData();
        } catch (err) {
            setError(err.userMessage || 'Failed to record IP block.');
        }
    };

    const handleExportCsv = () => {
        exportToCsv(
            `cybershield-threats-${new Date().toISOString().slice(0, 10)}.csv`,
            threats,
            [
                { label: 'Timestamp', key: 'timestamp' },
                { label: 'Type', key: 'type' },
                { label: 'Indicator', accessor: (r) => r.indicator || r.source_ip },
                { label: 'Source IP', key: 'source_ip' },
                { label: 'Severity', key: 'severity' },
                { label: 'Status', key: 'status' },
                { label: 'Country', key: 'country' },
                { label: 'Source', key: 'source' },
                { label: 'Data Origin', key: 'dataOrigin' },
            ]
        );
    };

    if (loading) {
        return (
            <div className="h-[60vh] flex items-center justify-center">
                <div className="w-10 h-10 border-4 border-blue-200 border-t-primary rounded-full animate-spin" />
            </div>
        );
    }

    const healthyFeedCount = feeds.filter((f) => f.status === 'healthy').length;

    return (
        <div className="space-y-8 relative">
            {alertBanner && (
                <div className="fixed top-6 right-6 z-[2000] p-4 rounded-2xl bg-red-600 text-white shadow-xl flex items-center gap-4 max-w-md">
                    <AlertTriangle size={22} />
                    <div className="flex-1">
                        <p className="font-bold text-xs uppercase tracking-wider">High Priority Alert</p>
                        <p className="text-xs text-red-100">{alertBanner}</p>
                    </div>
                    <button type="button" onClick={() => setAlertBanner(null)} className="px-2 py-1 hover:bg-white/15 rounded-lg">✕</button>
                </div>
            )}

            {actionMessage && (
                <div className="p-4 rounded-2xl bg-emerald-50 border border-emerald-200 text-emerald-700 text-sm font-semibold">
                    {actionMessage}
                </div>
            )}

            {error && (
                <div className="p-4 rounded-2xl bg-red-50 border border-red-200 text-red-700 text-sm font-semibold">
                    {error}
                </div>
            )}

            <header className="flex flex-col lg:flex-row lg:items-center justify-between gap-5">
                <div>
                    <h1 className="text-3xl font-black tracking-tight text-slate-900">
                        Admin <span className="text-primary font-semibold">Command Center</span>
                    </h1>
                    <p className="text-slate-500 text-xs mt-1 uppercase tracking-widest font-semibold">
                        Real-Time Threat Operations • {stats.live} live feed indicators • {healthyFeedCount}/{feeds.length} feeds healthy
                    </p>
                </div>

                <div className="flex flex-wrap items-center gap-3">
                    <div className="min-w-[240px] p-4 rounded-2xl card-gradient">
                        <div className="flex justify-between items-center mb-1.5">
                            <span className="text-[11px] font-bold uppercase tracking-wider text-slate-500">Global Risk Score</span>
                            <span className={`text-xs font-extrabold uppercase ${risk.level === 'High' ? 'text-danger' : risk.level === 'Medium' ? 'text-accent' : 'text-emerald-600'}`}>
                                {risk.score}% • {risk.level}
                            </span>
                        </div>
                        <div className="h-2 w-full bg-slate-100 rounded-full overflow-hidden">
                            <div
                                className={`h-full transition-all duration-500 ${risk.level === 'High' ? 'bg-danger' : risk.level === 'Medium' ? 'bg-accent' : 'bg-emerald-500'}`}
                                style={{ width: `${risk.score}%` }}
                            />
                        </div>
                    </div>

                    <button
                        type="button"
                        onClick={handleSyncFeeds}
                        disabled={syncingFeeds}
                        className="px-4 py-2.5 rounded-xl bg-white border border-slate-200 hover:bg-slate-50 text-slate-700 text-xs font-bold flex items-center gap-2 cursor-pointer disabled:opacity-50"
                    >
                        <RefreshCw size={14} className={syncingFeeds ? 'animate-spin text-primary' : 'text-primary'} />
                        {syncingFeeds ? 'Syncing Feeds...' : 'Sync Feeds'}
                    </button>

                    <button
                        type="button"
                        onClick={handleExportCsv}
                        className="px-4 py-2.5 rounded-xl bg-primary hover:bg-blue-700 text-white text-xs font-bold flex items-center gap-2 cursor-pointer shadow-sm"
                    >
                        <Download size={14} /> Export CSV
                    </button>
                </div>
            </header>

            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-5">
                <StatCard icon={<TrendingUp size={22} />} label="Total Threats" value={stats.total} variant="primary" />
                <StatCard icon={<AlertTriangle size={22} />} label="High Risk" value={stats.high} variant="danger" />
                <StatCard icon={<Cpu size={22} />} label="Medium Risk" value={stats.medium} variant="accent" />
                <StatCard icon={<ShieldCheck size={22} />} label="Low Risk" value={stats.low} variant="emerald" />
            </div>

            <div className="grid grid-cols-1 xl:grid-cols-4 gap-6">
                <div className="xl:col-span-3 p-2 rounded-3xl card-gradient overflow-hidden min-h-[430px] md:min-h-[490px] relative">
                    <div className="absolute top-5 left-5 z-[1000] px-3.5 py-2.5 rounded-xl bg-white/95 backdrop-blur-sm border border-slate-200 shadow-sm pointer-events-none">
                        <div className="flex items-center gap-2.5">
                            <Globe className="text-primary" size={18} />
                            <div>
                                <h2 className="text-sm font-bold text-slate-900">GeoIncursion Threat Map</h2>
                                <p className="text-[10px] text-slate-500 uppercase font-semibold tracking-wider leading-none">
                                    Global Attack Provenance
                                </p>
                            </div>
                        </div>
                    </div>
                    <ThreatMap threats={threats} />
                </div>

                <div className="flex flex-col gap-6">
                    <div className="p-6 rounded-3xl card-gradient border-l-4 border-l-danger flex-1 flex flex-col">
                        <div className="flex items-center gap-2.5 mb-4">
                            <AlertCircle className="text-danger" size={18} />
                            <h2 className="text-base font-bold text-slate-900">Priority Incursions</h2>
                        </div>
                        <div className="space-y-3 max-h-[260px] overflow-y-auto pr-1">
                            {threats.filter((t) => t.severity === 'high' && t.status !== 'resolved').slice(0, 6).map((t) => (
                                <div key={t._id} className="p-3.5 rounded-2xl bg-slate-50 border border-slate-200">
                                    <div className="flex justify-between items-start gap-2 mb-1">
                                        <span className="text-xs font-bold text-danger">{t.type}</span>
                                        <span className="text-[10px] font-mono text-slate-500">{new Date(t.timestamp).toLocaleTimeString()}</span>
                                    </div>
                                    <code className="text-[11px] text-slate-700 font-mono block truncate">{t.indicator || t.source_ip}</code>
                                </div>
                            ))}
                            {threats.filter((t) => t.severity === 'high' && t.status !== 'resolved').length === 0 && (
                                <p className="text-xs text-slate-500 italic text-center py-8">No active high-severity incursions.</p>
                            )}
                        </div>
                    </div>

                    <div className="p-6 rounded-3xl card-gradient">
                        <h2 className="text-base font-bold text-slate-900 mb-4">Severity Matrix</h2>
                        <div className="space-y-4">
                            <SeverityItem label="High" value={stats.high} color="bg-danger" total={stats.total} />
                            <SeverityItem label="Medium" value={stats.medium} color="bg-accent" total={stats.total} />
                            <SeverityItem label="Low" value={stats.low} color="bg-emerald-500" total={stats.total} />
                        </div>
                    </div>
                </div>
            </div>

            <div className="p-6 rounded-3xl card-gradient">
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 mb-6">
                    <div>
                        <h2 className="text-xl font-bold text-slate-900">Threat Management Queue</h2>
                        <p className="text-xs text-slate-500">Latest threats with admin-gated mitigation controls</p>
                    </div>
                    <button
                        type="button"
                        onClick={() => exportToJson('cybershield-threats-summary.json', threats)}
                        className="px-3.5 py-2 rounded-xl bg-slate-100 hover:bg-slate-200 text-slate-700 text-xs font-semibold flex items-center gap-1.5 self-start cursor-pointer"
                    >
                        <Download size={13} /> Export JSON
                    </button>
                </div>

                <div className="overflow-x-auto">
                    <table className="w-full text-left text-sm">
                        <thead>
                            <tr className="text-[11px] uppercase font-bold tracking-wider text-slate-500 border-b border-slate-200">
                                <th className="pb-3 px-4">Timestamp</th>
                                <th className="pb-3 px-4">Threat Vector</th>
                                <th className="pb-3 px-4">Indicator / IP</th>
                                <th className="pb-3 px-4">Origin</th>
                                <th className="pb-3 px-4">Severity</th>
                                <th className="pb-3 px-4">Status</th>
                                <th className="pb-3 px-4 text-right">Actions</th>
                            </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-100">
                            {threats.slice(0, 10).map((t) => (
                                <tr key={t._id} className="hover:bg-slate-50 transition-colors">
                                    <td className="py-3.5 px-4 text-xs font-mono text-slate-500 whitespace-nowrap">{new Date(t.timestamp).toLocaleString()}</td>
                                    <td className="py-3.5 px-4 font-bold text-slate-900">{t.type}</td>
                                    <td className="py-3.5 px-4 text-xs font-mono text-slate-700 max-w-[180px] truncate">{t.indicator || t.source_ip}</td>
                                    <td className="py-3.5 px-4 text-xs text-slate-600">{t.dataOrigin || 'manual'}</td>
                                    <td className="py-3.5 px-4">
                                        <span className={`px-2.5 py-0.5 rounded-full text-[10px] font-bold uppercase border ${t.severity === 'high' ? 'bg-red-50 text-red-700 border-red-200' : t.severity === 'medium' ? 'bg-violet-50 text-violet-700 border-violet-200' : 'bg-emerald-50 text-emerald-700 border-emerald-200'}`}>
                                            {t.severity}
                                        </span>
                                    </td>
                                    <td className="py-3.5 px-4 text-xs font-semibold">
                                        <span className={t.status === 'resolved' ? 'text-emerald-600' : 'text-primary'}>
                                            {t.status || 'active'}
                                        </span>
                                    </td>
                                    <td className="py-3.5 px-4 text-right">
                                        <div className="inline-flex items-center gap-1.5">
                                            {t.status !== 'resolved' && (
                                                <button type="button" onClick={() => handleResolve(t._id)} className="px-2.5 py-1 rounded-lg bg-emerald-50 text-emerald-700 border border-emerald-200 hover:bg-emerald-600 hover:text-white text-[11px] font-bold cursor-pointer">Resolve</button>
                                            )}
                                            <button type="button" onClick={() => handleBlockIP(t.source_ip)} className="px-2.5 py-1 rounded-lg bg-violet-50 text-violet-700 border border-violet-200 hover:bg-violet-600 hover:text-white text-[11px] font-bold cursor-pointer">Block IP</button>
                                            <button type="button" onClick={() => handleDelete(t._id)} className="px-2.5 py-1 rounded-lg bg-red-50 text-red-700 border border-red-200 hover:bg-red-600 hover:text-white text-[11px] font-bold cursor-pointer">Erase</button>
                                        </div>
                                    </td>
                                </tr>
                            ))}
                        </tbody>
                    </table>
                </div>
            </div>

            <div className="p-6 rounded-3xl card-gradient">
                <div className="mb-6">
                    <h2 className="text-xl font-bold text-slate-900">Vector Velocity (7 Days)</h2>
                    <p className="text-xs text-slate-500">Observed threat activity vs resolved records over the past 7 days</p>
                </div>
                <div className="h-[320px] w-full min-w-0">
                    <ResponsiveContainer width="100%" height={320} minWidth={0}>
                        <AreaChart data={chartData}>
                            <defs>
                                <linearGradient id="colorThreats" x1="0" y1="0" x2="0" y2="1">
                                    <stop offset="5%" stopColor="#2563eb" stopOpacity={0.25} />
                                    <stop offset="95%" stopColor="#2563eb" stopOpacity={0} />
                                </linearGradient>
                            </defs>
                            <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" vertical={false} />
                            <XAxis dataKey="name" stroke="#64748b" fontSize={11} tickLine={false} axisLine={false} />
                            <YAxis stroke="#64748b" fontSize={11} tickLine={false} axisLine={false} />
                            <Tooltip
                                contentStyle={{ backgroundColor: '#ffffff', border: '1px solid #cbd5e1', borderRadius: '12px', color: '#0f172a' }}
                            />
                            <Area type="monotone" dataKey="threats" name="Total Threats" stroke="#2563eb" fillOpacity={1} fill="url(#colorThreats)" strokeWidth={3} />
                            <Area type="monotone" dataKey="blocked" name="Mitigated" stroke="#7c3aed" fillOpacity={0} strokeWidth={2} strokeDasharray="6 6" />
                        </AreaChart>
                    </ResponsiveContainer>
                </div>
            </div>
        </div>
    );
};

const StatCard = ({ icon, label, value, variant }) => (
    <div className="p-5 rounded-2xl card-gradient flex items-center justify-between">
        <div>
            <p className="text-slate-500 text-xs font-bold uppercase tracking-wider">{label}</p>
            <p className="text-3xl font-black text-slate-900 mt-1">{value}</p>
        </div>
        <div className={`p-3.5 rounded-xl ${STAT_ICON_BOX[variant] || STAT_ICON_BOX.primary}`}>
            {icon}
        </div>
    </div>
);

const SeverityItem = ({ label, value, color, total }) => {
    const percentage = total > 0 ? (value / total) * 100 : 0;
    return (
        <div className="space-y-1.5">
            <div className="flex justify-between items-center text-xs">
                <span className="font-semibold text-slate-700">{label}</span>
                <span className="font-bold text-slate-900">{value} detections</span>
            </div>
            <div className="h-2.5 w-full bg-slate-100 rounded-full overflow-hidden">
                <div className={`h-full ${color} transition-all duration-500`} style={{ width: `${percentage}%` }} />
            </div>
        </div>
    );
};

export default AdminDashboard;
