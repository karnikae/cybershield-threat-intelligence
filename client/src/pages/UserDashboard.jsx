import React, { useState, useEffect, useCallback } from 'react';
import { AreaChart, Area, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer } from 'recharts';
import { ShieldCheck, AlertTriangle, TrendingUp, Globe, Plus, Clock, Target } from 'lucide-react';
import { getThreats, addThreat } from '../api';
import ThreatMap from '../components/ThreatMap';
import { buildSevenDayChartData, isValidIpAddress } from '../utils/threatHelpers';

const USER_CARD_BADGE = {
    primary: 'bg-blue-50 border border-blue-200 text-primary',
    danger: 'bg-red-50 border border-red-200 text-danger',
    emerald: 'bg-emerald-50 border border-emerald-200 text-emerald-600',
};

const UserDashboard = () => {
    const [stats, setStats] = useState({ total: 0, high: 0, medium: 0, low: 0 });
    const [chartData, setChartData] = useState([]);
    const [threats, setThreats] = useState([]);
    const [showModal, setShowModal] = useState(false);
    const [newThreat, setNewThreat] = useState({ type: 'DDoS', severity: 'medium', source_ip: '' });
    const [loading, setLoading] = useState(true);
    const [submitting, setSubmitting] = useState(false);
    const [error, setError] = useState('');
    const [formError, setFormError] = useState('');
    const userEmail = localStorage.getItem('email') || 'user';

    const fetchData = useCallback(async () => {
        setError('');
        try {
            const res = await getThreats();
            const data = res.data || [];
            setThreats(data);

            const statsMap = data.reduce((acc, curr) => {
                acc[curr.severity] = (acc[curr.severity] || 0) + 1;
                return acc;
            }, {});

            setStats({
                total: data.length,
                high: statsMap.high || 0,
                medium: statsMap.medium || 0,
                low: statsMap.low || 0,
            });

            setChartData(buildSevenDayChartData(data));
        } catch (err) {
            setError(err.userMessage || 'Failed to load threat monitoring data.');
        } finally {
            setLoading(false);
        }
    }, []);

    useEffect(() => {
        fetchData();
        const interval = setInterval(fetchData, 15000);
        return () => clearInterval(interval);
    }, [fetchData]);

    const handleSubmit = async (e) => {
        e.preventDefault();
        setFormError('');

        if (!isValidIpAddress(newThreat.source_ip)) {
            setFormError('Please enter a valid IPv4 or IPv6 address (e.g. 203.0.113.10).');
            return;
        }

        setSubmitting(true);
        try {
            await addThreat({
                ...newThreat,
                source_ip: newThreat.source_ip.trim(),
            });
            setShowModal(false);
            setNewThreat({ type: 'DDoS', severity: 'medium', source_ip: '' });
            await fetchData();
        } catch (err) {
            setFormError(err.userMessage || 'Failed to report threat.');
        } finally {
            setSubmitting(false);
        }
    };

    if (loading) {
        return (
            <div className="h-[60vh] flex items-center justify-center">
                <div className="w-10 h-10 border-4 border-blue-200 border-t-primary rounded-full animate-spin" />
            </div>
        );
    }

    return (
        <div className="space-y-8">
            <header className="flex flex-col md:flex-row md:items-center justify-between gap-4">
                <div>
                    <h1 className="text-3xl font-black tracking-tight text-slate-900">
                        Security <span className="text-primary font-semibold">Monitoring</span>
                    </h1>
                    <p className="text-slate-500 text-xs mt-1 uppercase tracking-widest font-semibold">
                        Standard Access • {userEmail}
                    </p>
                </div>
                <button
                    type="button"
                    onClick={() => {
                        setFormError('');
                        setShowModal(true);
                    }}
                    className="px-5 py-2.5 rounded-xl bg-primary text-white font-bold text-sm flex items-center gap-2 hover:bg-blue-700 transition-colors shadow-sm cursor-pointer self-start md:self-auto"
                >
                    <Plus size={18} />
                    Report Threat
                </button>
            </header>

            {error && (
                <div className="p-4 rounded-xl bg-red-50 border border-red-200 text-red-700 text-sm font-semibold">
                    {error}
                </div>
            )}

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-5">
                <StatCard icon={<TrendingUp size={22} />} label="Total Incursions" value={stats.total} variant="primary" />
                <StatCard icon={<AlertTriangle size={22} />} label="High Risk Events" value={stats.high} variant="danger" />
                <StatCard icon={<ShieldCheck size={22} />} label="Low Risk Events" value={stats.low} variant="emerald" />
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
                <div className="lg:col-span-2 p-6 rounded-3xl card-gradient flex flex-col">
                    <div className="flex items-center justify-between mb-6">
                        <h2 className="text-lg font-bold text-slate-900">Network Activity (7 Days)</h2>
                        <span className="px-3 py-1 rounded-full bg-emerald-50 border border-emerald-200 text-[11px] font-bold text-emerald-700">
                            Live Feed
                        </span>
                    </div>
                    <div className="h-[290px] w-full min-w-0 mt-auto">
                        <ResponsiveContainer width="100%" height={290} minWidth={0}>
                            <AreaChart data={chartData}>
                                <defs>
                                    <linearGradient id="colorUserThreats" x1="0" y1="0" x2="0" y2="1">
                                        <stop offset="5%" stopColor="#2563eb" stopOpacity={0.25} />
                                        <stop offset="95%" stopColor="#2563eb" stopOpacity={0} />
                                    </linearGradient>
                                </defs>
                                <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" vertical={false} />
                                <XAxis dataKey="name" stroke="#64748b" fontSize={11} axisLine={false} tickLine={false} />
                                <YAxis stroke="#64748b" fontSize={11} axisLine={false} tickLine={false} />
                                <Tooltip contentStyle={{ backgroundColor: '#ffffff', border: '1px solid #cbd5e1', borderRadius: '12px', color: '#0f172a' }} />
                                <Area type="monotone" dataKey="threats" name="Threats" stroke="#2563eb" fill="url(#colorUserThreats)" strokeWidth={3} />
                            </AreaChart>
                        </ResponsiveContainer>
                    </div>
                </div>

                <div className="p-6 rounded-3xl card-gradient">
                    <div className="flex items-center gap-2.5 mb-5">
                        <Clock className="text-primary" size={18} />
                        <h2 className="text-lg font-bold text-slate-900">Recent Detections</h2>
                    </div>
                    <div className="space-y-3 max-h-[320px] overflow-y-auto pr-1">
                        {threats.slice(0, 6).map((t) => (
                            <div key={t._id} className="p-3.5 rounded-2xl bg-slate-50 border border-slate-200">
                                <div className="flex justify-between items-center mb-1">
                                    <span className="text-xs font-bold text-primary">{t.type}</span>
                                    <span className={`w-2.5 h-2.5 rounded-full ${t.severity === 'high' ? 'bg-danger' : t.severity === 'medium' ? 'bg-accent' : 'bg-emerald-500'}`} />
                                </div>
                                <p className="text-xs font-mono text-slate-700 mb-1.5">{t.indicator || t.source_ip}</p>
                                <div className="flex justify-between items-center text-[10px] font-semibold text-slate-500 uppercase">
                                    <span>{new Date(t.timestamp).toLocaleDateString()}</span>
                                    <span className={t.status === 'resolved' ? 'text-emerald-600' : 'text-slate-600'}>{t.status || 'Active'}</span>
                                </div>
                            </div>
                        ))}
                        {threats.length === 0 && (
                            <div className="py-14 text-center space-y-3">
                                <Target className="mx-auto text-slate-300" size={36} />
                                <p className="text-xs text-slate-500 font-medium">No threats recorded yet</p>
                            </div>
                        )}
                    </div>
                </div>
            </div>

            <div className="p-2 rounded-3xl card-gradient overflow-hidden min-h-[420px] md:min-h-[480px] relative">
                <div className="absolute top-5 left-5 z-[1000] px-3.5 py-2.5 rounded-xl bg-white/95 backdrop-blur-sm border border-slate-200 shadow-sm pointer-events-none">
                    <div className="flex items-center gap-2.5">
                        <Globe className="text-primary" size={18} />
                        <div>
                            <h2 className="text-sm font-bold text-slate-900">GeoIncursion Threat Map</h2>
                            <p className="text-[10px] text-slate-500 uppercase font-semibold tracking-wider leading-none">Global Attack Visualizer</p>
                        </div>
                    </div>
                </div>
                <ThreatMap threats={threats} />
            </div>

            {showModal && (
                <div className="fixed inset-0 z-[3000] flex items-center justify-center p-4 bg-slate-900/50 backdrop-blur-sm">
                    <div className="w-full max-w-lg p-7 rounded-3xl bg-white border border-slate-200 shadow-2xl space-y-5">
                        <div>
                            <h2 className="text-xl font-bold text-slate-900">Report Threat Indicator</h2>
                            <p className="text-xs text-slate-500 mt-1">Log suspicious network activity to the monitoring stream</p>
                        </div>

                        {formError && (
                            <div className="p-3 rounded-xl bg-red-50 border border-red-200 text-red-700 text-xs text-center font-medium">
                                {formError}
                            </div>
                        )}

                        <form onSubmit={handleSubmit} className="space-y-4">
                            <div className="space-y-1.5">
                                <label className="text-xs font-bold text-slate-600 uppercase">Threat Vector Type</label>
                                <select
                                    value={newThreat.type}
                                    onChange={(e) => setNewThreat({ ...newThreat, type: e.target.value })}
                                    className="w-full bg-slate-50 border border-slate-200 rounded-xl px-4 py-3 text-sm text-slate-900 font-medium"
                                >
                                    <option value="DDoS">Distributed Denial of Service (DDoS)</option>
                                    <option value="SQL Injection">SQL Injection (SQLi)</option>
                                    <option value="Phishing">Phishing Attack</option>
                                    <option value="Malware">Malware Infiltration</option>
                                    <option value="Brute Force">Brute Force Auth</option>
                                </select>
                            </div>

                            <div className="space-y-1.5">
                                <label className="text-xs font-bold text-slate-600 uppercase">Source IP Address</label>
                                <input
                                    type="text"
                                    required
                                    placeholder="203.0.113.10"
                                    value={newThreat.source_ip}
                                    onChange={(e) => setNewThreat({ ...newThreat, source_ip: e.target.value })}
                                    className="w-full bg-slate-50 border border-slate-200 rounded-xl px-4 py-3 text-sm font-mono text-slate-900"
                                />
                            </div>

                            <div className="space-y-1.5">
                                <label className="text-xs font-bold text-slate-600 uppercase">Severity</label>
                                <div className="grid grid-cols-3 gap-3">
                                    {['low', 'medium', 'high'].map((sev) => (
                                        <button
                                            key={sev}
                                            type="button"
                                            onClick={() => setNewThreat({ ...newThreat, severity: sev })}
                                            className={`py-2.5 rounded-xl border font-bold text-xs uppercase cursor-pointer ${newThreat.severity === sev ? 'bg-blue-50 border-primary text-primary' : 'bg-slate-50 border-slate-200 text-slate-600'}`}
                                        >
                                            {sev}
                                        </button>
                                    ))}
                                </div>
                            </div>

                            <div className="flex gap-3 pt-2">
                                <button
                                    type="button"
                                    onClick={() => setShowModal(false)}
                                    className="flex-1 py-3 rounded-xl border border-slate-200 font-bold text-sm text-slate-600 hover:bg-slate-50 cursor-pointer"
                                >
                                    Cancel
                                </button>
                                <button
                                    type="submit"
                                    disabled={submitting}
                                    className="flex-1 py-3 rounded-xl bg-primary text-white font-bold text-sm hover:bg-blue-700 disabled:opacity-50 cursor-pointer"
                                >
                                    {submitting ? 'Submitting...' : 'Submit Report'}
                                </button>
                            </div>
                        </form>
                    </div>
                </div>
            )}
        </div>
    );
};

const StatCard = ({ icon, label, value, variant }) => (
    <div className="p-5 rounded-2xl card-gradient flex items-center justify-between">
        <div>
            <p className="text-slate-500 text-xs font-bold uppercase tracking-wider mb-1">{label}</p>
            <p className="text-3xl font-black text-slate-900">{value}</p>
        </div>
        <div className={`p-3 rounded-xl ${USER_CARD_BADGE[variant] || USER_CARD_BADGE.primary}`}>
            {icon}
        </div>
    </div>
);

export default UserDashboard;
