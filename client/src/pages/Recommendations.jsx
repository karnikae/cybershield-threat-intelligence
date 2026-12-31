import React, { useState, useEffect, useCallback } from 'react';
import { getRecommendations, blockIp, addLog } from '../api';
import { ShieldCheck, Ban, Activity, Users, RefreshCw, AlertTriangle, Crown } from 'lucide-react';

const iconMap = {
    ban: Ban,
    shield: ShieldCheck,
    activity: Activity,
    users: Users,
    refresh: RefreshCw,
};

const priorityConfig = {
    critical: {
        border: 'border-l-danger',
        badge: 'bg-red-50 text-red-700 border-red-200',
        btn: 'bg-red-600 hover:bg-red-700 text-white',
        icon: 'bg-red-50 text-danger',
    },
    high: {
        border: 'border-l-orange-500',
        badge: 'bg-orange-50 text-orange-700 border-orange-200',
        btn: 'bg-orange-600 hover:bg-orange-700 text-white',
        icon: 'bg-orange-50 text-orange-600',
    },
    medium: {
        border: 'border-l-accent',
        badge: 'bg-violet-50 text-violet-700 border-violet-200',
        btn: 'bg-violet-600 hover:bg-violet-700 text-white',
        icon: 'bg-violet-50 text-accent',
    },
    low: {
        border: 'border-l-emerald-500',
        badge: 'bg-emerald-50 text-emerald-700 border-emerald-200',
        btn: 'bg-emerald-600 hover:bg-emerald-700 text-white',
        icon: 'bg-emerald-50 text-emerald-600',
    },
};

const Recommendations = () => {
    const [recs, setRecs] = useState([]);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState('');
    const [notice, setNotice] = useState('');
    const [dismissed, setDismissed] = useState([]);
    const role = localStorage.getItem('role') || 'user';

    const load = useCallback(async () => {
        setError('');
        try {
            const res = await getRecommendations();
            setRecs(res.data || []);
        } catch (err) {
            setError(err.userMessage || 'Unable to load security recommendations.');
        } finally {
            setLoading(false);
        }
    }, []);

    useEffect(() => {
        load();
    }, [load]);

    const handleAction = async (rec) => {
        if (role !== 'admin') {
            setError(`Admin approval required to execute: "${rec.action}"`);
            return;
        }
        if (rec.ip && !window.confirm(`Administrator confirmation required:\n\nApply simulated block for IP ${rec.ip}?`)) {
            return;
        }
        try {
            if (rec.ip) {
                await blockIp(rec.ip);
            } else {
                await addLog({ activity: `Executed recommendation: ${rec.title}`, status: 'EXECUTED', level: 'info' });
            }
            setNotice(`Action "${rec.action}" recorded.`);
            setTimeout(() => setNotice(''), 3500);
            setDismissed((prev) => [...prev, rec.id]);
        } catch (err) {
            setError(err.userMessage || 'Failed to apply recommendation.');
        }
    };

    const visible = recs.filter((r) => !dismissed.includes(r.id));

    return (
        <div className="space-y-6">
            <header className="flex flex-col md:flex-row md:items-center justify-between gap-4">
                <div className="flex items-center gap-3">
                    <div className="p-3 rounded-2xl bg-blue-50 border border-blue-200 text-primary">
                        <ShieldCheck size={26} />
                    </div>
                    <div>
                        <h1 className="text-3xl font-black tracking-tight text-slate-900">Security Recommendations</h1>
                        <p className="text-slate-500 text-xs uppercase tracking-widest font-semibold mt-0.5">
                            Telemetry-Driven Action Plan (Admin Approval Gated)
                        </p>
                    </div>
                </div>

                <div className={`flex items-center gap-2 px-4 py-2 rounded-full border text-xs font-bold uppercase ${
                    role === 'admin' ? 'bg-blue-50 border-blue-200 text-primary' : 'bg-slate-100 border-slate-200 text-slate-600'
                }`}>
                    {role === 'admin' ? <Crown size={14} /> : <ShieldCheck size={14} />}
                    {role === 'admin' ? 'Admin Control Enabled' : 'Read Only'}
                </div>
            </header>

            {error && (
                <div className="p-4 rounded-xl bg-red-50 border border-red-200 text-red-700 text-sm font-semibold">
                    {error}
                </div>
            )}

            {notice && (
                <div className="p-4 rounded-xl bg-emerald-50 border border-emerald-200 text-emerald-700 text-sm font-semibold">
                    {notice}
                </div>
            )}

            {role !== 'admin' && (
                <div className="p-4 rounded-xl bg-amber-50 border border-amber-200 flex items-center gap-3 text-amber-800 text-sm">
                    <AlertTriangle size={18} />
                    <span>Action buttons require Administrator approval.</span>
                </div>
            )}

            {!loading && (
                <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
                    {['critical', 'high', 'medium', 'low'].map((p) => {
                        const count = recs.filter((r) => r.priority === p).length;
                        const cfg = priorityConfig[p];
                        return (
                            <div key={p} className={`p-5 rounded-2xl card-gradient border-l-4 ${cfg.border}`}>
                                <p className="text-xs font-bold uppercase tracking-wider text-slate-500">{p} Priority</p>
                                <p className="text-3xl font-black text-slate-900 mt-1">{count}</p>
                            </div>
                        );
                    })}
                </div>
            )}

            {loading ? (
                <div className="flex items-center justify-center py-16 text-slate-500 gap-3 text-sm">
                    <RefreshCw size={16} className="animate-spin text-primary" />
                    Analyzing threat patterns...
                </div>
            ) : (
                <div className="space-y-3">
                    {visible.length === 0 ? (
                        <div className="flex flex-col items-center gap-3 p-16 border border-dashed border-slate-300 rounded-3xl bg-white">
                            <ShieldCheck size={44} className="text-emerald-500" />
                            <p className="text-lg font-bold text-slate-900">All Clear</p>
                            <p className="text-sm text-slate-500">No active recommendations pending.</p>
                        </div>
                    ) : (
                        visible.map((rec) => {
                            const cfg = priorityConfig[rec.priority] || priorityConfig.low;
                            const IconComp = iconMap[rec.icon] || ShieldCheck;
                            return (
                                <div key={rec.id} className={`p-5 rounded-2xl card-gradient border-l-4 ${cfg.border}`}>
                                    <div className="flex flex-col sm:flex-row items-start justify-between gap-4">
                                        <div className="flex items-start gap-4 flex-1">
                                            <div className={`p-3 rounded-xl flex-shrink-0 ${cfg.icon}`}>
                                                <IconComp size={20} />
                                            </div>
                                            <div className="flex-1 min-w-0">
                                                <div className="flex items-center gap-2.5 mb-1.5 flex-wrap">
                                                    <h3 className="font-bold text-base text-slate-900">{rec.title}</h3>
                                                    <span className={`px-2.5 py-0.5 rounded-full text-[10px] font-bold uppercase border ${cfg.badge}`}>
                                                        {rec.priority}
                                                    </span>
                                                </div>
                                                <p className="text-sm text-slate-600 leading-relaxed">{rec.description}</p>
                                            </div>
                                        </div>

                                        <div className="flex items-center gap-2 flex-shrink-0">
                                            <button
                                                type="button"
                                                className={`px-4 py-2 rounded-xl text-xs font-bold transition-colors cursor-pointer ${cfg.btn}`}
                                                onClick={() => handleAction(rec)}
                                            >
                                                {rec.action}
                                            </button>
                                            <button
                                                type="button"
                                                onClick={() => setDismissed((prev) => [...prev, rec.id])}
                                                className="p-2 rounded-xl hover:bg-slate-100 text-slate-400 hover:text-slate-700 cursor-pointer"
                                                title="Dismiss"
                                            >
                                                ✕
                                            </button>
                                        </div>
                                    </div>
                                </div>
                            );
                        })
                    )}
                </div>
            )}
        </div>
    );
};

export default Recommendations;
