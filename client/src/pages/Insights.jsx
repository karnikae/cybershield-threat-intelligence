import React, { useState, useEffect } from 'react';
import { getThreats, getRiskScore, getIntelOverview } from '../api';
import { ShieldAlert, Info, ArrowUpRight, MessageCircle, Radar } from 'lucide-react';
import { useNavigate } from 'react-router-dom';

const Insights = () => {
    const [stats, setStats] = useState({ total: 0, high: 0 });
    const [risk, setRisk] = useState({ score: 0, level: 'Low', message: 'Analyzing...' });
    const [intelSummary, setIntelSummary] = useState(null);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState('');
    const navigate = useNavigate();

    useEffect(() => {
        const fetchData = async () => {
            setError('');
            try {
                const [threatsRes, riskRes, intelRes] = await Promise.allSettled([
                    getThreats(),
                    getRiskScore(),
                    getIntelOverview(),
                ]);
                if (threatsRes.status === 'fulfilled') {
                    const threats = threatsRes.value.data || [];
                    const highCount = threats.filter((t) => t.severity === 'high').length;
                    setStats({ total: threats.length, high: highCount });
                }
                if (riskRes.status === 'fulfilled') {
                    setRisk(riskRes.value.data);
                }
                if (intelRes.status === 'fulfilled') {
                    setIntelSummary(intelRes.value.data);
                }
            } catch (err) {
                setError(err.userMessage || 'Unable to load threat insights.');
            } finally {
                setLoading(false);
            }
        };
        fetchData();
    }, []);

    if (loading) {
        return (
            <div className="h-[60vh] flex items-center justify-center">
                <div className="w-10 h-10 border-4 border-blue-200 border-t-primary rounded-full animate-spin" />
            </div>
        );
    }

    return (
        <div className="max-w-6xl mx-auto space-y-8">
            <header>
                <h1 className="text-3xl font-black tracking-tight text-slate-900">
                    Intelligence <span className="text-primary">Insights</span>
                </h1>
                <p className="text-slate-500 text-xs mt-1 uppercase tracking-widest font-semibold">
                    Operational Posture & Threat Telemetry Summary
                </p>
            </header>

            {error && (
                <div className="p-4 rounded-xl bg-red-50 border border-red-200 text-red-700 text-sm font-semibold">
                    {error}
                </div>
            )}

            <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
                <div className="md:col-span-2 p-7 rounded-3xl card-gradient relative overflow-hidden">
                    <div className="absolute top-4 right-4 opacity-5 text-slate-900">
                        <ShieldAlert size={110} />
                    </div>
                    <h2 className="text-lg font-bold text-slate-900 mb-6 flex items-center gap-2.5">
                        <Info className="text-primary" size={20} />
                        System Integrity Status
                    </h2>

                    <div className="space-y-6">
                        <div className="flex flex-col gap-2">
                            <div className="flex justify-between items-end">
                                <span className="text-xs font-bold text-slate-500 uppercase tracking-wider">Global Risk Factor</span>
                                <span className={`text-2xl font-black ${risk.level === 'High' ? 'text-danger' : risk.level === 'Medium' ? 'text-accent' : 'text-emerald-600'}`}>
                                    {risk.score}%
                                </span>
                            </div>
                            <div className="h-3.5 w-full bg-slate-100 rounded-full overflow-hidden border border-slate-200">
                                <div
                                    className={`h-full transition-all duration-700 ${risk.level === 'High' ? 'bg-danger' : risk.level === 'Medium' ? 'bg-accent' : 'bg-emerald-500'}`}
                                    style={{ width: `${risk.score}%` }}
                                />
                            </div>
                            <p className="text-sm text-slate-600 italic mt-1">&ldquo;{risk.message}&rdquo;</p>
                        </div>

                        <div className="grid grid-cols-2 gap-4">
                            <div className="p-5 rounded-2xl bg-slate-50 border border-slate-200">
                                <p className="text-[11px] font-bold text-slate-500 uppercase tracking-wider mb-1">Total Logs</p>
                                <p className="text-3xl font-black text-slate-900">{stats.total}</p>
                            </div>
                            <div className="p-5 rounded-2xl bg-red-50 border border-red-200">
                                <p className="text-[11px] font-bold text-red-600 uppercase tracking-wider mb-1">High Severity</p>
                                <p className="text-3xl font-black text-danger">{stats.high}</p>
                            </div>
                        </div>
                    </div>
                </div>

                <div className="flex flex-col gap-5">
                    <div className="p-6 rounded-3xl card-gradient flex-1 bg-blue-50/40 border-blue-200">
                        <h3 className="text-lg font-bold text-slate-900 mb-3">Analyst Guidance</h3>
                        <p className="text-sm text-slate-600 leading-relaxed mb-6">
                            Based on current patterns, the system recommends{' '}
                            {risk.level === 'High'
                                ? 'tightening firewall rules and reviewing repeating source IPs'
                                : 'routine system audits and log verification'}.
                        </p>
                        <button
                            type="button"
                            onClick={() => navigate('/chatbot')}
                            className="w-full py-3 rounded-xl bg-primary text-white font-bold text-sm flex items-center justify-center gap-2 hover:bg-blue-700 transition-colors cursor-pointer"
                        >
                            <MessageCircle size={17} />
                            Consult AI Analyst
                        </button>
                    </div>

                    <button
                        type="button"
                        onClick={() => navigate('/vulnerabilities')}
                        className="p-6 rounded-3xl card-gradient flex items-center justify-between text-left group cursor-pointer hover:border-primary/40 transition-colors"
                    >
                        <div>
                            <p className="text-sm font-bold text-slate-900">Report Vulnerability</p>
                            <p className="text-xs text-slate-500 mt-0.5">Open Vulnerability Reports</p>
                        </div>
                        <div className="w-10 h-10 rounded-xl bg-slate-100 flex items-center justify-center text-slate-600 group-hover:text-primary">
                            <ArrowUpRight size={18} />
                        </div>
                    </button>
                </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-3 gap-5">
                <InsightCard
                    title="MITRE ATT&CK Coverage"
                    desc={`${intelSummary?.summary?.mappedTechniqueCount || 0} ATT&CK techniques correlated directly from stored threats & CVEs.`}
                    status={`${intelSummary?.summary?.kevCves || 0} KEVs`}
                />
                <InsightCard
                    title="Malware Intelligence"
                    desc={`${intelSummary?.summary?.observedMalwareFamilies || 0} malware families tracked across live threat feeds.`}
                    status={risk.score > 50 ? 'Critical' : 'Active'}
                />
                <div className="p-6 rounded-3xl card-gradient flex flex-col justify-between gap-4">
                    <div>
                        <h4 className="font-bold text-slate-900 flex items-center gap-2">
                            <Radar size={16} className="text-primary" /> Deep Threat Intel Workbench
                        </h4>
                        <p className="text-xs text-slate-600 leading-relaxed mt-2">
                            Inspect MITRE actors, IOC clusters, CVSS priority & geographic feeds.
                        </p>
                    </div>
                    <button
                        type="button"
                        onClick={() => navigate('/intelligence')}
                        className="px-4 py-2.5 rounded-xl bg-blue-50 hover:bg-blue-100 text-primary border border-blue-200 text-xs font-bold cursor-pointer"
                    >
                        Open Threat Intel
                    </button>
                </div>
            </div>
        </div>
    );
};

const InsightCard = ({ title, desc, status }) => (
    <div className="p-6 rounded-3xl card-gradient">
        <div className="flex justify-between items-start mb-3">
            <h4 className="font-bold text-slate-900">{title}</h4>
            <span className={`px-2.5 py-0.5 rounded-full text-[10px] font-bold uppercase border ${status === 'Critical' ? 'bg-red-50 text-danger border-red-200' : 'bg-blue-50 text-primary border-blue-200'}`}>
                {status}
            </span>
        </div>
        <p className="text-xs text-slate-600 leading-relaxed">{desc}</p>
    </div>
);

export default Insights;
