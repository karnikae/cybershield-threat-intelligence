import React, { useState, useEffect, useCallback } from 'react';
import {
    BrainCircuit,
    AlertTriangle,
    ShieldCheck,
    Zap,
    Activity,
    Cpu,
    RefreshCw,
    Clock,
    CheckCircle2,
    ServerCrash,
    TrendingUp,
    Database,
    Search,
    Download,
} from 'lucide-react';
import {
    ResponsiveContainer,
    AreaChart,
    Area,
    XAxis,
    YAxis,
    CartesianGrid,
    Tooltip,
} from 'recharts';
import {
    getPredictions,
    getMlHealth,
    getMlMetrics,
    getMlHistory,
    getMlForecast,
    predictIndicator,
    predictVulnerability,
    retrainMlModels,
} from '../api';
import { exportToCsv, exportToJson } from '../utils/exportHelpers';

const RISK_STYLES = {
    critical: 'bg-red-50 text-red-700 border-red-200',
    high: 'bg-orange-50 text-orange-700 border-orange-200',
    medium: 'bg-amber-50 text-amber-700 border-amber-200',
    low: 'bg-emerald-50 text-emerald-700 border-emerald-200',
};

const TABS = [
    { id: 'scanner', label: 'AI Prediction Engine' },
    { id: 'forecast', label: 'Forecast & Alerts' },
    { id: 'models', label: 'Model Performance' },
    { id: 'history', label: 'Prediction History' },
];

const Predictions = () => {
    const [activeTab, setActiveTab] = useState('scanner');
    const [mlHealth, setMlHealth] = useState(null);
    const [mlMetrics, setMlMetrics] = useState(null);
    const [forecast, setForecast] = useState(null);
    const [history, setHistory] = useState([]);
    const [ruleAlerts, setRuleAlerts] = useState([]);

    const [loading, setLoading] = useState(true);
    const [error, setError] = useState('');
    const [notice, setNotice] = useState('');

    const [indicatorInput, setIndicatorInput] = useState('https://paypal-verify-login.xyz/auth');
    const [analyzingIndicator, setAnalyzingIndicator] = useState(false);

    const [vulnForm, setVulnForm] = useState({
        cve_id: 'CVE-2026-1042',
        cvss_vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H',
        description: 'Unauthenticated remote code execution vulnerability allows attackers to run arbitrary commands.',
        is_kev: false,
    });
    const [analyzingVuln, setAnalyzingVuln] = useState(false);

    const [latestResult, setLatestResult] = useState(null);
    const [historyQuery, setHistoryQuery] = useState('');

    const [retraining, setRetraining] = useState(false);
    const [fetchFreshOnRetrain, setFetchFreshOnRetrain] = useState(false);

    const loadDashboardData = useCallback(async () => {
        setError('');
        try {
            const [healthRes, rulesRes, historyRes] = await Promise.allSettled([
                getMlHealth(),
                getPredictions(),
                getMlHistory(40),
            ]);

            if (healthRes.status === 'fulfilled') setMlHealth(healthRes.value.data);
            if (rulesRes.status === 'fulfilled') setRuleAlerts(rulesRes.value.data || []);
            if (historyRes.status === 'fulfilled') setHistory(historyRes.value.data || []);

            const isOnline = healthRes.status === 'fulfilled' && healthRes.value.data?.online;
            if (isOnline) {
                const [metricsRes, forecastRes] = await Promise.allSettled([
                    getMlMetrics(),
                    getMlForecast(4),
                ]);
                if (metricsRes.status === 'fulfilled') setMlMetrics(metricsRes.value.data);
                if (forecastRes.status === 'fulfilled') setForecast(forecastRes.value.data);
            }
        } catch (err) {
            setError(err.userMessage || 'Unable to load AI prediction engine data.');
        } finally {
            setLoading(false);
        }
    }, []);

    useEffect(() => {
        loadDashboardData();
    }, [loadDashboardData]);

    const handleIndicatorSubmit = async (e) => {
        e.preventDefault();
        setError('');
        setNotice('');
        const trimmed = indicatorInput.trim();
        if (trimmed.length < 2) {
            setError('Enter a domain, URL, or IP address (at least 2 characters).');
            return;
        }
        setAnalyzingIndicator(true);
        try {
            const res = await predictIndicator({ indicator: trimmed, source: 'admin-predictions-ui' });
            setLatestResult({ kind: 'indicator', data: res.data });
            const histRes = await getMlHistory(40);
            setHistory(histRes.data || []);
        } catch (err) {
            setError(err.userMessage || 'Indicator prediction failed.');
        } finally {
            setAnalyzingIndicator(false);
        }
    };

    const handleVulnSubmit = async (e) => {
        e.preventDefault();
        setError('');
        setNotice('');
        if (vulnForm.description.trim().length < 5) {
            setError('Vulnerability description must be at least 5 characters.');
            return;
        }
        setAnalyzingVuln(true);
        try {
            const res = await predictVulnerability(vulnForm);
            setLatestResult({ kind: 'vulnerability', data: res.data });
            const histRes = await getMlHistory(40);
            setHistory(histRes.data || []);
        } catch (err) {
            setError(err.userMessage || 'Vulnerability prioritization failed.');
        } finally {
            setAnalyzingVuln(false);
        }
    };

    const handleRetrain = async () => {
        setError('');
        setNotice('');
        setRetraining(true);
        try {
            const res = await retrainMlModels({ fetch_fresh: fetchFreshOnRetrain });
            setNotice(`Models retrained successfully (${res.data.model_version}).`);
            await loadDashboardData();
        } catch (err) {
            setError(err.userMessage || 'Model retraining failed.');
        } finally {
            setRetraining(false);
        }
    };

    const forecastChartData = React.useMemo(() => {
        if (!forecast) return [];
        const hist = (forecast.historical_recent_weeks || []).map((item) => ({
            week: item.week_start,
            historical: item.kev_count,
            predicted: null,
        }));
        const pred = (forecast.forecasts || []).map((item) => ({
            week: item.week_start,
            historical: null,
            predicted: item.predicted_kev_count,
        }));
        if (hist.length > 0 && pred.length > 0) {
            pred[0] = { ...pred[0], historical: hist[hist.length - 1].historical };
        }
        return [...hist, ...pred];
    }, [forecast]);

    const filteredHistory = history.filter((item) => {
        if (!historyQuery.trim()) return true;
        const q = historyQuery.toLowerCase();
        return (
            (item.targetValue || '').toLowerCase().includes(q) ||
            (item.predictionCategory || '').toLowerCase().includes(q) ||
            (item.riskLevel || '').toLowerCase().includes(q)
        );
    });

    if (loading) {
        return (
            <div className="flex items-center justify-center py-24 text-slate-500 gap-3 text-sm font-medium">
                <BrainCircuit className="text-primary" />
                <span>Connecting to CyberShield AI Prediction Engine...</span>
            </div>
        );
    }

    return (
        <div className="space-y-6">
            <header className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
                <div className="flex items-center gap-4">
                    <div className="p-3 rounded-2xl bg-violet-50 border border-violet-200 text-accent">
                        <BrainCircuit size={28} />
                    </div>
                    <div>
                        <h1 className="text-3xl font-black tracking-tight text-slate-900">AI Prediction Engine</h1>
                        <p className="text-slate-500 text-sm mt-0.5">
                            Trained XGBoost, IsolationForest, and CISA KEV forecasting models paired with behavioral alerts
                        </p>
                    </div>
                </div>

                <div className="flex flex-wrap items-center gap-2.5">
                    <div className={`flex items-center gap-2 px-3.5 py-2 rounded-xl border text-xs font-bold ${
                        mlHealth?.online
                            ? 'bg-emerald-50 border-emerald-200 text-emerald-700'
                            : 'bg-red-50 border-red-200 text-red-700'
                    }`}>
                        {mlHealth?.online ? <CheckCircle2 size={15} /> : <ServerCrash size={15} />}
                        <span>
                            {mlHealth?.online ? `ML Engine Online (${mlHealth.model_version || 'v1'})` : 'ML Engine Offline'}
                        </span>
                    </div>

                    {mlHealth?.online && (
                        <div className="flex items-center gap-2 bg-white border border-slate-200 rounded-xl px-3 py-1.5">
                            <label className="flex items-center gap-1.5 text-xs text-slate-700 cursor-pointer">
                                <input
                                    type="checkbox"
                                    checked={fetchFreshOnRetrain}
                                    onChange={(e) => setFetchFreshOnRetrain(e.target.checked)}
                                    className="accent-primary"
                                />
                                Refresh feeds
                            </label>
                            <button
                                type="button"
                                onClick={handleRetrain}
                                disabled={retraining}
                                className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-primary text-white text-xs font-bold cursor-pointer disabled:opacity-50"
                            >
                                <RefreshCw size={13} className={retraining ? 'animate-spin' : ''} />
                                {retraining ? 'Retraining...' : 'Retrain Models'}
                            </button>
                        </div>
                    )}
                </div>
            </header>

            {mlHealth && !mlHealth.online && (
                <div className="p-4 rounded-xl bg-amber-50 border border-amber-200 text-amber-800 text-sm">
                    <span className="font-bold">FastAPI ML service is unreachable ({mlHealth.serviceUrl}).</span>{' '}
                    Start <code className="px-1.5 py-0.5 rounded bg-amber-100">ml-service</code> or configure{' '}
                    <code className="px-1.5 py-0.5 rounded bg-amber-100">ML_SERVICE_URL</code> in the backend environment.
                    Saved prediction history and rule-based behavioral alerts remain available below.
                </div>
            )}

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

            <div className="flex flex-wrap gap-2 border-b border-slate-200 pb-3">
                {TABS.map((tab) => (
                    <button
                        key={tab.id}
                        type="button"
                        onClick={() => setActiveTab(tab.id)}
                        className={`px-4 py-2 rounded-xl text-xs font-bold uppercase tracking-wider transition-colors cursor-pointer ${
                            activeTab === tab.id
                                ? 'bg-primary text-white shadow-sm'
                                : 'bg-white border border-slate-200 text-slate-600 hover:bg-slate-50'
                        }`}
                    >
                        {tab.label}
                    </button>
                ))}
            </div>

            {activeTab === 'scanner' && (
                <div className="space-y-6">
                    <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                        <form onSubmit={handleIndicatorSubmit} className="p-6 rounded-3xl card-gradient space-y-4">
                            <div className="flex items-center gap-2.5">
                                <Activity className="text-primary" size={20} />
                                <h2 className="text-lg font-bold text-slate-900">Indicator Threat Classifier</h2>
                            </div>
                            <p className="text-xs text-slate-600">
                                Evaluates domains, URLs, or IPs using Malicious/Benign XGBoost, Threat-Family multi-class
                                model (phishing/malware/botnet), and benign-baseline IsolationForest.
                            </p>
                            <input
                                type="text"
                                value={indicatorInput}
                                onChange={(e) => setIndicatorInput(e.target.value)}
                                placeholder="e.g. https://paypal-verify-login.xyz/auth or 185.220.101.4"
                                className="w-full px-4 py-3 rounded-xl bg-slate-50 border border-slate-200 text-sm text-slate-900 focus:outline-none focus:border-primary"
                            />
                            <div className="flex flex-wrap gap-2 text-[11px]">
                                {['https://paypal-verify-login.xyz/auth', 'google.com', '185.220.101.4'].map((sample) => (
                                    <button
                                        key={sample}
                                        type="button"
                                        onClick={() => setIndicatorInput(sample)}
                                        className="px-2.5 py-1 rounded-lg bg-slate-100 hover:bg-slate-200 text-slate-700 font-mono cursor-pointer"
                                    >
                                        {sample}
                                    </button>
                                ))}
                            </div>
                            <button
                                type="submit"
                                disabled={analyzingIndicator || !mlHealth?.online}
                                className="w-full py-3 rounded-xl bg-primary hover:bg-blue-700 text-white font-bold text-sm transition-colors disabled:opacity-50 cursor-pointer"
                            >
                                {analyzingIndicator ? 'Running ML Models...' : 'Analyze Indicator'}
                            </button>
                        </form>

                        <form onSubmit={handleVulnSubmit} className="p-6 rounded-3xl card-gradient space-y-4">
                            <div className="flex items-center gap-2.5">
                                <Cpu className="text-accent" size={20} />
                                <h2 className="text-lg font-bold text-slate-900">Vulnerability Risk Prioritizer</h2>
                            </div>
                            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                                <input
                                    type="text"
                                    value={vulnForm.cve_id}
                                    onChange={(e) => setVulnForm({ ...vulnForm, cve_id: e.target.value })}
                                    placeholder="CVE ID (optional)"
                                    className="px-4 py-2.5 rounded-xl bg-slate-50 border border-slate-200 text-sm text-slate-900"
                                />
                                <input
                                    type="text"
                                    value={vulnForm.cvss_vector}
                                    onChange={(e) => setVulnForm({ ...vulnForm, cvss_vector: e.target.value })}
                                    placeholder="CVSS Vector (optional)"
                                    className="px-4 py-2.5 rounded-xl bg-slate-50 border border-slate-200 text-xs font-mono text-slate-900"
                                />
                            </div>
                            <textarea
                                rows={2}
                                value={vulnForm.description}
                                onChange={(e) => setVulnForm({ ...vulnForm, description: e.target.value })}
                                placeholder="Describe vulnerability impact and attack surface..."
                                className="w-full px-4 py-2.5 rounded-xl bg-slate-50 border border-slate-200 text-sm text-slate-900"
                            />
                            <div className="flex items-center justify-between">
                                <label className="flex items-center gap-2 text-xs text-slate-700 font-medium cursor-pointer">
                                    <input
                                        type="checkbox"
                                        checked={vulnForm.is_kev}
                                        onChange={(e) => setVulnForm({ ...vulnForm, is_kev: e.target.checked })}
                                        className="accent-danger"
                                    />
                                    Listed in CISA KEV (Known Exploited)
                                </label>
                                <button
                                    type="submit"
                                    disabled={analyzingVuln || !mlHealth?.online}
                                    className="px-5 py-2.5 rounded-xl bg-accent hover:bg-violet-700 text-white font-bold text-sm transition-colors disabled:opacity-50 cursor-pointer"
                                >
                                    {analyzingVuln ? 'Scoring...' : 'Prioritize CVE'}
                                </button>
                            </div>
                        </form>
                    </div>

                    {latestResult && <PredictionDetailCard result={latestResult} />}
                </div>
            )}

            {activeTab === 'forecast' && (
                <div className="space-y-6">
                    {forecast ? (
                        <div className="p-6 rounded-3xl card-gradient space-y-5">
                            <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-3">
                                <div>
                                    <h2 className="text-xl font-bold text-slate-900 flex items-center gap-2">
                                        <TrendingUp className="text-primary" size={20} />
                                        Weekly CISA KEV Disclosure Forecast
                                    </h2>
                                    <p className="text-xs text-slate-600 mt-1">{forecast.scope_note}</p>
                                </div>
                                <div className="flex gap-3 text-xs">
                                    <div className="px-3 py-2 rounded-xl bg-slate-50 border border-slate-200">
                                        <span className="text-slate-500 block">Model MAE</span>
                                        <span className="font-bold text-primary">{forecast.validation_metrics?.mae}</span>{' '}
                                        <span className="text-slate-400">
                                            (naive {forecast.validation_metrics?.naive_lag1_baseline_mae})
                                        </span>
                                    </div>
                                    <div className="px-3 py-2 rounded-xl bg-slate-50 border border-slate-200">
                                        <span className="text-slate-500 block">Model RMSE</span>
                                        <span className="font-bold text-accent">{forecast.validation_metrics?.rmse}</span>
                                    </div>
                                </div>
                            </div>

                            <div className="h-72 w-full">
                                <ResponsiveContainer width="100%" height="100%">
                                    <AreaChart data={forecastChartData}>
                                        <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                                        <XAxis dataKey="week" stroke="#64748b" fontSize={11} />
                                        <YAxis stroke="#64748b" fontSize={11} />
                                        <Tooltip contentStyle={{ backgroundColor: '#ffffff', borderColor: '#cbd5e1', borderRadius: '12px', color: '#0f172a' }} />
                                        <Area type="monotone" dataKey="historical" name="Historical KEV Count" stroke="#2563eb" fill="#2563eb" fillOpacity={0.18} />
                                        <Area type="monotone" dataKey="predicted" name="Forecast KEV Count" stroke="#7c3aed" fill="#7c3aed" fillOpacity={0.22} />
                                    </AreaChart>
                                </ResponsiveContainer>
                            </div>
                        </div>
                    ) : (
                        <div className="p-6 rounded-2xl bg-white border border-slate-200 text-sm text-slate-600">
                            Start the ML service to inspect live CISA KEV weekly volume forecasts.
                        </div>
                    )}

                    <section className="space-y-4">
                        <h2 className="text-lg font-bold text-slate-900">Behavioral Rule Alerts</h2>
                        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-5">
                            {ruleAlerts.map((p, i) => (
                                <div key={i} className={`p-5 rounded-2xl card-gradient border-l-4 ${p.level === 'Critical' ? 'border-l-danger' : 'border-l-primary'}`}>
                                    <div className="flex items-start justify-between mb-3">
                                        <div className={`p-2.5 rounded-xl ${p.level === 'Critical' ? 'bg-red-50 text-danger' : 'bg-blue-50 text-primary'}`}>
                                            {p.level === 'Critical' ? <AlertTriangle size={18} /> : <Zap size={18} />}
                                        </div>
                                        <span className={`px-2.5 py-0.5 rounded-full text-[10px] font-bold uppercase ${p.level === 'Critical' ? 'bg-red-50 text-red-700' : 'bg-blue-50 text-blue-700'}`}>
                                            {p.level} RISK
                                        </span>
                                    </div>
                                    <h3 className="text-base font-bold text-slate-900 mb-1.5">{p.type || 'Behavioral Alert'}</h3>
                                    <p className="text-xs text-slate-600 leading-relaxed mb-3">{p.reason}</p>
                                    {p.target && (
                                        <div className="p-2.5 rounded-xl bg-slate-50 border border-slate-200 font-mono text-xs text-slate-800">
                                            Vector: {p.target}
                                        </div>
                                    )}
                                </div>
                            ))}
                            {ruleAlerts.length === 0 && (
                                <div className="col-span-full flex flex-col items-center justify-center gap-3 p-12 border border-dashed border-slate-300 rounded-3xl bg-white">
                                    <ShieldCheck size={36} className="text-emerald-600" />
                                    <p className="text-sm text-slate-600">No behavioral rule escalations triggered right now.</p>
                                </div>
                            )}
                        </div>
                    </section>
                </div>
            )}

            {activeTab === 'models' && (
                <div className="space-y-6">
                    {!mlMetrics ? (
                        <div className="p-8 rounded-3xl card-gradient text-sm text-slate-600">
                            Model evaluation metrics are unavailable while the ML service is offline.
                        </div>
                    ) : (
                        <>
                            <div className="p-5 rounded-3xl card-gradient flex flex-wrap items-center justify-between gap-4 text-xs text-slate-700">
                                <div className="flex flex-wrap gap-6">
                                    <div>
                                        <span className="text-slate-500 block">Active Version</span>
                                        <span className="font-bold text-slate-900">{mlMetrics.model_version}</span>
                                    </div>
                                    <div>
                                        <span className="text-slate-500 block">Trained At</span>
                                        <span className="font-mono text-slate-900">{new Date(mlMetrics.trained_at).toLocaleString()}</span>
                                    </div>
                                    <div>
                                        <span className="text-slate-500 block">Public Datasets</span>
                                        <span className="font-bold text-primary">{(mlMetrics.datasets || []).length} verified sources</span>
                                    </div>
                                </div>
                                <button
                                    type="button"
                                    onClick={() => exportToJson('cybershield-ml-metrics.json', mlMetrics)}
                                    className="px-3.5 py-2 rounded-xl bg-slate-100 hover:bg-slate-200 text-slate-700 font-bold flex items-center gap-1.5 cursor-pointer"
                                >
                                    <Download size={13} /> Export Metrics JSON
                                </button>
                            </div>

                            <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                                {Object.entries(mlMetrics.models || {}).map(([key, info]) => (
                                    <div key={key} className="p-6 rounded-3xl card-gradient space-y-4">
                                        <div className="flex items-start justify-between gap-2">
                                            <div>
                                                <h3 className="text-base font-bold text-slate-900">{info.model_name}</h3>
                                                <p className="text-xs text-slate-500">{info.algorithm}</p>
                                            </div>
                                            <span className="px-2.5 py-1 rounded-full bg-blue-50 text-primary border border-blue-200 text-[10px] font-bold uppercase">
                                                {key.replace(/_/g, ' ')}
                                            </span>
                                        </div>

                                        <p className="text-xs text-slate-700">{info.task}</p>

                                        <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-xs">
                                            {Object.entries(info.metrics || {})
                                                .filter(([, v]) => typeof v === 'number')
                                                .map(([mKey, mVal]) => (
                                                    <div key={mKey} className="p-2.5 rounded-xl bg-slate-50 border border-slate-200">
                                                        <span className="text-[10px] text-slate-500 uppercase block">{mKey.replace(/_/g, ' ')}</span>
                                                        <span className="font-bold text-slate-900">{mVal}</span>
                                                    </div>
                                                ))}
                                        </div>

                                        {Array.isArray(info.metrics?.confusion_matrix) && (
                                            <div className="text-xs">
                                                <p className="text-[10px] uppercase tracking-wider text-slate-500 mb-1.5 font-bold">
                                                    Confusion Matrix ({(info.metrics.labels || []).join(' / ')})
                                                </p>
                                                <div className="inline-block rounded-xl overflow-hidden border border-slate-200">
                                                    <table className="text-center font-mono text-[11px]">
                                                        <tbody>
                                                            {info.metrics.confusion_matrix.map((row, rIdx) => (
                                                                <tr key={rIdx} className="border-b border-slate-200 last:border-0">
                                                                    {row.map((cell, cIdx) => (
                                                                        <td
                                                                            key={cIdx}
                                                                            className={`px-3 py-1.5 ${
                                                                                rIdx === cIdx
                                                                                    ? 'bg-emerald-50 text-emerald-700 font-bold'
                                                                                    : 'bg-slate-50 text-slate-600'
                                                                            }`}
                                                                        >
                                                                            {cell}
                                                                        </td>
                                                                    ))}
                                                                </tr>
                                                            ))}
                                                        </tbody>
                                                    </table>
                                                </div>
                                            </div>
                                        )}

                                        {info.scope_note && (
                                            <p className="text-[11px] text-amber-800 bg-amber-50 border border-amber-200 rounded-xl p-3">
                                                {info.scope_note}
                                            </p>
                                        )}
                                    </div>
                                ))}
                            </div>

                            <div className="p-6 rounded-3xl card-gradient space-y-3">
                                <h3 className="text-base font-bold text-slate-900 flex items-center gap-2">
                                    <Database size={18} className="text-primary" /> Dataset Provenance & Licensing
                                </h3>
                                <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3 text-xs">
                                    {(mlMetrics.datasets || []).map((ds) => (
                                        <div key={ds.id} className="p-3 rounded-xl bg-slate-50 border border-slate-200 space-y-1">
                                            <p className="font-bold text-slate-900">{ds.id}</p>
                                            <p className="text-slate-600">{ds.provider}</p>
                                            <p className="text-[11px] text-slate-500">{ds.license}</p>
                                        </div>
                                    ))}
                                </div>
                            </div>
                        </>
                    )}
                </div>
            )}

            {activeTab === 'history' && (
                <div className="space-y-4">
                    <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
                        <h2 className="text-lg font-bold text-slate-900 flex items-center gap-2">
                            <Clock size={18} className="text-primary" /> Recent AI Predictions
                        </h2>
                        <div className="flex items-center gap-2 w-full sm:w-auto">
                            <div className="relative flex-1 sm:w-64">
                                <Search size={15} className="absolute left-3.5 top-2.5 text-slate-400" />
                                <input
                                    type="text"
                                    value={historyQuery}
                                    onChange={(e) => setHistoryQuery(e.target.value)}
                                    placeholder="Filter target, category, risk..."
                                    className="w-full pl-9 pr-4 py-2 rounded-xl bg-white border border-slate-200 text-xs text-slate-900"
                                />
                            </div>
                            <button
                                type="button"
                                disabled={filteredHistory.length === 0}
                                onClick={() =>
                                    exportToCsv('cybershield-ai-predictions.csv', filteredHistory, [
                                        { label: 'Predicted At', key: 'predictedAt' },
                                        { label: 'Target Type', key: 'targetType' },
                                        { label: 'Target Value', key: 'targetValue' },
                                        { label: 'Category', key: 'predictionCategory' },
                                        { label: 'Probability', key: 'probability' },
                                        { label: 'Risk Level', key: 'riskLevel' },
                                        { label: 'Model Version', key: 'modelVersion' },
                                    ])
                                }
                                className="px-3 py-2 rounded-xl bg-white border border-slate-200 hover:bg-slate-50 text-xs font-bold text-slate-700 flex items-center gap-1 cursor-pointer disabled:opacity-50"
                            >
                                <Download size={13} /> CSV
                            </button>
                        </div>
                    </div>

                    <div className="rounded-3xl card-gradient overflow-x-auto">
                        <table className="w-full text-left text-xs">
                            <thead className="border-b border-slate-200 bg-slate-50 text-slate-500 uppercase tracking-wider text-[10px]">
                                <tr>
                                    <th className="p-4">Timestamp</th>
                                    <th className="p-4">Type</th>
                                    <th className="p-4">Target</th>
                                    <th className="p-4">Category</th>
                                    <th className="p-4">Probability</th>
                                    <th className="p-4">Risk</th>
                                    <th className="p-4">Model</th>
                                </tr>
                            </thead>
                            <tbody className="divide-y divide-slate-100">
                                {filteredHistory.map((item) => (
                                    <tr key={item._id} className="hover:bg-slate-50 transition-colors">
                                        <td className="p-4 font-mono text-slate-500 whitespace-nowrap">
                                            {new Date(item.predictedAt || item.createdAt).toLocaleString()}
                                        </td>
                                        <td className="p-4 uppercase text-[10px] font-bold text-slate-600">{item.targetType}</td>
                                        <td className="p-4 font-mono text-slate-900 max-w-xs truncate">{item.targetValue}</td>
                                        <td className="p-4 font-semibold text-primary">{item.predictionCategory}</td>
                                        <td className="p-4 font-bold text-slate-900">{Math.round((item.probability || 0) * 1000) / 10}%</td>
                                        <td className="p-4">
                                            <span className={`px-2.5 py-0.5 rounded-full border text-[10px] font-bold uppercase ${RISK_STYLES[item.riskLevel] || RISK_STYLES.low}`}>
                                                {item.riskLevel}
                                            </span>
                                        </td>
                                        <td className="p-4 text-slate-500 font-mono">{item.modelVersion}</td>
                                    </tr>
                                ))}
                                {filteredHistory.length === 0 && (
                                    <tr>
                                        <td colSpan={7} className="p-10 text-center text-slate-400">
                                            No AI predictions recorded yet. Run an indicator or vulnerability scan in the AI Prediction Engine tab.
                                        </td>
                                    </tr>
                                )}
                            </tbody>
                        </table>
                    </div>
                </div>
            )}
        </div>
    );
};

const PredictionDetailCard = ({ result }) => {
    const { kind, data } = result;
    const isIndicator = kind === 'indicator';
    const prob = isIndicator ? data.malicious_probability : data.high_critical_probability;
    const riskLevel = isIndicator ? data.risk_level : data.priority_level;
    const category = isIndicator ? data.prediction_category : `priority_${data.priority_level}`;
    const targetLabel = isIndicator ? data.extracted_host : data.cve_id || 'Custom Vulnerability';

    return (
        <div className="p-6 rounded-3xl card-gradient space-y-5">
            <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-4">
                <div>
                    <div className="flex items-center gap-2 text-xs text-slate-500">
                        <span className="uppercase font-bold tracking-wider">
                            {isIndicator ? 'Indicator Classification' : 'Vulnerability Priority'}
                        </span>
                        <span>•</span>
                        <span className="font-mono">{data.model_name} ({data.model_version})</span>
                    </div>
                    <h3 className="text-xl font-bold text-slate-900 mt-1 font-mono">{targetLabel}</h3>
                </div>
                <div className="flex items-center gap-2.5">
                    <span className="px-3.5 py-1 rounded-full bg-blue-50 text-primary border border-blue-200 text-xs font-bold uppercase">
                        {category}
                    </span>
                    <span className={`px-3.5 py-1 rounded-full border text-xs font-bold uppercase ${RISK_STYLES[riskLevel] || RISK_STYLES.low}`}>
                        {riskLevel} risk
                    </span>
                </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                <div className="p-4 rounded-2xl bg-slate-50 border border-slate-200">
                    <p className="text-[11px] text-slate-500 uppercase font-bold">
                        {isIndicator ? 'Malicious Probability' : 'High / Critical Probability'}
                    </p>
                    <p className="text-2xl font-black text-slate-900 mt-1">{(prob * 100).toFixed(1)}%</p>
                    <div className="w-full h-2 rounded-full bg-slate-200 mt-2 overflow-hidden">
                        <div className="h-full bg-primary" style={{ width: `${Math.min(100, Math.round(prob * 100))}%` }} />
                    </div>
                </div>

                {isIndicator && data.threat_family && (
                    <div className="p-4 rounded-2xl bg-slate-50 border border-slate-200 space-y-1.5">
                        <p className="text-[11px] text-slate-500 uppercase font-bold">Threat Family Probabilities</p>
                        {Object.entries(data.threat_family.probabilities || {}).map(([cls, p]) => (
                            <div key={cls} className="flex justify-between text-xs">
                                <span className="capitalize text-slate-700">{cls}</span>
                                <span className="font-mono font-bold text-slate-900">{(p * 100).toFixed(1)}%</span>
                            </div>
                        ))}
                    </div>
                )}

                {isIndicator && data.anomaly && (
                    <div className="p-4 rounded-2xl bg-slate-50 border border-slate-200 space-y-1">
                        <p className="text-[11px] text-slate-500 uppercase font-bold">IsolationForest Anomaly</p>
                        <p className="text-base font-bold text-slate-900">
                            {data.anomaly.is_anomalous ? 'Anomalous Pattern' : 'Within Baseline'}
                        </p>
                        <p className="text-xs text-slate-500 font-mono">Anomaly score: {data.anomaly.anomaly_score}</p>
                    </div>
                )}

                {!isIndicator && (
                    <div className="md:col-span-2 p-4 rounded-2xl bg-slate-50 border border-slate-200 space-y-1">
                        <p className="text-[11px] text-slate-500 uppercase font-bold">Parsed Pre-Impact CVSS Attributes</p>
                        <p className="text-xs font-mono text-slate-800">
                            AV={data.parsed_vector?.AV} | AC={data.parsed_vector?.AC} | PR={data.parsed_vector?.PR} |
                            UI={data.parsed_vector?.UI} | S={data.parsed_vector?.S} | KEV={String(data.is_kev)}
                        </p>
                    </div>
                )}
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                <div className="p-4 rounded-2xl bg-slate-50 border border-slate-200 space-y-2">
                    <p className="text-[11px] uppercase tracking-wider text-slate-500 font-bold">Top Contributing Features</p>
                    {(data.top_contributing_features || []).map((f, idx) => (
                        <div key={idx} className="flex items-center justify-between text-xs">
                            <span className="font-mono text-slate-800">
                                {f.feature} <span className="text-slate-500">= {String(f.value)}</span>
                            </span>
                            <span className="font-mono font-semibold text-primary">
                                weight {(f.model_importance * 100).toFixed(1)}%
                            </span>
                        </div>
                    ))}
                </div>

                <div className="p-4 rounded-2xl bg-slate-50 border border-slate-200 space-y-3 text-xs">
                    <div>
                        <p className="text-[11px] uppercase tracking-wider text-slate-500 font-bold mb-1">Explanation</p>
                        <p className="text-slate-800 leading-relaxed">{data.explanation}</p>
                    </div>
                    <div>
                        <p className="text-[11px] uppercase tracking-wider text-emerald-700 font-bold mb-1">
                            Recommended Defensive Action
                        </p>
                        <p className="text-emerald-800 leading-relaxed font-medium">{data.recommended_action}</p>
                    </div>
                    <p className="text-[11px] text-slate-500 font-mono">
                        Predicted at {new Date(data.predicted_at).toLocaleString()}
                    </p>
                </div>
            </div>
        </div>
    );
};

export default Predictions;
