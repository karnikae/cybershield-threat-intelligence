import React, { useState, useEffect, useCallback } from 'react';
import { getThreats, addThreat, deleteThreat } from '../api';
import { Search, ShieldAlert, Cpu, CheckCircle, PlusCircle, X, AlertCircle, Trash2, Download } from 'lucide-react';
import { isValidIpAddress } from '../utils/threatHelpers';
import { exportToCsv, exportToJson } from '../utils/exportHelpers';

const ORIGIN_BADGE = {
    live: 'bg-blue-50 text-blue-700 border-blue-200',
    manual: 'bg-violet-50 text-violet-700 border-violet-200',
    demo: 'bg-slate-100 text-slate-600 border-slate-200',
};

const ThreatList = () => {
    const [threats, setThreats] = useState([]);
    const [searchTerm, setSearchTerm] = useState('');
    const [severityFilter, setSeverityFilter] = useState('all');
    const [originFilter, setOriginFilter] = useState('all');
    const [loading, setLoading] = useState(true);
    const [submitting, setSubmitting] = useState(false);
    const [isModalOpen, setIsModalOpen] = useState(false);
    const [formData, setFormData] = useState({ type: 'DDoS', severity: 'low', source_ip: '' });
    const [formError, setFormError] = useState('');
    const [notification, setNotification] = useState(null);

    const role = localStorage.getItem('role') || 'user';
    const isAdmin = role === 'admin';

    const showNotice = (type, message) => {
        setNotification({ type, message });
        setTimeout(() => setNotification(null), 3500);
    };

    const loadThreats = useCallback(async () => {
        try {
            const res = await getThreats();
            setThreats(res.data || []);
        } catch (err) {
            showNotice('error', err.userMessage || 'Failed to load threats.');
        } finally {
            setLoading(false);
        }
    }, []);

    useEffect(() => {
        loadThreats();
    }, [loadThreats]);

    const handleDelete = async (id) => {
        if (!window.confirm('Are you sure you want to delete this threat log?')) return;
        try {
            await deleteThreat(id);
            showNotice('success', 'Threat deleted successfully.');
            loadThreats();
        } catch (err) {
            showNotice('error', err.userMessage || 'Failed to delete threat.');
        }
    };

    const handleSubmit = async (e) => {
        e.preventDefault();
        setFormError('');

        if (!isValidIpAddress(formData.source_ip)) {
            setFormError('Please provide a valid IPv4 or IPv6 address (e.g. 203.0.113.10).');
            return;
        }

        setSubmitting(true);
        try {
            const res = await addThreat({
                ...formData,
                source_ip: formData.source_ip.trim(),
            });
            if (res.status === 201) {
                showNotice(
                    formData.severity === 'high' ? 'alert' : 'success',
                    formData.severity === 'high' ? 'High Risk Threat Detected and logged!' : 'Threat stored successfully!'
                );
                setIsModalOpen(false);
                setFormData({ type: 'DDoS', severity: 'low', source_ip: '' });
                await loadThreats();
            }
        } catch (err) {
            setFormError(err.userMessage || 'Failed to add threat.');
        } finally {
            setSubmitting(false);
        }
    };

    const filteredThreats = threats.filter((t) => {
        if (severityFilter !== 'all' && t.severity !== severityFilter) return false;
        const origin = t.dataOrigin || 'manual';
        if (originFilter !== 'all' && origin !== originFilter) return false;
        if (!searchTerm.trim()) return true;
        const q = searchTerm.toLowerCase();
        return (
            (t.type || '').toLowerCase().includes(q) ||
            (t.indicator || '').toLowerCase().includes(q) ||
            (t.source_ip || '').includes(searchTerm) ||
            (t.country || '').toLowerCase().includes(q) ||
            (t.source || '').toLowerCase().includes(q)
        );
    });

    const handleExportCsv = () => {
        exportToCsv(
            `cybershield-threat-feed-${new Date().toISOString().slice(0, 10)}.csv`,
            filteredThreats,
            [
                { label: 'Timestamp', key: 'timestamp' },
                { label: 'Type', key: 'type' },
                { label: 'Indicator', accessor: (r) => r.indicator || r.source_ip },
                { label: 'Source IP', key: 'source_ip' },
                { label: 'Severity', key: 'severity' },
                { label: 'Status', key: 'status' },
                { label: 'Country', key: 'country' },
                { label: 'Source', key: 'source' },
                { label: 'Origin', key: 'dataOrigin' },
            ]
        );
    };

    return (
        <div className="space-y-6">
            <header className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
                <div>
                    <h1 className="text-3xl font-black tracking-tight text-slate-900">Threat Intelligence Feed</h1>
                    <p className="text-slate-500 text-sm mt-1">
                        Showing {filteredThreats.length} of {threats.length} recorded threat indicators
                    </p>
                </div>

                <div className="flex flex-wrap items-center gap-2.5">
                    <button
                        type="button"
                        onClick={handleExportCsv}
                        disabled={filteredThreats.length === 0}
                        className="px-3.5 py-2.5 rounded-xl bg-white border border-slate-200 hover:bg-slate-50 text-slate-700 text-xs font-bold flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
                    >
                        <Download size={14} /> Export CSV
                    </button>
                    <button
                        type="button"
                        onClick={() => exportToJson('cybershield-threat-feed.json', filteredThreats)}
                        disabled={filteredThreats.length === 0}
                        className="px-3.5 py-2.5 rounded-xl bg-white border border-slate-200 hover:bg-slate-50 text-slate-700 text-xs font-bold flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
                    >
                        <Download size={14} /> JSON
                    </button>
                    <button
                        type="button"
                        onClick={() => {
                            setFormError('');
                            setIsModalOpen(true);
                        }}
                        className="bg-primary hover:bg-blue-700 text-white px-4 py-2.5 rounded-xl flex items-center gap-2 text-xs font-bold transition-colors shadow-sm cursor-pointer"
                    >
                        <PlusCircle size={16} />
                        Add Threat
                    </button>
                </div>
            </header>

            {/* Filter & Search Bar */}
            <div className="p-4 rounded-2xl card-gradient flex flex-col sm:flex-row flex-wrap items-stretch sm:items-center gap-3">
                <div className="relative flex-1 min-w-[200px]">
                    <Search className="absolute left-3.5 top-1/2 -translate-y-1/2 w-4 h-4 text-slate-400" />
                    <input
                        type="text"
                        placeholder="Filter by IP, indicator, vector, country, or source..."
                        className="w-full bg-slate-50 border border-slate-200 rounded-xl pl-10 pr-4 py-2.5 text-sm text-slate-900 placeholder:text-slate-400 focus:outline-none focus:border-primary"
                        value={searchTerm}
                        onChange={(e) => setSearchTerm(e.target.value)}
                    />
                </div>
                <select
                    value={severityFilter}
                    onChange={(e) => setSeverityFilter(e.target.value)}
                    className="bg-slate-50 border border-slate-200 rounded-xl px-3.5 py-2.5 text-xs font-semibold text-slate-700"
                >
                    <option value="all">All Severities</option>
                    <option value="high">High Severity</option>
                    <option value="medium">Medium Severity</option>
                    <option value="low">Low Severity</option>
                </select>
                <select
                    value={originFilter}
                    onChange={(e) => setOriginFilter(e.target.value)}
                    className="bg-slate-50 border border-slate-200 rounded-xl px-3.5 py-2.5 text-xs font-semibold text-slate-700"
                >
                    <option value="all">All Sources</option>
                    <option value="live">Live OSINT Feeds</option>
                    <option value="manual">Manual Reports</option>
                    <option value="demo">Demo Seed</option>
                </select>
            </div>

            {notification && (
                <div className={`fixed top-6 right-6 z-50 p-4 rounded-xl flex items-center gap-3 shadow-xl ${
                    notification.type === 'alert' || notification.type === 'error'
                        ? 'bg-danger text-white'
                        : 'bg-emerald-600 text-white'
                }`}>
                    {notification.type === 'alert' || notification.type === 'error' ? <AlertCircle size={18} /> : <CheckCircle size={18} />}
                    <span className="font-bold text-sm">{notification.message}</span>
                </div>
            )}

            {isModalOpen && (
                <div className="fixed inset-0 z-[100] flex items-center justify-center p-4">
                    <div
                        className="absolute inset-0 bg-slate-900/50 backdrop-blur-xs"
                        onClick={() => setIsModalOpen(false)}
                    />
                    <div className="bg-white border border-slate-200 shadow-2xl rounded-3xl p-7 w-full max-w-md relative z-10">
                        <div className="flex items-center justify-between mb-5">
                            <div>
                                <h2 className="text-xl font-bold text-slate-900">Log New Incursion</h2>
                                <p className="text-slate-500 text-xs mt-0.5">Manual threat indicator submission</p>
                            </div>
                            <button type="button" onClick={() => setIsModalOpen(false)} className="p-2 hover:bg-slate-100 rounded-full text-slate-500">
                                <X size={18} />
                            </button>
                        </div>

                        {formError && (
                            <div className="mb-4 p-3 rounded-xl bg-red-50 border border-red-200 text-red-700 text-xs text-center font-medium">
                                {formError}
                            </div>
                        )}

                        <form onSubmit={handleSubmit} className="space-y-4">
                            <div className="space-y-1.5">
                                <label className="text-xs font-bold uppercase text-slate-600">Threat Type</label>
                                <select
                                    className="w-full bg-slate-50 border border-slate-200 rounded-xl px-4 py-3 text-sm text-slate-900"
                                    value={formData.type}
                                    onChange={(e) => setFormData({ ...formData, type: e.target.value })}
                                >
                                    <option value="DDoS">DDoS</option>
                                    <option value="Phishing">Phishing</option>
                                    <option value="Malware">Malware</option>
                                    <option value="SQL Injection">SQL Injection</option>
                                    <option value="Brute Force">Brute Force</option>
                                </select>
                            </div>

                            <div className="space-y-1.5">
                                <label className="text-xs font-bold uppercase text-slate-600">Severity</label>
                                <select
                                    className="w-full bg-slate-50 border border-slate-200 rounded-xl px-4 py-3 text-sm text-slate-900"
                                    value={formData.severity}
                                    onChange={(e) => setFormData({ ...formData, severity: e.target.value })}
                                >
                                    <option value="low">Low</option>
                                    <option value="medium">Medium</option>
                                    <option value="high">High</option>
                                </select>
                            </div>

                            <div className="space-y-1.5">
                                <label className="text-xs font-bold uppercase text-slate-600">Source IP Address</label>
                                <input
                                    type="text"
                                    placeholder="e.g. 203.0.113.10"
                                    className="w-full bg-slate-50 border border-slate-200 rounded-xl px-4 py-3 text-sm font-mono text-slate-900"
                                    required
                                    value={formData.source_ip}
                                    onChange={(e) => setFormData({ ...formData, source_ip: e.target.value })}
                                />
                            </div>

                            <button
                                type="submit"
                                disabled={submitting}
                                className="w-full bg-primary hover:bg-blue-700 text-white py-3.5 rounded-xl font-bold text-sm transition-colors mt-2 disabled:opacity-50 cursor-pointer"
                            >
                                {submitting ? 'Submitting...' : 'Submit Threat Log'}
                            </button>
                        </form>
                    </div>
                </div>
            )}

            <div className="card-gradient rounded-3xl overflow-hidden">
                {loading ? (
                    <div className="py-16 text-center text-slate-500 text-sm">Loading threat feed...</div>
                ) : (
                    <div className="overflow-x-auto">
                        <table className="w-full text-left text-sm">
                            <thead>
                                <tr className="bg-slate-50 border-b border-slate-200 text-xs font-bold uppercase tracking-wider text-slate-500">
                                    <th className="px-6 py-4">Incursion Type</th>
                                    <th className="px-6 py-4">Indicator / IP</th>
                                    <th className="px-6 py-4">Origin & Source</th>
                                    <th className="px-6 py-4">Severity</th>
                                    <th className="px-6 py-4">Timestamp</th>
                                    {isAdmin && <th className="px-6 py-4 text-right">Actions</th>}
                                </tr>
                            </thead>
                            <tbody className="divide-y divide-slate-100">
                                {filteredThreats.map((threat) => (
                                    <tr key={threat._id} className="hover:bg-slate-50 transition-colors">
                                        <td className="px-6 py-4">
                                            <div className="flex items-center gap-3">
                                                <div className={`p-2 rounded-xl ${threat.severity === 'high' ? 'bg-red-50 text-danger' : 'bg-blue-50 text-primary'}`}>
                                                    {threat.severity === 'high' ? <ShieldAlert size={17} /> : <Cpu size={17} />}
                                                </div>
                                                <div>
                                                    <span className="font-bold text-slate-900 block">{threat.type}</span>
                                                    {threat.country && <span className="text-xs text-slate-500">{threat.country}</span>}
                                                </div>
                                            </div>
                                        </td>
                                        <td className="px-6 py-4">
                                            <code className="text-xs font-mono text-slate-800 bg-slate-100 px-2.5 py-1 rounded-md block max-w-[230px] truncate">
                                                {threat.indicator || threat.source_ip}
                                            </code>
                                        </td>
                                        <td className="px-6 py-4 text-xs">
                                            <span className={`inline-block px-2 py-0.5 rounded-full border text-[10px] font-bold uppercase mr-1.5 ${ORIGIN_BADGE[threat.dataOrigin] || ORIGIN_BADGE.manual}`}>
                                                {threat.dataOrigin || 'manual'}
                                            </span>
                                            <span className="text-slate-600">{threat.source || 'Manual Entry'}</span>
                                        </td>
                                        <td className="px-6 py-4">
                                            <SeverityBadge severity={threat.severity} />
                                        </td>
                                        <td className="px-6 py-4 text-xs text-slate-500 font-mono whitespace-nowrap">
                                            {new Date(threat.timestamp).toLocaleString()}
                                        </td>
                                        {isAdmin && (
                                            <td className="px-6 py-4 text-right">
                                                <button
                                                    type="button"
                                                    onClick={() => handleDelete(threat._id)}
                                                    className="p-2 hover:bg-red-50 rounded-lg text-slate-400 hover:text-danger transition-colors cursor-pointer"
                                                    title="Delete threat"
                                                >
                                                    <Trash2 size={16} />
                                                </button>
                                            </td>
                                        )}
                                    </tr>
                                ))}
                                {filteredThreats.length === 0 && (
                                    <tr>
                                        <td colSpan={isAdmin ? 6 : 5} className="px-6 py-16 text-center text-slate-400">
                                            <div className="flex flex-col items-center gap-2">
                                                <CheckCircle size={40} className="text-slate-300" />
                                                <p className="text-sm font-semibold text-slate-600">No threats matched current filters</p>
                                            </div>
                                        </td>
                                    </tr>
                                )}
                            </tbody>
                        </table>
                    </div>
                )}
            </div>
        </div>
    );
};

const SeverityBadge = ({ severity }) => {
    const config = {
        high: 'bg-red-50 text-red-700 border-red-200',
        medium: 'bg-violet-50 text-violet-700 border-violet-200',
        low: 'bg-emerald-50 text-emerald-700 border-emerald-200',
    };
    return (
        <span className={`px-2.5 py-0.5 rounded-full text-[10px] font-bold uppercase tracking-wider border ${config[severity] || config.low}`}>
            {severity}
        </span>
    );
};

export default ThreatList;
