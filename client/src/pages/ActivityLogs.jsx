import React, { useState, useEffect, useCallback } from 'react';
import { getLogs, addLog } from '../api';
import { ClipboardList, PlusCircle, RefreshCw, X, AlertCircle, CheckCircle2, Info, AlertTriangle, Download, Search } from 'lucide-react';
import { exportToCsv, exportToJson } from '../utils/exportHelpers';

const LEVEL_STYLES = {
    critical: 'bg-red-50 text-red-700 border-red-200',
    warning: 'bg-amber-50 text-amber-700 border-amber-200',
    info: 'bg-blue-50 text-blue-700 border-blue-200',
};

const ActivityLogs = () => {
    const [logs, setLogs] = useState([]);
    const [searchQuery, setSearchQuery] = useState('');
    const [levelFilter, setLevelFilter] = useState('all');
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState('');
    const [isModalOpen, setIsModalOpen] = useState(false);
    const [submitting, setSubmitting] = useState(false);
    const [form, setForm] = useState({ activity: '', status: 'LOGGED', level: 'info' });

    const loadLogs = useCallback(async () => {
        setError('');
        try {
            const res = await getLogs();
            setLogs(res.data || []);
        } catch (err) {
            setError(err.userMessage || 'Failed to load activity logs.');
        } finally {
            setLoading(false);
        }
    }, []);

    useEffect(() => {
        loadLogs();
    }, [loadLogs]);

    const handleSubmit = async (e) => {
        e.preventDefault();
        if (!form.activity.trim() || !form.status.trim()) return;
        setSubmitting(true);
        setError('');
        try {
            await addLog({
                activity: form.activity.trim(),
                status: form.status.trim().toUpperCase(),
                level: form.level,
            });
            setForm({ activity: '', status: 'LOGGED', level: 'info' });
            setIsModalOpen(false);
            await loadLogs();
        } catch (err) {
            setError(err.userMessage || 'Failed to create activity log.');
        } finally {
            setSubmitting(false);
        }
    };

    const filteredLogs = logs.filter((log) => {
        if (levelFilter !== 'all' && (log.level || 'info') !== levelFilter) return false;
        if (!searchQuery.trim()) return true;
        const q = searchQuery.toLowerCase();
        return (
            (log.activity || '').toLowerCase().includes(q) ||
            (log.actor || '').toLowerCase().includes(q) ||
            (log.status || '').toLowerCase().includes(q)
        );
    });

    const handleExportCsv = () => {
        exportToCsv(
            `cybershield-audit-logs-${new Date().toISOString().slice(0, 10)}.csv`,
            filteredLogs,
            [
                { label: 'Timestamp', key: 'time' },
                { label: 'Activity', key: 'activity' },
                { label: 'Actor', key: 'actor' },
                { label: 'Severity', key: 'level' },
                { label: 'Status', key: 'status' },
            ]
        );
    };

    return (
        <div className="space-y-6">
            <header className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
                <div className="flex items-center gap-4">
                    <div className="p-3 rounded-2xl bg-blue-50 border border-blue-200 text-primary">
                        <ClipboardList size={26} />
                    </div>
                    <div>
                        <h1 className="text-3xl font-black tracking-tight text-slate-900">Activity & Audit Logs</h1>
                        <p className="text-slate-500 text-xs uppercase tracking-widest font-semibold mt-0.5">
                            Immutable security event & administrator action trail
                        </p>
                    </div>
                </div>

                <div className="flex flex-wrap items-center gap-2.5">
                    <button
                        type="button"
                        onClick={handleExportCsv}
                        disabled={filteredLogs.length === 0}
                        className="px-3.5 py-2.5 rounded-xl bg-white border border-slate-200 text-slate-700 hover:bg-slate-50 text-xs font-bold flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
                    >
                        <Download size={14} /> Export CSV
                    </button>
                    <button
                        type="button"
                        onClick={() => exportToJson('cybershield-audit-logs.json', filteredLogs)}
                        disabled={filteredLogs.length === 0}
                        className="px-3.5 py-2.5 rounded-xl bg-white border border-slate-200 text-slate-700 hover:bg-slate-50 text-xs font-bold flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
                    >
                        <Download size={14} /> JSON
                    </button>
                    <button
                        type="button"
                        onClick={loadLogs}
                        className="px-3.5 py-2.5 rounded-xl bg-white border border-slate-200 text-slate-700 hover:bg-slate-50 text-xs font-bold flex items-center gap-1.5 cursor-pointer"
                    >
                        <RefreshCw size={14} /> Refresh
                    </button>
                    <button
                        type="button"
                        onClick={() => setIsModalOpen(true)}
                        className="px-4 py-2.5 rounded-xl bg-primary hover:bg-blue-700 text-white text-xs font-bold flex items-center gap-1.5 shadow-sm cursor-pointer"
                    >
                        <PlusCircle size={15} /> Add Entry
                    </button>
                </div>
            </header>

            <div className="p-4 rounded-2xl card-gradient flex flex-col sm:flex-row gap-3">
                <div className="relative flex-1">
                    <Search size={15} className="absolute left-3.5 top-3 text-slate-400" />
                    <input
                        type="text"
                        value={searchQuery}
                        onChange={(e) => setSearchQuery(e.target.value)}
                        placeholder="Search activity, actor, or status..."
                        className="w-full pl-9 pr-4 py-2 rounded-xl bg-slate-50 border border-slate-200 text-xs text-slate-900"
                    />
                </div>
                <select
                    value={levelFilter}
                    onChange={(e) => setLevelFilter(e.target.value)}
                    className="px-3.5 py-2 rounded-xl bg-slate-50 border border-slate-200 text-xs font-semibold text-slate-700"
                >
                    <option value="all">All Levels</option>
                    <option value="critical">Critical</option>
                    <option value="warning">Warning</option>
                    <option value="info">Info</option>
                </select>
            </div>

            {error && (
                <div className="p-4 rounded-xl bg-red-50 border border-red-200 text-red-700 text-sm flex items-center gap-3 font-medium">
                    <AlertCircle size={18} />
                    <span>{error}</span>
                </div>
            )}

            <div className="card-gradient rounded-3xl overflow-hidden">
                {loading ? (
                    <div className="py-16 text-center text-slate-500 text-sm">Loading audit trail...</div>
                ) : (
                    <div className="overflow-x-auto">
                        <table className="w-full text-left text-sm">
                            <thead>
                                <tr className="bg-slate-50 border-b border-slate-200 text-[11px] uppercase font-bold tracking-wider text-slate-500">
                                    <th className="px-6 py-4">Timestamp</th>
                                    <th className="px-6 py-4">Event / Activity</th>
                                    <th className="px-6 py-4">Actor</th>
                                    <th className="px-6 py-4">Severity</th>
                                    <th className="px-6 py-4">Status</th>
                                </tr>
                            </thead>
                            <tbody className="divide-y divide-slate-100">
                                {filteredLogs.map((log) => (
                                    <tr key={log._id} className="hover:bg-slate-50 transition-colors">
                                        <td className="px-6 py-4 text-xs font-mono text-slate-500 whitespace-nowrap">
                                            {new Date(log.time).toLocaleString()}
                                        </td>
                                        <td className="px-6 py-4 text-sm font-medium text-slate-900">{log.activity}</td>
                                        <td className="px-6 py-4 text-xs font-mono text-slate-600">{log.actor || 'system'}</td>
                                        <td className="px-6 py-4">
                                            <span className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-[10px] font-bold uppercase border ${LEVEL_STYLES[log.level] || LEVEL_STYLES.info}`}>
                                                {log.level === 'critical' ? <AlertTriangle size={12} /> : log.level === 'warning' ? <AlertCircle size={12} /> : <Info size={12} />}
                                                {log.level || 'info'}
                                            </span>
                                        </td>
                                        <td className="px-6 py-4">
                                            <span className="inline-flex items-center gap-1.5 text-xs font-bold text-emerald-700">
                                                <CheckCircle2 size={13} />
                                                {log.status}
                                            </span>
                                        </td>
                                    </tr>
                                ))}
                                {filteredLogs.length === 0 && (
                                    <tr>
                                        <td colSpan={5} className="px-6 py-16 text-center text-slate-400 text-sm">
                                            No activity logs matched current filters.
                                        </td>
                                    </tr>
                                )}
                            </tbody>
                        </table>
                    </div>
                )}
            </div>

            {isModalOpen && (
                <div className="fixed inset-0 z-[100] flex items-center justify-center p-4">
                    <div className="absolute inset-0 bg-slate-900/50 backdrop-blur-xs" onClick={() => setIsModalOpen(false)} />
                    <div className="bg-white border border-slate-200 shadow-2xl rounded-3xl p-7 w-full max-w-md relative z-10">
                        <div className="flex items-center justify-between mb-5">
                            <h2 className="text-xl font-bold text-slate-900">Record Audit Entry</h2>
                            <button type="button" onClick={() => setIsModalOpen(false)} className="p-2 hover:bg-slate-100 rounded-full text-slate-500">
                                <X size={18} />
                            </button>
                        </div>
                        <form onSubmit={handleSubmit} className="space-y-4">
                            <div className="space-y-1.5">
                                <label className="text-xs font-bold uppercase text-slate-600">Activity Description</label>
                                <input
                                    type="text"
                                    required
                                    value={form.activity}
                                    onChange={(e) => setForm({ ...form, activity: e.target.value })}
                                    placeholder="e.g. Manual firewall audit completed"
                                    className="w-full bg-slate-50 border border-slate-200 rounded-xl px-4 py-3 text-sm text-slate-900"
                                />
                            </div>
                            <div className="grid grid-cols-2 gap-3">
                                <div className="space-y-1.5">
                                    <label className="text-xs font-bold uppercase text-slate-600">Status</label>
                                    <input
                                        type="text"
                                        required
                                        value={form.status}
                                        onChange={(e) => setForm({ ...form, status: e.target.value })}
                                        className="w-full bg-slate-50 border border-slate-200 rounded-xl px-4 py-3 text-sm text-slate-900"
                                    />
                                </div>
                                <div className="space-y-1.5">
                                    <label className="text-xs font-bold uppercase text-slate-600">Level</label>
                                    <select
                                        value={form.level}
                                        onChange={(e) => setForm({ ...form, level: e.target.value })}
                                        className="w-full bg-slate-50 border border-slate-200 rounded-xl px-4 py-3 text-sm text-slate-900"
                                    >
                                        <option value="info">Info</option>
                                        <option value="warning">Warning</option>
                                        <option value="critical">Critical</option>
                                    </select>
                                </div>
                            </div>
                            <button
                                type="submit"
                                disabled={submitting}
                                className="w-full bg-primary hover:bg-blue-700 text-white py-3 rounded-xl font-bold text-sm cursor-pointer disabled:opacity-50"
                            >
                                {submitting ? 'Saving...' : 'Save Audit Log'}
                            </button>
                        </form>
                    </div>
                </div>
            )}
        </div>
    );
};

export default ActivityLogs;
