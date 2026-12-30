import React, { useState, useEffect, useCallback } from 'react';
import { getLogs, addLog } from '../api';
import { ClipboardList, PlusCircle, RefreshCw, X, AlertCircle, CheckCircle2, Info, AlertTriangle } from 'lucide-react';

const LEVEL_STYLES = {
    critical: 'bg-danger/10 text-danger border-danger/20',
    warning: 'bg-amber-500/10 text-amber-400 border-amber-500/20',
    info: 'bg-primary/10 text-primary border-primary/20',
};

const ActivityLogs = () => {
    const [logs, setLogs] = useState([]);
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

    return (
        <div className="space-y-8 animate-in fade-in duration-500">
            <header className="flex flex-col md:flex-row md:items-center justify-between gap-4">
                <div className="flex items-center gap-4">
                    <div className="p-3 rounded-2xl bg-primary/10 border border-primary/20 text-primary">
                        <ClipboardList size={28} />
                    </div>
                    <div>
                        <h1 className="text-3xl font-black tracking-tight uppercase">Activity <span className="text-primary font-light">Logs</span></h1>
                        <p className="text-white/40 text-xs uppercase tracking-widest font-bold mt-1">System Security & Audit Trail</p>
                    </div>
                </div>

                <div className="flex items-center gap-3">
                    <button
                        type="button"
                        onClick={loadLogs}
                        className="px-4 py-2.5 rounded-2xl bg-white/5 border border-white/10 text-white/70 hover:text-white hover:bg-white/10 transition-all text-xs font-bold flex items-center gap-2 cursor-pointer"
                    >
                        <RefreshCw size={14} />
                        Refresh
                    </button>
                    <button
                        type="button"
                        onClick={() => setIsModalOpen(true)}
                        className="px-5 py-2.5 rounded-2xl bg-primary hover:bg-primary/90 text-white text-xs font-bold flex items-center gap-2 shadow-lg shadow-primary/20 transition-all cursor-pointer"
                    >
                        <PlusCircle size={16} />
                        Add Log Entry
                    </button>
                </div>
            </header>

            {error && (
                <div className="p-4 rounded-2xl bg-danger/10 border border-danger/20 text-danger text-sm flex items-center gap-3">
                    <AlertCircle size={18} />
                    <span>{error}</span>
                </div>
            )}

            <div className="card-gradient rounded-[2rem] border border-white/5 overflow-hidden">
                {loading ? (
                    <div className="py-20 text-center text-white/40 text-sm animate-pulse">Loading audit trail...</div>
                ) : (
                    <div className="overflow-x-auto">
                        <table className="w-full text-left">
                            <thead>
                                <tr className="bg-white/5 border-b border-white/5 text-[10px] uppercase font-black tracking-widest text-white/40">
                                    <th className="px-6 py-4">Timestamp</th>
                                    <th className="px-6 py-4">Event / Activity</th>
                                    <th className="px-6 py-4">Actor</th>
                                    <th className="px-6 py-4">Severity</th>
                                    <th className="px-6 py-4">Status</th>
                                </tr>
                            </thead>
                            <tbody className="divide-y divide-white/5">
                                {logs.map((log) => (
                                    <tr key={log._id} className="hover:bg-white/[0.02] transition-colors">
                                        <td className="px-6 py-4 text-xs font-mono text-white/40 whitespace-nowrap">
                                            {new Date(log.time).toLocaleString()}
                                        </td>
                                        <td className="px-6 py-4 text-sm font-medium text-white/85">{log.activity}</td>
                                        <td className="px-6 py-4 text-xs font-mono text-white/50">{log.actor || 'system'}</td>
                                        <td className="px-6 py-4">
                                            <span className={`inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-[10px] font-black uppercase border ${LEVEL_STYLES[log.level] || LEVEL_STYLES.info}`}>
                                                {log.level === 'critical' ? <AlertTriangle size={12} /> : log.level === 'warning' ? <AlertCircle size={12} /> : <Info size={12} />}
                                                {log.level || 'info'}
                                            </span>
                                        </td>
                                        <td className="px-6 py-4">
                                            <span className="inline-flex items-center gap-1.5 text-xs font-bold text-emerald-400">
                                                <CheckCircle2 size={13} />
                                                {log.status}
                                            </span>
                                        </td>
                                    </tr>
                                ))}
                                {logs.length === 0 && (
                                    <tr>
                                        <td colSpan={5} className="px-6 py-16 text-center text-white/30 text-sm">
                                            No activity logs recorded yet.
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
                    <div className="absolute inset-0 bg-black/50 backdrop-blur-md" onClick={() => setIsModalOpen(false)} />
                    <div className="card-gradient rounded-[2rem] p-8 w-full max-w-md relative z-10 border border-white/10">
                        <div className="flex items-center justify-between mb-6">
                            <h2 className="text-xl font-bold">Record Activity Log</h2>
                            <button type="button" onClick={() => setIsModalOpen(false)} className="p-2 hover:bg-white/10 rounded-full">
                                <X size={18} className="text-white/50" />
                            </button>
                        </div>

                        <form onSubmit={handleSubmit} className="space-y-5">
                            <div className="space-y-2">
                                <label className="text-xs font-bold uppercase text-white/40">Activity Description</label>
                                <input
                                    type="text"
                                    required
                                    value={form.activity}
                                    onChange={(e) => setForm({ ...form, activity: e.target.value })}
                                    placeholder="e.g. Firewall audit completed"
                                    className="w-full bg-white/5 border border-white/10 rounded-2xl px-4 py-3 text-sm focus:outline-none focus:border-primary/50"
                                />
                            </div>
                            <div className="grid grid-cols-2 gap-4">
                                <div className="space-y-2">
                                    <label className="text-xs font-bold uppercase text-white/40">Status</label>
                                    <input
                                        type="text"
                                        required
                                        value={form.status}
                                        onChange={(e) => setForm({ ...form, status: e.target.value })}
                                        placeholder="SUCCESS"
                                        className="w-full bg-white/5 border border-white/10 rounded-2xl px-4 py-3 text-sm focus:outline-none focus:border-primary/50"
                                    />
                                </div>
                                <div className="space-y-2">
                                    <label className="text-xs font-bold uppercase text-white/40">Level</label>
                                    <select
                                        value={form.level}
                                        onChange={(e) => setForm({ ...form, level: e.target.value })}
                                        className="w-full bg-white/5 border border-white/10 rounded-2xl px-4 py-3 text-sm focus:outline-none focus:border-primary/50"
                                    >
                                        <option value="info" className="bg-[#141416]">Info</option>
                                        <option value="warning" className="bg-[#141416]">Warning</option>
                                        <option value="critical" className="bg-[#141416]">Critical</option>
                                    </select>
                                </div>
                            </div>
                            <button
                                type="submit"
                                disabled={submitting}
                                className="w-full bg-primary hover:bg-primary/90 text-white py-3.5 rounded-2xl font-bold text-sm transition-all disabled:opacity-50 cursor-pointer"
                            >
                                {submitting ? 'Saving...' : 'Save Log Entry'}
                            </button>
                        </form>
                    </div>
                </div>
            )}
        </div>
    );
};

export default ActivityLogs;
