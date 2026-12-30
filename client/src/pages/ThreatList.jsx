import React, { useState, useEffect, useCallback } from 'react';
import { getThreats, addThreat, deleteThreat } from '../api';
import { Search, ShieldAlert, Cpu, CheckCircle, PlusCircle, X, AlertCircle, Trash2 } from 'lucide-react';
import { isValidIpAddress } from '../utils/threatHelpers';

const ThreatList = () => {
    const [threats, setThreats] = useState([]);
    const [searchTerm, setSearchTerm] = useState('');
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

    const filteredThreats = threats.filter(
        (t) =>
            (t.type || '').toLowerCase().includes(searchTerm.toLowerCase()) ||
            (t.source_ip || '').includes(searchTerm) ||
            (t.country || '').toLowerCase().includes(searchTerm.toLowerCase())
    );

    return (
        <div className="space-y-6 animate-in slide-in-from-bottom duration-500">
            <header className="flex flex-col md:flex-row md:items-center justify-between gap-4">
                <div>
                    <h1 className="text-3xl font-bold tracking-tight">Active Threats</h1>
                    <p className="text-white/50 text-sm mt-1">Live feed of all network incursions</p>
                </div>

                <div className="flex flex-wrap items-center gap-3">
                    <div className="relative group">
                        <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-white/30 group-focus-within:text-primary transition-colors" />
                        <input
                            type="text"
                            placeholder="Search IP, Type, or Country..."
                            className="bg-card/50 border border-white/10 rounded-2xl pl-10 pr-4 py-2.5 w-64 focus:outline-none focus:ring-2 focus:ring-primary/20 focus:border-primary/50 transition-all text-sm"
                            value={searchTerm}
                            onChange={(e) => setSearchTerm(e.target.value)}
                        />
                    </div>
                    <button
                        type="button"
                        onClick={() => {
                            setFormError('');
                            setIsModalOpen(true);
                        }}
                        className="bg-primary hover:bg-primary/80 text-white px-5 py-2.5 rounded-2xl flex items-center gap-2 font-semibold transition-all hover:scale-105 active:scale-95 shadow-lg shadow-primary/20 cursor-pointer"
                    >
                        <PlusCircle size={18} />
                        Add Threat
                    </button>
                </div>
            </header>

            {notification && (
                <div className={`fixed top-6 right-6 z-50 p-4 rounded-2xl flex items-center gap-3 animate-in slide-in-from-right duration-300 shadow-2xl ${
                    notification.type === 'alert'
                        ? 'bg-danger text-white glow-red'
                        : notification.type === 'success'
                            ? 'bg-emerald-500 text-white'
                            : 'bg-red-500 text-white'
                }`}>
                    {notification.type === 'alert' || notification.type === 'error' ? <AlertCircle size={20} /> : <CheckCircle size={20} />}
                    <span className="font-bold">{notification.message}</span>
                </div>
            )}

            {isModalOpen && (
                <div className="fixed inset-0 z-[100] flex items-center justify-center p-4">
                    <div
                        className="absolute inset-0 bg-black/40 backdrop-blur-md animate-in fade-in duration-300"
                        onClick={() => setIsModalOpen(false)}
                    />
                    <div className="card-gradient rounded-[2.5rem] p-8 w-full max-w-md relative z-10 animate-in zoom-in-95 duration-200 border border-white/10">
                        <div className="flex items-center justify-between mb-6">
                            <div>
                                <h2 className="text-2xl font-bold">Log New Incursion</h2>
                                <p className="text-white/40 text-sm mt-1">Manual threat entry system</p>
                            </div>
                            <button type="button" onClick={() => setIsModalOpen(false)} className="p-2 hover:bg-white/10 rounded-full transition-colors">
                                <X size={20} className="text-white/40" />
                            </button>
                        </div>

                        {formError && (
                            <div className="mb-4 p-3 rounded-2xl bg-danger/10 border border-danger/20 text-danger text-xs text-center">
                                {formError}
                            </div>
                        )}

                        <form onSubmit={handleSubmit} className="space-y-5">
                            <div className="space-y-2">
                                <label className="text-xs font-bold uppercase tracking-widest text-white/30 ml-1">Threat Type</label>
                                <select
                                    className="w-full bg-white/5 border border-white/10 rounded-2xl px-4 py-3 focus:outline-none focus:border-primary/50 transition-colors"
                                    value={formData.type}
                                    onChange={(e) => setFormData({ ...formData, type: e.target.value })}
                                >
                                    <option value="DDoS" className="bg-[#141416]">DDoS</option>
                                    <option value="Phishing" className="bg-[#141416]">Phishing</option>
                                    <option value="Malware" className="bg-[#141416]">Malware</option>
                                    <option value="SQL Injection" className="bg-[#141416]">SQL Injection</option>
                                    <option value="Brute Force" className="bg-[#141416]">Brute Force</option>
                                </select>
                            </div>

                            <div className="space-y-2">
                                <label className="text-xs font-bold uppercase tracking-widest text-white/30 ml-1">Severity Status</label>
                                <select
                                    className="w-full bg-white/5 border border-white/10 rounded-2xl px-4 py-3 focus:outline-none focus:border-primary/50 transition-colors"
                                    value={formData.severity}
                                    onChange={(e) => setFormData({ ...formData, severity: e.target.value })}
                                >
                                    <option value="low" className="bg-[#141416]">Low</option>
                                    <option value="medium" className="bg-[#141416]">Medium</option>
                                    <option value="high" className="bg-[#141416]">High</option>
                                </select>
                            </div>

                            <div className="space-y-2">
                                <label className="text-xs font-bold uppercase tracking-widest text-white/30 ml-1">Source Identity (IP)</label>
                                <input
                                    type="text"
                                    placeholder="e.g. 203.0.113.10"
                                    className="w-full bg-white/5 border border-white/10 rounded-2xl px-4 py-3 focus:outline-none focus:border-primary/50 transition-colors font-mono"
                                    required
                                    value={formData.source_ip}
                                    onChange={(e) => setFormData({ ...formData, source_ip: e.target.value })}
                                />
                            </div>

                            <button
                                type="submit"
                                disabled={submitting}
                                className="w-full bg-primary hover:bg-primary/80 text-white py-4 rounded-2xl font-bold transition-all hover:scale-[1.02] active:scale-95 shadow-xl shadow-primary/20 mt-4 disabled:opacity-50 cursor-pointer"
                            >
                                {submitting ? 'Submitting...' : 'Dispatch Log Entry'}
                            </button>
                        </form>
                    </div>
                </div>
            )}

            <div className="card-gradient rounded-[2rem] overflow-hidden">
                {loading ? (
                    <div className="py-20 text-center text-white/40 animate-pulse">Loading threat feed...</div>
                ) : (
                    <div className="overflow-x-auto">
                        <table className="w-full text-left">
                            <thead>
                                <tr className="bg-white/5 border-b border-white/5">
                                    <th className="px-8 py-5 text-xs font-bold uppercase tracking-widest text-white/40">Incursion Type</th>
                                    <th className="px-8 py-5 text-xs font-bold uppercase tracking-widest text-white/40">Source Identity</th>
                                    <th className="px-8 py-5 text-xs font-bold uppercase tracking-widest text-white/40">Severity Status</th>
                                    <th className="px-8 py-5 text-xs font-bold uppercase tracking-widest text-white/40">Temporal Marker</th>
                                    {isAdmin && <th className="px-8 py-5 text-xs font-bold uppercase tracking-widest text-white/40">Actions</th>}
                                </tr>
                            </thead>
                            <tbody className="divide-y divide-white/5">
                                {filteredThreats.map((threat) => (
                                    <tr key={threat._id} className="hover:bg-white/[0.02] transition-colors group">
                                        <td className="px-8 py-5">
                                            <div className="flex items-center gap-3">
                                                <div className={`p-2 rounded-xl scale-90 group-hover:scale-100 transition-transform ${threat.severity === 'high' ? 'bg-danger/10' : 'bg-primary/10'}`}>
                                                    {threat.severity === 'high' ? <ShieldAlert size={18} className="text-danger" /> : <Cpu size={18} className="text-primary" />}
                                                </div>
                                                <div>
                                                    <span className="font-semibold text-sm block">{threat.type}</span>
                                                    {threat.country && <span className="text-[10px] text-white/30">{threat.country}</span>}
                                                </div>
                                            </div>
                                        </td>
                                        <td className="px-8 py-5">
                                            <code className="text-xs font-mono text-white/60 bg-white/5 px-2 py-1 rounded-md">{threat.source_ip}</code>
                                        </td>
                                        <td className="px-8 py-5">
                                            <SeverityBadge severity={threat.severity} />
                                        </td>
                                        <td className="px-8 py-5 text-sm text-white/40 font-medium">
                                            {new Date(threat.timestamp).toLocaleString()}
                                        </td>
                                        {isAdmin && (
                                            <td className="px-8 py-5">
                                                <button
                                                    type="button"
                                                    onClick={() => handleDelete(threat._id)}
                                                    className="p-2 hover:bg-danger/20 rounded-xl text-danger/40 hover:text-danger transition-all cursor-pointer"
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
                                        <td colSpan={isAdmin ? 5 : 4} className="px-8 py-20 text-center text-white/20">
                                            <div className="flex flex-col items-center gap-3">
                                                <CheckCircle size={48} className="text-white/5" />
                                                <p className="text-lg font-medium">No threats matched in perimeter</p>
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
        high: 'bg-danger/10 text-danger border-danger/20',
        medium: 'bg-accent/10 text-accent border-accent/20',
        low: 'bg-emerald-500/10 text-emerald-500 border-emerald-500/20',
    };
    return (
        <span className={`px-3 py-1 rounded-full text-[10px] font-bold uppercase tracking-wider border shadow-sm ${config[severity] || config.low}`}>
            {severity}
        </span>
    );
};

export default ThreatList;
