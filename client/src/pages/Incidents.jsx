import React, { useState, useEffect, useCallback } from 'react';
import { Link } from 'react-router-dom';
import {
    Siren,
    BellRing,
    ShieldCheck,
    Clock,
    MessageSquarePlus,
    Plus,
    CheckCircle2,
    AlertTriangle,
    Lock,
    ClipboardList,
    Search,
    Download,
} from 'lucide-react';
import {
    getAlertNotifications,
    getIncidents,
    createIncident,
    addIncidentNote,
    updateIncidentStatus,
    approveIncidentAction,
} from '../api';
import { exportToCsv, exportToJson } from '../utils/exportHelpers';

const SEVERITY_BADGE = {
    critical: 'bg-red-50 text-red-700 border-red-200',
    high: 'bg-orange-50 text-orange-700 border-orange-200',
    medium: 'bg-amber-50 text-amber-700 border-amber-200',
    low: 'bg-emerald-50 text-emerald-700 border-emerald-200',
};

const STATUS_BADGE = {
    open: 'bg-red-50 text-red-700 border-red-200',
    investigating: 'bg-amber-50 text-amber-700 border-amber-200',
    contained: 'bg-blue-50 text-blue-700 border-blue-200',
    resolved: 'bg-emerald-50 text-emerald-700 border-emerald-200',
    closed: 'bg-slate-100 text-slate-600 border-slate-200',
};

const Incidents = () => {
    const [alerts, setAlerts] = useState([]);
    const [unreadCriticalCount, setUnreadCriticalCount] = useState(0);
    const [incidents, setIncidents] = useState([]);
    const [selectedId, setSelectedId] = useState(null);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState('');
    const [notice, setNotice] = useState('');

    const [statusFilter, setStatusFilter] = useState('');
    const [severityFilter, setSeverityFilter] = useState('');
    const [searchQuery, setSearchQuery] = useState('');

    const [showCreate, setShowCreate] = useState(false);
    const [createForm, setCreateForm] = useState({
        title: '',
        severity: 'high',
        linkedIndicator: '',
        description: '',
    });
    const [creating, setCreating] = useState(false);

    const [noteText, setNoteText] = useState('');
    const [savingNote, setSavingNote] = useState(false);
    const [updatingAction, setUpdatingAction] = useState(false);

    const isAdmin = localStorage.getItem('role') === 'admin';

    const fetchAll = useCallback(async () => {
        setError('');
        try {
            const [alertsRes, incRes] = await Promise.all([
                getAlertNotifications(),
                getIncidents({
                    status: statusFilter || undefined,
                    severity: severityFilter || undefined,
                    q: searchQuery.trim() || undefined,
                }),
            ]);
            setAlerts(alertsRes.data?.alerts || []);
            setUnreadCriticalCount(alertsRes.data?.unreadCriticalCount || 0);
            const incList = incRes.data || [];
            setIncidents(incList);
            setSelectedId((prev) => {
                if (prev && incList.some((i) => i._id === prev)) return prev;
                return incList[0]?._id || null;
            });
        } catch (err) {
            setError(err.userMessage || 'Unable to load incident response center.');
        } finally {
            setLoading(false);
        }
    }, [statusFilter, severityFilter, searchQuery]);

    useEffect(() => {
        fetchAll();
        const timer = setInterval(fetchAll, 15000);
        return () => clearInterval(timer);
    }, [fetchAll]);

    const selectedIncident = incidents.find((i) => i._id === selectedId) || null;

    const handleCreateCase = async (e) => {
        e.preventDefault();
        setError('');
        setNotice('');
        if (createForm.title.trim().length < 3) {
            setError('Incident title must be at least 3 characters.');
            return;
        }
        setCreating(true);
        try {
            const res = await createIncident(createForm);
            setShowCreate(false);
            setCreateForm({ title: '', severity: 'high', linkedIndicator: '', description: '' });
            setNotice(`Opened incident case ${res.data.caseNumber}.`);
            await fetchAll();
            setSelectedId(res.data._id);
        } catch (err) {
            setError(err.userMessage || 'Failed to create incident.');
        } finally {
            setCreating(false);
        }
    };

    const handleEscalateAlert = async (alert) => {
        setError('');
        setNotice('');
        try {
            const res = await createIncident({
                title: alert.title,
                severity: alert.severity,
                linkedIndicator: alert.indicator,
                linkedThreatId: alert.linkedThreatId || '',
                source: `Alert Escalation (${alert.sourceKind})`,
                description: alert.detail,
            });
            setNotice(`Escalated alert into case ${res.data.caseNumber}.`);
            await fetchAll();
            setSelectedId(res.data._id);
        } catch (err) {
            setError(err.userMessage || 'Failed to escalate alert.');
        }
    };

    const handleAddNote = async (e) => {
        e.preventDefault();
        if (!selectedIncident || noteText.trim().length < 2) return;
        setSavingNote(true);
        setError('');
        try {
            await addIncidentNote(selectedIncident._id, noteText.trim());
            setNoteText('');
            setNotice('Analyst note appended to investigation timeline.');
            await fetchAll();
        } catch (err) {
            setError(err.userMessage || 'Failed to add note.');
        } finally {
            setSavingNote(false);
        }
    };

    const handleStatusChange = async (newStatus) => {
        if (!selectedIncident || !isAdmin) return;
        setUpdatingAction(true);
        setError('');
        try {
            await updateIncidentStatus(selectedIncident._id, newStatus);
            setNotice(`Case ${selectedIncident.caseNumber} updated to "${newStatus}".`);
            await fetchAll();
        } catch (err) {
            setError(err.userMessage || 'Failed to update case status.');
        } finally {
            setUpdatingAction(false);
        }
    };

    const handleApproveContainment = async () => {
        if (!selectedIncident || !isAdmin) return;
        const target = selectedIncident.pendingContainmentAction?.target || selectedIncident.title;
        if (!window.confirm(`Administrator confirmation required:\n\nApprove simulated containment action for "${target}"?`)) {
            return;
        }
        setUpdatingAction(true);
        setError('');
        try {
            const res = await approveIncidentAction(selectedIncident._id);
            setNotice(res.data.message);
            await fetchAll();
        } catch (err) {
            setError(err.userMessage || 'Containment approval failed.');
        } finally {
            setUpdatingAction(false);
        }
    };

    const handleExportIncidents = () => {
        exportToCsv(
            `cybershield-incidents-${new Date().toISOString().slice(0, 10)}.csv`,
            incidents,
            [
                { label: 'Case Number', key: 'caseNumber' },
                { label: 'Title', key: 'title' },
                { label: 'Severity', key: 'severity' },
                { label: 'Priority Score', key: 'priorityScore' },
                { label: 'Status', key: 'status' },
                { label: 'Indicator', key: 'linkedIndicator' },
                { label: 'Source', key: 'source' },
                { label: 'Created At', key: 'createdAt' },
            ]
        );
    };

    if (loading) {
        return (
            <div className="h-[60vh] flex items-center justify-center text-slate-500 gap-3 text-sm font-medium">
                <Siren className="text-danger" />
                <span>Loading Smart Incident Response Center...</span>
            </div>
        );
    }

    return (
        <div className="space-y-6">
            <header className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
                <div className="flex items-center gap-4">
                    <div className="p-3 rounded-2xl bg-red-50 border border-red-200 text-danger">
                        <Siren size={28} />
                    </div>
                    <div>
                        <h1 className="text-3xl font-black tracking-tight text-slate-900">Smart Incident Response</h1>
                        <p className="text-slate-500 text-sm mt-0.5">
                            Prioritized alert queue, investigation timelines, analyst notes, and admin-approved containment
                        </p>
                    </div>
                </div>

                <div className="flex flex-wrap items-center gap-2.5">
                    <button
                        type="button"
                        onClick={handleExportIncidents}
                        disabled={incidents.length === 0}
                        className="px-3.5 py-2.5 rounded-xl bg-white border border-slate-200 hover:bg-slate-50 text-slate-700 text-xs font-bold flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
                    >
                        <Download size={14} /> Export CSV
                    </button>
                    <button
                        type="button"
                        onClick={() => exportToJson('cybershield-incidents.json', incidents)}
                        disabled={incidents.length === 0}
                        className="px-3.5 py-2.5 rounded-xl bg-white border border-slate-200 hover:bg-slate-50 text-slate-700 text-xs font-bold flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
                    >
                        <Download size={14} /> JSON
                    </button>
                    <Link
                        to="/logs"
                        className="px-3.5 py-2.5 rounded-xl bg-white border border-slate-200 hover:bg-slate-50 text-slate-700 text-xs font-bold flex items-center gap-1.5"
                    >
                        <ClipboardList size={14} className="text-primary" /> Audit Logs
                    </Link>
                    <button
                        type="button"
                        onClick={() => setShowCreate((v) => !v)}
                        className="px-4 py-2.5 rounded-xl bg-primary hover:bg-blue-700 text-white text-xs font-bold flex items-center gap-1.5 cursor-pointer shadow-sm"
                    >
                        <Plus size={15} /> Open Case
                    </button>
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

            {showCreate && (
                <form onSubmit={handleCreateCase} className="p-6 rounded-3xl card-gradient border-blue-200 space-y-4">
                    <h2 className="text-base font-bold text-slate-900">Open New Incident Case</h2>
                    <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                        <input
                            type="text"
                            value={createForm.title}
                            onChange={(e) => setCreateForm({ ...createForm, title: e.target.value })}
                            placeholder="Incident title (e.g. Suspected Botnet C2 Beacon)"
                            className="px-4 py-2.5 rounded-xl bg-slate-50 border border-slate-200 text-sm text-slate-900 md:col-span-2"
                        />
                        <select
                            value={createForm.severity}
                            onChange={(e) => setCreateForm({ ...createForm, severity: e.target.value })}
                            className="px-4 py-2.5 rounded-xl bg-slate-50 border border-slate-200 text-sm text-slate-900"
                        >
                            <option value="critical">Critical Severity</option>
                            <option value="high">High Severity</option>
                            <option value="medium">Medium Severity</option>
                            <option value="low">Low Severity</option>
                        </select>
                    </div>
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                        <input
                            type="text"
                            value={createForm.linkedIndicator}
                            onChange={(e) => setCreateForm({ ...createForm, linkedIndicator: e.target.value })}
                            placeholder="Linked IP, Domain, URL, or CVE (optional)"
                            className="px-4 py-2.5 rounded-xl bg-slate-50 border border-slate-200 text-sm font-mono text-slate-900"
                        />
                        <input
                            type="text"
                            value={createForm.description}
                            onChange={(e) => setCreateForm({ ...createForm, description: e.target.value })}
                            placeholder="Initial summary / telemetry context"
                            className="px-4 py-2.5 rounded-xl bg-slate-50 border border-slate-200 text-sm text-slate-900"
                        />
                    </div>
                    <div className="flex justify-end gap-2">
                        <button type="button" onClick={() => setShowCreate(false)} className="px-4 py-2 rounded-xl bg-slate-100 text-slate-700 text-xs font-bold cursor-pointer">
                            Cancel
                        </button>
                        <button type="submit" disabled={creating} className="px-5 py-2 rounded-xl bg-primary text-white text-xs font-bold cursor-pointer disabled:opacity-50">
                            {creating ? 'Creating...' : 'Create Case'}
                        </button>
                    </div>
                </form>
            )}

            <section className="p-6 rounded-3xl card-gradient space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                    <h2 className="text-base font-bold text-slate-900 flex items-center gap-2">
                        <BellRing size={18} className="text-danger" /> Real-Time Priority Alerts
                        {unreadCriticalCount > 0 && (
                            <span className="px-2.5 py-0.5 rounded-full bg-red-50 text-red-700 border border-red-200 text-[10px] font-bold uppercase">
                                {unreadCriticalCount} unescalated critical
                            </span>
                        )}
                    </h2>
                    <span className="text-xs text-slate-500">Auto-refreshes every 15s • No automatic IP blocking</span>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3 max-h-64 overflow-y-auto pr-1">
                    {alerts.slice(0, 9).map((a) => (
                        <div key={a.alertId} className="p-4 rounded-2xl bg-slate-50 border border-slate-200 flex flex-col justify-between gap-3">
                            <div className="space-y-1">
                                <div className="flex items-center justify-between gap-2">
                                    <span className={`px-2 py-0.5 rounded-full border text-[10px] font-bold uppercase ${SEVERITY_BADGE[a.severity] || SEVERITY_BADGE.medium}`}>
                                        {a.severity} • P{a.priorityScore}
                                    </span>
                                    <span className="text-[10px] text-slate-500 uppercase font-mono">
                                        {a.sourceKind.replace('_', ' ')}
                                    </span>
                                </div>
                                <p className="text-xs font-bold text-slate-900 line-clamp-1">{a.title}</p>
                                <p className="text-[11px] text-slate-600 line-clamp-1 font-mono">{a.detail}</p>
                            </div>

                            {a.escalated ? (
                                <span className="text-[11px] text-emerald-700 font-semibold flex items-center gap-1">
                                    <CheckCircle2 size={12} /> Active Case Linked
                                </span>
                            ) : (
                                <button
                                    type="button"
                                    onClick={() => handleEscalateAlert(a)}
                                    className="w-full py-1.5 rounded-xl bg-white border border-slate-200 hover:border-primary hover:text-primary text-slate-700 text-[11px] font-bold transition-colors cursor-pointer"
                                >
                                    Open Incident Case
                                </button>
                            )}
                        </div>
                    ))}
                    {alerts.length === 0 && (
                        <p className="text-xs text-slate-500 col-span-full py-4">No priority alerts active right now.</p>
                    )}
                </div>
            </section>

            <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
                <div className="lg:col-span-5 p-5 rounded-3xl card-gradient space-y-4">
                    <div className="flex flex-wrap gap-2">
                        <div className="relative flex-1 min-w-[150px]">
                            <Search size={14} className="absolute left-3 top-2.5 text-slate-400" />
                            <input
                                type="text"
                                value={searchQuery}
                                onChange={(e) => setSearchQuery(e.target.value)}
                                placeholder="Search cases..."
                                className="w-full pl-8 pr-3 py-1.5 rounded-xl bg-slate-50 border border-slate-200 text-xs text-slate-900"
                            />
                        </div>
                        <select
                            value={statusFilter}
                            onChange={(e) => setStatusFilter(e.target.value)}
                            className="px-2.5 py-1.5 rounded-xl bg-slate-50 border border-slate-200 text-xs text-slate-700"
                        >
                            <option value="">All Status</option>
                            <option value="open">Open</option>
                            <option value="investigating">Investigating</option>
                            <option value="contained">Contained</option>
                            <option value="resolved">Resolved</option>
                            <option value="closed">Closed</option>
                        </select>
                        <select
                            value={severityFilter}
                            onChange={(e) => setSeverityFilter(e.target.value)}
                            className="px-2.5 py-1.5 rounded-xl bg-slate-50 border border-slate-200 text-xs text-slate-700"
                        >
                            <option value="">All Severity</option>
                            <option value="critical">Critical</option>
                            <option value="high">High</option>
                            <option value="medium">Medium</option>
                            <option value="low">Low</option>
                        </select>
                    </div>

                    <div className="space-y-2.5 max-h-[520px] overflow-y-auto pr-1">
                        {incidents.map((inc) => (
                            <button
                                key={inc._id}
                                type="button"
                                onClick={() => setSelectedId(inc._id)}
                                className={`w-full text-left p-4 rounded-2xl border transition-colors cursor-pointer ${
                                    selectedId === inc._id
                                        ? 'bg-blue-50 border-primary'
                                        : 'bg-slate-50 border-slate-200 hover:bg-slate-100'
                                }`}
                            >
                                <div className="flex items-center justify-between gap-2 mb-1">
                                    <span className="font-mono text-xs font-bold text-primary">{inc.caseNumber}</span>
                                    <div className="flex items-center gap-1.5">
                                        <span className={`px-2 py-0.5 rounded-full border text-[10px] font-bold uppercase ${SEVERITY_BADGE[inc.severity]}`}>
                                            {inc.severity}
                                        </span>
                                        <span className={`px-2 py-0.5 rounded-full border text-[10px] font-bold uppercase ${STATUS_BADGE[inc.status]}`}>
                                            {inc.status}
                                        </span>
                                    </div>
                                </div>
                                <p className="text-sm font-bold text-slate-900 truncate">{inc.title}</p>
                                <p className="text-[11px] text-slate-500 font-mono truncate mt-0.5">
                                    {inc.linkedIndicator || inc.source}
                                </p>
                            </button>
                        ))}
                        {incidents.length === 0 && (
                            <div className="p-8 text-center text-xs text-slate-500 border border-dashed border-slate-200 rounded-2xl">
                                No incident cases yet. Escalate an alert above or open a new case.
                            </div>
                        )}
                    </div>
                </div>

                <div className="lg:col-span-7 p-6 rounded-3xl card-gradient">
                    {!selectedIncident ? (
                        <div className="h-full flex flex-col items-center justify-center py-20 text-slate-400 gap-3">
                            <ShieldCheck size={42} className="text-slate-300" />
                            <p className="text-sm">Select an incident case or open one from Real-Time Alerts.</p>
                        </div>
                    ) : (
                        <div className="space-y-6">
                            <div className="flex flex-col sm:flex-row sm:items-start sm:justify-between gap-3 border-b border-slate-200 pb-4">
                                <div>
                                    <div className="flex flex-wrap items-center gap-2 text-xs">
                                        <span className="font-mono font-bold text-primary">{selectedIncident.caseNumber}</span>
                                        <span className="text-slate-300">•</span>
                                        <span className="text-slate-600 font-medium">Priority {selectedIncident.priorityScore}/100</span>
                                    </div>
                                    <h2 className="text-xl font-bold text-slate-900 mt-1">{selectedIncident.title}</h2>
                                    {selectedIncident.description && (
                                        <p className="text-xs text-slate-600 mt-1">{selectedIncident.description}</p>
                                    )}
                                </div>

                                <div className="flex items-center gap-2">
                                    {isAdmin ? (
                                        <select
                                            value={selectedIncident.status}
                                            disabled={updatingAction}
                                            onChange={(e) => handleStatusChange(e.target.value)}
                                            className="px-3 py-1.5 rounded-xl bg-slate-50 border border-slate-200 text-xs font-bold uppercase text-slate-800"
                                        >
                                            <option value="open">Open</option>
                                            <option value="investigating">Investigating</option>
                                            <option value="contained">Contained</option>
                                            <option value="resolved">Resolved</option>
                                            <option value="closed">Closed</option>
                                        </select>
                                    ) : (
                                        <span className={`px-3 py-1 rounded-full border text-xs font-bold uppercase ${STATUS_BADGE[selectedIncident.status]}`}>
                                            {selectedIncident.status}
                                        </span>
                                    )}
                                </div>
                            </div>

                            <div className="p-4 rounded-2xl bg-slate-50 border border-slate-200 space-y-3">
                                <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
                                    <h3 className="text-xs font-bold uppercase tracking-wider text-slate-600 flex items-center gap-1.5">
                                        <AlertTriangle size={14} className="text-amber-600" /> Response Recommendations
                                    </h3>
                                    {selectedIncident.pendingContainmentAction?.executed ? (
                                        <span className="text-[11px] text-emerald-700 font-bold flex items-center gap-1">
                                            <CheckCircle2 size={13} /> Approved by {selectedIncident.pendingContainmentAction.approvedBy}
                                        </span>
                                    ) : isAdmin ? (
                                        <button
                                            type="button"
                                            disabled={updatingAction}
                                            onClick={handleApproveContainment}
                                            className="px-3 py-1.5 rounded-xl bg-red-600 hover:bg-red-700 text-white text-xs font-bold cursor-pointer disabled:opacity-50"
                                        >
                                            Approve Simulated Containment
                                        </button>
                                    ) : (
                                        <span className="text-[11px] text-slate-500 flex items-center gap-1">
                                            <Lock size={12} /> Admin approval required for containment
                                        </span>
                                    )}
                                </div>
                                <ul className="space-y-1.5 text-xs text-slate-700 list-disc pl-5">
                                    {(selectedIncident.recommendedActions || []).map((rec, i) => (
                                        <li key={i}>{rec}</li>
                                    ))}
                                </ul>
                            </div>

                            <div className="space-y-3">
                                <h3 className="text-xs font-bold uppercase tracking-wider text-slate-500 flex items-center gap-1.5">
                                    <Clock size={14} className="text-primary" /> Investigation Timeline
                                </h3>
                                <div className="space-y-2 max-h-48 overflow-y-auto pr-1">
                                    {(selectedIncident.timeline || []).map((ev, i) => (
                                        <div key={ev._id || i} className="p-3 rounded-xl bg-slate-50 border border-slate-200 text-xs flex justify-between gap-4">
                                            <div>
                                                <p className="text-slate-800 font-medium">{ev.message}</p>
                                                <p className="text-[10px] text-slate-500 mt-0.5">Actor: {ev.actor}</p>
                                            </div>
                                            <span className="text-[10px] font-mono text-slate-500 whitespace-nowrap">
                                                {new Date(ev.createdAt).toLocaleString()}
                                            </span>
                                        </div>
                                    ))}
                                </div>
                            </div>

                            <form onSubmit={handleAddNote} className="space-y-2">
                                <h3 className="text-xs font-bold uppercase tracking-wider text-slate-500 flex items-center gap-1.5">
                                    <MessageSquarePlus size={14} className="text-accent" /> Analyst Notes
                                </h3>
                                <div className="flex gap-2">
                                    <input
                                        type="text"
                                        value={noteText}
                                        onChange={(e) => setNoteText(e.target.value)}
                                        placeholder="Record triage findings, IOC verification, or next steps..."
                                        className="flex-1 px-4 py-2.5 rounded-xl bg-slate-50 border border-slate-200 text-xs text-slate-900"
                                    />
                                    <button
                                        type="submit"
                                        disabled={savingNote || noteText.trim().length < 2}
                                        className="px-4 py-2 rounded-xl bg-accent hover:bg-violet-700 text-white text-xs font-bold cursor-pointer disabled:opacity-40"
                                    >
                                        {savingNote ? 'Saving...' : 'Add Note'}
                                    </button>
                                </div>
                            </form>
                        </div>
                    )}
                </div>
            </div>
        </div>
    );
};

export default Incidents;
