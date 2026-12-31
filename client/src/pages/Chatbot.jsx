import React, { useState, useRef, useEffect } from 'react';
import { chatWithAnalyst, generateAnalystReport } from '../api';
import {
    Bot,
    Send,
    User,
    ShieldAlert,
    Loader2,
    Trash2,
    FileText,
    Download,
    ExternalLink,
    Sparkles,
    Search,
} from 'lucide-react';

const SUGGESTIONS = [
    { label: 'Summarize active incidents', mode: 'summary' },
    { label: 'Is my system safe?', mode: 'auto' },
    { label: 'Any suspicious repeating IPs?', mode: 'auto' },
    { label: 'Explain CVE-2024-3094', mode: 'cve' },
    { label: 'Search phishing or SQL injection', mode: 'search' },
    { label: 'What should I recommend?', mode: 'auto' },
];

const MODES = [
    { id: 'auto', label: 'Investigate' },
    { id: 'summary', label: 'Summarize Incidents' },
    { id: 'cve', label: 'Explain CVE' },
    { id: 'search', label: 'NL Threat Search' },
];

const ChatMessage = ({ msg }) => {
    const isBot = msg.role === 'bot';
    return (
        <div className={`flex items-end gap-3 ${isBot ? '' : 'flex-row-reverse'}`}>
            <div
                className={`w-8 h-8 rounded-full flex-shrink-0 flex items-center justify-center text-xs font-black border ${
                    isBot
                        ? 'bg-blue-50 border-blue-200 text-primary'
                        : 'bg-violet-50 border-violet-200 text-accent'
                }`}
            >
                {isBot ? <Bot size={16} /> : <User size={16} />}
            </div>

            <div className={`max-w-[82%] space-y-2 ${isBot ? '' : 'text-right'}`}>
                <div
                    className={`px-4 py-3 rounded-2xl text-sm leading-relaxed whitespace-pre-line text-left ${
                        isBot
                            ? 'bg-slate-50 border border-slate-200 text-slate-800 rounded-bl-sm'
                            : 'bg-primary text-white rounded-br-sm'
                    }`}
                >
                    {msg.text}
                </div>

                {isBot && Array.isArray(msg.citations) && msg.citations.length > 0 && (
                    <div className="flex flex-wrap gap-1.5 pl-1">
                        {msg.citations.map((c, idx) => (
                            <span
                                key={idx}
                                title={c.detail}
                                className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-slate-100 border border-slate-200 text-[11px] text-slate-700"
                            >
                                <span className="uppercase font-bold text-[9px] text-primary">
                                    {c.sourceType}
                                </span>
                                <span className="truncate max-w-[200px]">{c.title}</span>
                                {c.url && (
                                    <a href={c.url} target="_blank" rel="noreferrer" className="text-primary hover:underline">
                                        <ExternalLink size={10} />
                                    </a>
                                )}
                            </span>
                        ))}
                    </div>
                )}

                {isBot && msg.engine && (
                    <p className="text-[10px] text-slate-400 pl-1 font-mono">
                        Engine: {msg.engine}
                    </p>
                )}
            </div>
        </div>
    );
};

const Chatbot = () => {
    const [messages, setMessages] = useState([
        {
            id: 1,
            role: 'bot',
            text: "CyberShield Generative RAG Analyst online.\n\nAll answers are grounded strictly in CyberShield's Threat, CVE/CISA KEV, ML Prediction, Vulnerability, and MITRE ATT&CK STIX records with source citations.",
            citations: [],
            engine: 'grounded-rag',
        },
    ]);
    const [mode, setMode] = useState('auto');
    const [input, setInput] = useState('');
    const [loading, setLoading] = useState(false);
    const [generatingReport, setGeneratingReport] = useState(false);
    const [reportPreview, setReportPreview] = useState(null);
    const bottomRef = useRef(null);
    const inputRef = useRef(null);

    useEffect(() => {
        bottomRef.current?.scrollIntoView({ behavior: 'smooth' });
    }, [messages, loading]);

    const sendMessage = async (text, overrideMode) => {
        const q = (text ?? input).trim();
        if (!q || loading) return;

        const activeMode = overrideMode || mode;
        setMessages((prev) => [...prev, { id: Date.now(), role: 'user', text: q }]);
        setInput('');
        setLoading(true);

        try {
            const res = await chatWithAnalyst(q, activeMode);
            setMessages((prev) => [
                ...prev,
                {
                    id: Date.now() + 1,
                    role: 'bot',
                    text: res.data.reply,
                    citations: res.data.citations || [],
                    engine: res.data.engine,
                },
            ]);
        } catch (err) {
            setMessages((prev) => [
                ...prev,
                {
                    id: Date.now() + 1,
                    role: 'bot',
                    text: err.userMessage || 'Unable to reach CyberShield RAG Analyst API right now.',
                    citations: [],
                },
            ]);
        } finally {
            setLoading(false);
            inputRef.current?.focus();
        }
    };

    const handleGenerateReport = async () => {
        if (generatingReport) return;
        setGeneratingReport(true);
        try {
            const res = await generateAnalystReport();
            setReportPreview(res.data);
        } catch (err) {
            setMessages((prev) => [
                ...prev,
                {
                    id: Date.now(),
                    role: 'bot',
                    text: err.userMessage || 'Unable to generate threat intelligence report.',
                },
            ]);
        } finally {
            setGeneratingReport(false);
        }
    };

    const handleDownloadReport = () => {
        if (!reportPreview?.reportMarkdown) return;
        const blob = new Blob([reportPreview.reportMarkdown], { type: 'text/markdown;charset=utf-8' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `cybershield-threat-report-${new Date().toISOString().slice(0, 10)}.md`;
        a.click();
        URL.revokeObjectURL(url);
    };

    const handleKey = (e) => {
        if (e.key === 'Enter' && !e.shiftKey) {
            e.preventDefault();
            sendMessage();
        }
    };

    return (
        <div className="flex flex-col h-[calc(100vh-8rem)] max-h-[920px] gap-4">
            <header className="flex flex-col md:flex-row md:items-center justify-between gap-4 flex-shrink-0">
                <div className="flex items-center gap-4">
                    <div className="p-3 rounded-2xl bg-blue-50 border border-blue-200 relative">
                        <Bot size={26} className="text-primary" />
                        <span className="absolute top-0.5 right-0.5 w-2.5 h-2.5 rounded-full bg-emerald-500 border-2 border-white" />
                    </div>
                    <div>
                        <h1 className="text-3xl font-black tracking-tight text-slate-900 flex items-center gap-2">
                            AI Security Analyst
                            <span className="px-2.5 py-0.5 rounded-full bg-blue-50 text-primary border border-blue-200 text-[10px] font-bold uppercase">
                                Evidence RAG
                            </span>
                        </h1>
                        <p className="text-slate-500 text-xs uppercase tracking-widest font-semibold mt-0.5">
                            Source-Cited Threat, CVE & Incident Investigation
                        </p>
                    </div>
                </div>

                <div className="flex items-center gap-2">
                    <button
                        type="button"
                        onClick={handleGenerateReport}
                        disabled={generatingReport}
                        className="flex items-center gap-2 px-4 py-2 rounded-xl bg-blue-50 border border-blue-200 text-primary hover:bg-blue-100 transition text-xs font-bold cursor-pointer disabled:opacity-50"
                    >
                        {generatingReport ? <Loader2 size={14} className="animate-spin" /> : <FileText size={14} />}
                        <span>{generatingReport ? 'Generating...' : 'Threat Report'}</span>
                    </button>

                    <button
                        type="button"
                        onClick={() => {
                            setReportPreview(null);
                            setMessages([
                                {
                                    id: 1,
                                    role: 'bot',
                                    text: 'Chat cleared. Ask me to summarize incidents, explain any CVE, search threat indicators, or review MITRE ATT&CK evidence.',
                                    citations: [],
                                },
                            ]);
                        }}
                        className="flex items-center gap-2 px-4 py-2 rounded-xl border border-slate-200 bg-white text-slate-600 hover:bg-slate-50 transition-colors text-xs font-bold cursor-pointer"
                    >
                        <Trash2 size={14} />
                        <span className="hidden md:inline">Clear</span>
                    </button>
                </div>
            </header>

            {reportPreview && (
                <div className="p-5 rounded-2xl bg-white border border-blue-200 shadow-sm space-y-3 flex-shrink-0 max-h-60 overflow-y-auto">
                    <div className="flex items-center justify-between">
                        <span className="text-xs font-bold uppercase tracking-wider text-primary flex items-center gap-2">
                            <Sparkles size={14} /> Generated Threat Intelligence Report ({new Date(reportPreview.generatedAt).toLocaleString()})
                        </span>
                        <div className="flex items-center gap-2">
                            <button
                                type="button"
                                onClick={handleDownloadReport}
                                className="px-3 py-1 rounded-lg bg-primary text-white text-xs font-bold flex items-center gap-1 cursor-pointer"
                            >
                                <Download size={12} /> Download .md
                            </button>
                            <button
                                type="button"
                                onClick={() => setReportPreview(null)}
                                className="px-2.5 py-1 rounded-lg bg-slate-100 text-slate-600 text-xs font-semibold cursor-pointer"
                            >
                                Close
                            </button>
                        </div>
                    </div>
                    <pre className="text-xs text-slate-700 whitespace-pre-wrap font-mono leading-relaxed">
                        {reportPreview.reportMarkdown}
                    </pre>
                </div>
            )}

            <div className="flex-1 card-gradient rounded-3xl overflow-hidden flex flex-col min-h-0">
                <div className="px-6 py-3 border-b border-slate-200 bg-slate-50/70 flex flex-wrap items-center gap-2 flex-shrink-0">
                    {MODES.map((m) => (
                        <button
                            key={m.id}
                            type="button"
                            onClick={() => setMode(m.id)}
                            className={`px-3 py-1 rounded-xl text-[11px] font-bold transition-colors cursor-pointer ${
                                mode === m.id
                                    ? 'bg-primary text-white'
                                    : 'bg-white border border-slate-200 text-slate-600 hover:text-slate-900'
                            }`}
                        >
                            {m.label}
                        </button>
                    ))}
                </div>

                <div className="flex-1 overflow-y-auto p-6 space-y-5">
                    {messages.map((msg) => (
                        <ChatMessage key={msg.id} msg={msg} />
                    ))}
                    {loading && (
                        <div className="flex items-end gap-3">
                            <div className="w-8 h-8 rounded-full flex-shrink-0 flex items-center justify-center bg-blue-50 border border-blue-200 text-primary">
                                <Bot size={16} />
                            </div>
                            <div className="px-4 py-3 rounded-2xl rounded-bl-sm bg-slate-50 border border-slate-200 flex items-center gap-2">
                                <Loader2 size={14} className="animate-spin text-primary" />
                                <span className="text-xs text-slate-500 font-medium">Retrieving platform evidence...</span>
                            </div>
                        </div>
                    )}
                    <div ref={bottomRef} />
                </div>

                <div className="px-6 pb-3 flex gap-2 overflow-x-auto flex-shrink-0">
                    {SUGGESTIONS.map((s) => (
                        <button
                            type="button"
                            key={s.label}
                            onClick={() => sendMessage(s.label, s.mode)}
                            disabled={loading}
                            className="px-3 py-1.5 rounded-full border border-slate-200 bg-white text-slate-600 hover:text-primary hover:border-primary/40 hover:bg-blue-50 text-xs font-medium whitespace-nowrap transition-colors disabled:opacity-40 cursor-pointer"
                        >
                            {s.label}
                        </button>
                    ))}
                </div>

                <div className="px-6 py-4 border-t border-slate-200 bg-slate-50/70 flex-shrink-0">
                    <div className="flex items-center gap-3 bg-white border border-slate-200 rounded-2xl px-4 py-2 focus-within:border-primary transition-colors">
                        {mode === 'search' ? (
                            <Search size={16} className="text-primary flex-shrink-0" />
                        ) : (
                            <ShieldAlert size={16} className="text-slate-400 flex-shrink-0" />
                        )}
                        <input
                            ref={inputRef}
                            type="text"
                            value={input}
                            onChange={(e) => setInput(e.target.value)}
                            onKeyDown={handleKey}
                            placeholder={
                                mode === 'cve'
                                    ? 'Enter a CVE ID (e.g. Explain CVE-2024-3094)...'
                                    : mode === 'search'
                                    ? 'Natural-language search (e.g. phishing, 192.168, botnet)...'
                                    : 'Ask about system status, threats, CVEs, or MITRE evidence...'
                            }
                            disabled={loading}
                            className="flex-1 bg-transparent outline-none text-sm text-slate-900 placeholder:text-slate-400 disabled:opacity-50"
                        />
                        <button
                            type="button"
                            onClick={() => sendMessage()}
                            disabled={loading || !input.trim()}
                            className="p-2 rounded-xl bg-primary text-white hover:bg-blue-700 transition-colors disabled:opacity-30 flex-shrink-0 cursor-pointer"
                        >
                            <Send size={14} />
                        </button>
                    </div>
                    <p className="text-[10px] text-slate-400 text-center mt-2">
                        Grounded RAG Analyst • Answers strictly cite stored platform telemetry, NVD/KEV feeds, and MITRE ATT&CK STIX
                    </p>
                </div>
            </div>
        </div>
    );
};

export default Chatbot;
