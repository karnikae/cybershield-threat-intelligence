import React, { useEffect, useState } from 'react';
import { Link, useLocation, useNavigate } from 'react-router-dom';
import { getAlertNotifications } from '../api';
import {
    LayoutDashboard,
    ShieldAlert,
    FileSearch,
    Activity,
    BrainCircuit,
    LogOut,
    ShieldCheck,
    MessageSquare,
    Crown,
    BarChart3,
    Bell,
    ClipboardList,
    Radar,
    Siren,
    Menu,
    X,
} from 'lucide-react';

const Navbar = () => {
    const location = useLocation();
    const navigate = useNavigate();
    const role = localStorage.getItem('role') || 'user';
    const email = localStorage.getItem('email') || '';
    const name = localStorage.getItem('name') || '';
    const isAdmin = role === 'admin';

    const displayName = name || (isAdmin ? 'Administrator' : email || 'Standard User');
    const avatarInitial = (name || email || 'U').charAt(0).toUpperCase();
    const [alertCount, setAlertCount] = useState(0);
    const [mobileOpen, setMobileOpen] = useState(false);

    useEffect(() => {
        let mounted = true;
        const fetchAlerts = async () => {
            try {
                const res = await getAlertNotifications();
                if (mounted) {
                    setAlertCount(res.data?.totalAlerts || 0);
                }
            } catch {
                // Keep navbar resilient if API temporarily unavailable
            }
        };
        fetchAlerts();
        const timer = setInterval(fetchAlerts, 20000);
        return () => {
            mounted = false;
            clearInterval(timer);
        };
    }, []);

    const handleLogout = () => {
        localStorage.removeItem('token');
        localStorage.removeItem('role');
        localStorage.removeItem('email');
        localStorage.removeItem('name');
        navigate('/login');
    };

    const navContent = (
        <>
            {/* Logo */}
            <div className="py-5 flex items-center justify-between px-5 w-full border-b border-slate-200">
                <Link to={isAdmin ? '/admin' : '/user'} className="flex items-center gap-3">
                    <div className="p-2 rounded-xl bg-blue-50 border border-blue-200">
                        <ShieldAlert className="text-primary w-5 h-5" />
                    </div>
                    <span className="font-black text-lg tracking-tight text-slate-900">
                        Cyber<span className="text-primary">Shield</span>
                    </span>
                </Link>
                <div className="flex items-center gap-1">
                    <button
                        type="button"
                        onClick={() => navigate('/incidents')}
                        title="View Real-Time Alerts & Incidents"
                        className="relative group cursor-pointer p-1.5 rounded-lg hover:bg-slate-100 transition-colors"
                    >
                        <Bell size={18} className="text-slate-500 group-hover:text-slate-900 transition-colors" />
                        {alertCount > 0 && (
                            <span className="absolute -top-0.5 -right-0.5 min-w-[16px] h-4 px-1 bg-danger text-[9px] font-black text-white rounded-full flex items-center justify-center border border-white">
                                {alertCount > 9 ? '9+' : alertCount}
                            </span>
                        )}
                    </button>
                    <button
                        type="button"
                        onClick={() => setMobileOpen(false)}
                        className="md:hidden p-1.5 rounded-lg text-slate-500 hover:bg-slate-100"
                        aria-label="Close navigation"
                    >
                        <X size={18} />
                    </button>
                </div>
            </div>

            {/* Nav Items */}
            <div className="flex-1 w-full flex flex-col gap-1 px-3 py-5 overflow-y-auto">
                <p className="text-[10px] font-bold uppercase tracking-widest text-slate-400 px-3 mb-2">
                    Operations
                </p>

                <NavItem
                    icon={<LayoutDashboard size={18} />}
                    label="Command Center"
                    to={isAdmin ? '/admin' : '/user'}
                    active={location.pathname === '/' || location.pathname === '/admin' || location.pathname === '/user'}
                    onSelect={() => setMobileOpen(false)}
                />
                <NavItem icon={<Activity size={18} />} label="Threats" to="/threats" active={location.pathname === '/threats'} onSelect={() => setMobileOpen(false)} />
                <NavItem icon={<Radar size={18} />} label="Threat Intel" to="/intelligence" active={location.pathname === '/intelligence'} onSelect={() => setMobileOpen(false)} />
                <NavItem
                    icon={<Siren size={18} />}
                    label={alertCount > 0 ? `Incidents (${alertCount})` : 'Incidents'}
                    to="/incidents"
                    active={location.pathname === '/incidents'}
                    onSelect={() => setMobileOpen(false)}
                />
                <NavItem icon={<BarChart3 size={18} />} label="Insights" to="/insights" active={location.pathname === '/insights'} onSelect={() => setMobileOpen(false)} />
                <NavItem icon={<FileSearch size={18} />} label="Vulnerabilities" to="/vulnerabilities" active={location.pathname === '/vulnerabilities'} onSelect={() => setMobileOpen(false)} />
                <NavItem icon={<ClipboardList size={18} />} label="Activity Logs" to="/logs" active={location.pathname === '/logs'} onSelect={() => setMobileOpen(false)} />
                <NavItem icon={<MessageSquare size={18} />} label="AI Analyst" to="/chatbot" active={location.pathname === '/chatbot'} onSelect={() => setMobileOpen(false)} />

                {isAdmin && (
                    <>
                        <p className="text-[10px] font-bold uppercase tracking-widest text-red-500 px-3 mt-5 mb-2">
                            Admin Controls
                        </p>
                        <NavItem icon={<BrainCircuit size={18} />} label="AI Predictions" to="/predictions" active={location.pathname === '/predictions'} adminOnly onSelect={() => setMobileOpen(false)} />
                        <NavItem icon={<ShieldCheck size={18} />} label="Recommendations" to="/recommendations" active={location.pathname === '/recommendations'} adminOnly onSelect={() => setMobileOpen(false)} />
                    </>
                )}
            </div>

            {/* Bottom: User Profile + Logout */}
            <div className="w-full px-3 py-4 mt-auto space-y-3 border-t border-slate-200 bg-slate-50/70">
                <button
                    type="button"
                    onClick={handleLogout}
                    className="w-full flex items-center gap-3 px-4 py-2.5 rounded-xl transition-colors text-red-600 hover:bg-red-50 border border-transparent hover:border-red-200 cursor-pointer"
                >
                    <LogOut size={17} />
                    <span className="font-bold text-xs tracking-tight">Sign Out</span>
                </button>

                <div className="flex items-center gap-3 p-3 rounded-xl bg-white border border-slate-200">
                    <div className="relative flex-shrink-0">
                        <div className="w-8 h-8 rounded-full bg-gradient-to-tr from-primary to-accent text-white flex items-center justify-center text-xs font-black">
                            {isAdmin ? <Crown size={14} /> : avatarInitial}
                        </div>
                        <span className={`absolute -bottom-0.5 -right-0.5 w-2.5 h-2.5 rounded-full border-2 border-white ${isAdmin ? 'bg-primary' : 'bg-emerald-500'}`} />
                    </div>
                    <div className="overflow-hidden">
                        <p className="text-xs font-bold text-slate-900 truncate">{displayName}</p>
                        <p className={`text-[10px] font-bold uppercase tracking-wider leading-none mt-0.5 ${isAdmin ? 'text-primary' : 'text-emerald-600'}`}>
                            {isAdmin ? 'Administrator' : 'Standard User'}
                        </p>
                    </div>
                </div>
            </div>
        </>
    );

    return (
        <>
            {/* Mobile Top Header */}
            <div className="md:hidden fixed top-0 left-0 right-0 h-16 bg-white border-b border-slate-200 px-4 flex items-center justify-between z-40 shadow-sm">
                <Link to={isAdmin ? '/admin' : '/user'} className="flex items-center gap-2.5">
                    <div className="p-1.5 rounded-xl bg-blue-50 border border-blue-200">
                        <ShieldAlert className="text-primary w-5 h-5" />
                    </div>
                    <span className="font-black text-base tracking-tight text-slate-900">
                        Cyber<span className="text-primary">Shield</span>
                    </span>
                </Link>
                <div className="flex items-center gap-2">
                    <button
                        type="button"
                        onClick={() => navigate('/incidents')}
                        className="relative p-2 rounded-xl bg-slate-100 text-slate-700"
                        aria-label="Incidents and Alerts"
                    >
                        <Bell size={18} />
                        {alertCount > 0 && (
                            <span className="absolute -top-1 -right-1 min-w-[16px] h-4 px-1 bg-danger text-[9px] font-black text-white rounded-full flex items-center justify-center">
                                {alertCount > 9 ? '9+' : alertCount}
                            </span>
                        )}
                    </button>
                    <button
                        type="button"
                        onClick={() => setMobileOpen(true)}
                        className="p-2 rounded-xl bg-slate-100 text-slate-700"
                        aria-label="Open navigation"
                    >
                        <Menu size={20} />
                    </button>
                </div>
            </div>

            {/* Mobile Drawer Overlay */}
            {mobileOpen && (
                <div
                    className="md:hidden fixed inset-0 bg-slate-900/40 backdrop-blur-xs z-40"
                    onClick={() => setMobileOpen(false)}
                />
            )}

            {/* Sidebar */}
            <nav
                className={`fixed left-0 top-0 h-full w-64 bg-white border-r border-slate-200 flex flex-col flex-shrink-0 z-50 transition-transform duration-200 ${
                    mobileOpen ? 'translate-x-0' : '-translate-x-full md:translate-x-0'
                }`}
            >
                {navContent}
            </nav>
        </>
    );
};

const NavItem = ({ icon, label, to, active, adminOnly, onSelect }) => (
    <Link
        to={to}
        onClick={onSelect}
        className={`flex items-center gap-3 px-3.5 py-2.5 rounded-xl transition-colors text-sm ${
            active
                ? adminOnly
                    ? 'bg-red-50 text-red-700 border border-red-200 font-semibold'
                    : 'bg-blue-50 text-primary border border-blue-200 font-semibold'
                : adminOnly
                    ? 'hover:bg-red-50/60 text-red-600/80 hover:text-red-700 border border-transparent'
                    : 'hover:bg-slate-100 text-slate-600 hover:text-slate-900 border border-transparent font-medium'
        }`}
    >
        <div className="flex-shrink-0">{icon}</div>
        <span className="tracking-tight truncate">{label}</span>
    </Link>
);

export default Navbar;
