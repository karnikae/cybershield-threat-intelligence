import React, { useState, useEffect } from 'react';
import { useNavigate, Link } from 'react-router-dom';
import { register } from '../api';
import { ShieldAlert, Mail, Lock, UserPlus, User, Loader2 } from 'lucide-react';

const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

const Register = () => {
    const [name, setName] = useState('');
    const [email, setEmail] = useState('');
    const [password, setPassword] = useState('');
    const [error, setError] = useState('');
    const [success, setSuccess] = useState('');
    const [loading, setLoading] = useState(false);
    const navigate = useNavigate();

    useEffect(() => {
        const token = localStorage.getItem('token');
        const role = localStorage.getItem('role');
        if (token) {
            navigate(role === 'admin' ? '/admin' : '/user', { replace: true });
        }
    }, [navigate]);

    const handleSubmit = async (e) => {
        e.preventDefault();
        setError('');
        setSuccess('');

        const trimmedName = name.trim();
        const trimmedEmail = email.trim();

        if (trimmedName.length < 2) {
            setError('Please enter your full name (at least 2 characters).');
            return;
        }
        if (!EMAIL_REGEX.test(trimmedEmail)) {
            setError('Please enter a valid email address.');
            return;
        }
        if (password.length < 6) {
            setError('Password must be at least 6 characters long.');
            return;
        }

        setLoading(true);
        try {
            const res = await register({ name: trimmedName, email: trimmedEmail, password });
            localStorage.setItem('token', res.data.token);
            localStorage.setItem('role', res.data.role);
            localStorage.setItem('email', res.data.email);
            localStorage.setItem('name', res.data.name || trimmedName);
            setSuccess('Account created! Redirecting to dashboard...');
            setTimeout(() => {
                navigate('/user', { replace: true });
            }, 800);
        } catch (err) {
            setError(err.userMessage || err.response?.data?.message || 'Registration failed');
        } finally {
            setLoading(false);
        }
    };

    return (
        <div className="min-h-screen flex items-center justify-center bg-background p-4 animate-in fade-in duration-500">
            <div className="w-full max-w-md p-8 rounded-[2rem] card-gradient border border-white/5 shadow-2xl">
                <div className="flex flex-col items-center gap-4 mb-8">
                    <div className="p-4 rounded-3xl bg-primary/10 border border-primary/20 text-primary">
                        <UserPlus size={40} />
                    </div>
                    <div className="text-center">
                        <h1 className="text-3xl font-bold tracking-tight">Security Onboarding</h1>
                        <p className="text-white/40 text-sm mt-1 uppercase tracking-widest font-semibold">Generate Analyst Identity</p>
                    </div>
                </div>

                {error && (
                    <div className="mb-6 p-4 rounded-2xl bg-danger/10 border border-danger/20 text-danger text-sm text-center">
                        {error}
                    </div>
                )}
                {success && (
                    <div className="mb-6 p-4 rounded-2xl bg-emerald-500/10 border border-emerald-500/20 text-emerald-500 text-sm text-center">
                        {success}
                    </div>
                )}

                <form onSubmit={handleSubmit} className="space-y-5">
                    <div className="space-y-2">
                        <label className="text-xs font-bold text-white/40 uppercase ml-4">Full Name</label>
                        <div className="relative">
                            <User className="absolute left-4 top-1/2 -translate-y-1/2 text-white/20" size={18} />
                            <input
                                type="text"
                                required
                                value={name}
                                onChange={(e) => setName(e.target.value)}
                                disabled={loading}
                                className="w-full bg-white/5 border border-white/10 rounded-2xl pl-12 pr-4 py-3.5 focus:outline-none focus:ring-2 focus:ring-primary/20 focus:border-primary/50 transition-all disabled:opacity-50"
                                placeholder="Alex Rivera"
                            />
                        </div>
                    </div>

                    <div className="space-y-2">
                        <label className="text-xs font-bold text-white/40 uppercase ml-4">Credential Email</label>
                        <div className="relative">
                            <Mail className="absolute left-4 top-1/2 -translate-y-1/2 text-white/20" size={18} />
                            <input
                                type="email"
                                required
                                value={email}
                                onChange={(e) => setEmail(e.target.value)}
                                disabled={loading}
                                className="w-full bg-white/5 border border-white/10 rounded-2xl pl-12 pr-4 py-3.5 focus:outline-none focus:ring-2 focus:ring-primary/20 focus:border-primary/50 transition-all disabled:opacity-50"
                                placeholder="analyst@cybershield.com"
                            />
                        </div>
                    </div>

                    <div className="space-y-2">
                        <label className="text-xs font-bold text-white/40 uppercase ml-4">Access Secret</label>
                        <div className="relative">
                            <Lock className="absolute left-4 top-1/2 -translate-y-1/2 text-white/20" size={18} />
                            <input
                                type="password"
                                required
                                minLength={6}
                                value={password}
                                onChange={(e) => setPassword(e.target.value)}
                                disabled={loading}
                                className="w-full bg-white/5 border border-white/10 rounded-2xl pl-12 pr-4 py-3.5 focus:outline-none focus:ring-2 focus:ring-primary/20 focus:border-primary/50 transition-all disabled:opacity-50"
                                placeholder="Minimum 6 characters"
                            />
                        </div>
                    </div>

                    <p className="text-[11px] text-white/40 px-2">
                        New registrations receive standard <span className="text-emerald-400 font-semibold">User</span> monitoring access.
                    </p>

                    <button
                        type="submit"
                        disabled={loading}
                        className="w-full bg-primary hover:bg-primary/90 text-white font-bold py-4 rounded-2xl transition-all shadow-lg shadow-primary/20 flex items-center justify-center gap-2 disabled:opacity-60 cursor-pointer"
                    >
                        {loading ? <Loader2 size={20} className="animate-spin" /> : <ShieldAlert size={20} />}
                        {loading ? 'CREATING ACCOUNT...' : 'AUTHORIZE ACCOUNT'}
                    </button>
                </form>

                <div className="mt-8 text-center">
                    <p className="text-white/40 text-sm">
                        Existing Identity? <Link to="/login" className="text-primary font-bold hover:underline">Authenticate Session</Link>
                    </p>
                </div>
            </div>
        </div>
    );
};

export default Register;
