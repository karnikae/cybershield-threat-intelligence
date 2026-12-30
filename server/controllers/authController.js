const jwt = require('jsonwebtoken');
const User = require('../models/User');
const { recordActivity } = require('../utils/activityLogger');

const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

const generateToken = (id) => {
    return jwt.sign({ id }, process.env.JWT_SECRET, { expiresIn: '7d' });
};

// @desc    Register user (always assigns standard 'user' role)
// @route   POST /api/auth/register
exports.registerUser = async (req, res) => {
    const rawName = typeof req.body?.name === 'string' ? req.body.name.trim() : '';
    const rawEmail = typeof req.body?.email === 'string' ? req.body.email.trim().toLowerCase() : '';
    const password = typeof req.body?.password === 'string' ? req.body.password : '';

    if (!rawName || rawName.length < 2) {
        return res.status(400).json({ message: 'Please provide a valid full name (at least 2 characters)' });
    }
    if (!EMAIL_REGEX.test(rawEmail)) {
        return res.status(400).json({ message: 'Please provide a valid email address' });
    }
    if (password.length < 6) {
        return res.status(400).json({ message: 'Password must be at least 6 characters long' });
    }

    try {
        const userExists = await User.findOne({ email: rawEmail });
        if (userExists) {
            return res.status(400).json({ message: 'An account with this email already exists' });
        }

        // Security: never allow self-registration as admin from public endpoint
        const user = await User.create({
            name: rawName,
            email: rawEmail,
            password,
            role: 'user',
        });

        await recordActivity({
            activity: `New user registered: ${user.email}`,
            status: 'SUCCESS',
            actor: user.email,
            level: 'info',
            userId: user._id,
        });

        return res.status(201).json({
            _id: user._id,
            name: user.name,
            email: user.email,
            role: user.role,
            token: generateToken(user._id),
        });
    } catch (err) {
        console.error(`[AUTH ERROR] Registration: ${err.message}`);
        return res.status(500).json({ message: 'Server error during registration' });
    }
};

// @desc    Auth user & get token
// @route   POST /api/auth/login
exports.loginUser = async (req, res) => {
    const rawEmail = typeof req.body?.email === 'string' ? req.body.email.trim().toLowerCase() : '';
    const password = typeof req.body?.password === 'string' ? req.body.password : '';

    if (!EMAIL_REGEX.test(rawEmail) || !password) {
        return res.status(400).json({ message: 'Email and password are required' });
    }

    try {
        const user = await User.findOne({ email: rawEmail });
        if (user && (await user.matchPassword(password))) {
            await recordActivity({
                activity: `User logged in: ${user.email} (${user.role})`,
                status: 'SUCCESS',
                actor: user.email,
                level: 'info',
                userId: user._id,
            });

            return res.json({
                _id: user._id,
                name: user.name || '',
                email: user.email,
                role: user.role,
                token: generateToken(user._id),
            });
        }

        await recordActivity({
            activity: `Failed login attempt for ${rawEmail}`,
            status: 'FAILED',
            actor: rawEmail,
            level: 'warning',
        });

        return res.status(401).json({ message: 'Invalid email or password' });
    } catch (err) {
        console.error(`[AUTH ERROR] Login: ${err.message}`);
        return res.status(500).json({ message: 'Server error during login' });
    }
};

// @desc    Get current logged in user profile
// @route   GET /api/auth/me
exports.getMe = async (req, res) => {
    return res.json({
        _id: req.user._id,
        name: req.user.name || '',
        email: req.user.email,
        role: req.user.role,
    });
};
