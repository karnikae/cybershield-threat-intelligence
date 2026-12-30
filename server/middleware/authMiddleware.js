const jwt = require('jsonwebtoken');
const dataStore = require('../utils/dataStore');

const protect = async (req, res, next) => {
    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
        return res.status(401).json({ message: 'Not authorized, no token provided' });
    }

    try {
        const token = authHeader.split(' ')[1];
        if (!token) {
            return res.status(401).json({ message: 'Not authorized, invalid token format' });
        }

        const decoded = jwt.verify(token, process.env.JWT_SECRET);
        const user = await dataStore.users.findByIdSafe(decoded.id);
        if (!user) {
            return res.status(401).json({ message: 'Not authorized, user account no longer exists' });
        }

        req.user = user;
        return next();
    } catch {
        return res.status(401).json({ message: 'Not authorized, token expired or invalid' });
    }
};

const admin = (req, res, next) => {
    if (req.user && req.user.role === 'admin') {
        return next();
    }
    return res.status(403).json({ message: 'Forbidden: Admin privileges required' });
};

module.exports = { protect, admin };
