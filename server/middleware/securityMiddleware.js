const { rateLimit } = require('express-rate-limit');

function findUnsafeKey(value, depth = 0) {
    if (depth > 8 || value === null || typeof value !== 'object') {
        return null;
    }

    if (Array.isArray(value)) {
        for (const item of value) {
            const bad = findUnsafeKey(item, depth + 1);
            if (bad) return bad;
        }
        return null;
    }

    for (const key of Object.keys(value)) {
        if (
            key.startsWith('$') ||
            key.includes('.') ||
            key === '__proto__' ||
            key === 'constructor' ||
            key === 'prototype'
        ) {
            return key;
        }
        const badNested = findUnsafeKey(value[key], depth + 1);
        if (badNested) return badNested;
    }

    return null;
}

/**
 * Reject MongoDB query operator injection ($ne, $gt, $where, etc.) and prototype pollution keys.
 */
function rejectNoSqlOperators(req, res, next) {
    const targets = [req.body, req.query, req.params];
    for (const target of targets) {
        const unsafeKey = findUnsafeKey(target);
        if (unsafeKey) {
            return res.status(400).json({
                message: 'Invalid request parameter structure rejected by security filter.',
            });
        }
    }
    return next();
}

const authLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 50,
    standardHeaders: true,
    legacyHeaders: false,
    message: {
        message: 'Too many authentication attempts. Please try again later.',
    },
});

const apiLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 600,
    standardHeaders: true,
    legacyHeaders: false,
    message: {
        message: 'Too many API requests from this IP. Please slow down.',
    },
});

const computeLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 120,
    standardHeaders: true,
    legacyHeaders: false,
    message: {
        message: 'Too many AI/ML analysis requests. Please try again shortly.',
    },
});

module.exports = {
    rejectNoSqlOperators,
    authLimiter,
    apiLimiter,
    computeLimiter,
};
