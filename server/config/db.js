const mongoose = require('mongoose');

/**
 * Normalize MONGO_URI (trim whitespace/newlines and accidental surrounding quotes)
 * and return safe, non-secret metadata for connection diagnostics.
 */
function normalizeMongoUri(rawUri) {
    const trimmed = rawUri.trim();
    const hadOuterWhitespace = trimmed !== rawUri;
    const hadSurroundingQuotes =
        (trimmed.startsWith('"') && trimmed.endsWith('"')) ||
        (trimmed.startsWith("'") && trimmed.endsWith("'"));

    const uri = hadSurroundingQuotes ? trimmed.slice(1, -1).trim() : trimmed;

    let meta = { hadOuterWhitespace, hadSurroundingQuotes };
    try {
        const parsed = new URL(uri);
        meta = {
            ...meta,
            protocol: parsed.protocol,
            host: parsed.host,
            db: parsed.pathname || '/',
            user: parsed.username || '(none)',
            passLen: parsed.password ? parsed.password.length : 0,
            passHasWhitespace: /\s/.test(decodeURIComponent(parsed.password || '')),
            authSource: parsed.searchParams.get('authSource') || '(default)',
        };
    } catch {
        meta = { ...meta, parseError: 'Unable to parse MONGO_URI as URL' };
    }

    return { uri, meta };
}

const connectDB = async () => {
    const rawUri = process.env.MONGO_URI;
    if (!rawUri || !rawUri.trim()) {
        console.warn('[DB] MONGO_URI not set. Starting CyberShield in standalone fallback datastore mode.');
        return { connected: false };
    }

    const { uri, meta } = normalizeMongoUri(rawUri);
    console.log('[DB] Connecting with sanitized URI metadata:', JSON.stringify(meta));

    try {
        const conn = await mongoose.connect(uri, {
            serverSelectionTimeoutMS: 5000,
        });
        console.log(`MongoDB Connected: ${conn.connection.host}`);
        return { connected: true, conn };
    } catch (err) {
        console.warn(`[DB] MongoDB unavailable (${err.message}). Continuing in standalone fallback datastore mode.`);
        return { connected: false, error: err.message };
    }
};

module.exports = connectDB;
