/**
 * Validate IPv4 or IPv6 format on the client before submitting to the API.
 */
export function isValidIpAddress(ip) {
    const trimmed = (ip || '').trim();
    const ipv4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
    const ipv6 = /^([0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}$/;
    return ipv4.test(trimmed) || ipv6.test(trimmed);
}

/**
 * Aggregate threats into a 7-day trend dataset for Recharts.
 */
export function buildSevenDayChartData(threats = []) {
    const days = [];
    const now = new Date();
    for (let i = 6; i >= 0; i -= 1) {
        const d = new Date(now);
        d.setDate(now.getDate() - i);
        const key = d.toISOString().slice(0, 10);
        const label = d.toLocaleDateString('en-US', { weekday: 'short' });
        days.push({ key, name: label, threats: 0, blocked: 0 });
    }

    const byKey = new Map(days.map((item) => [item.key, item]));
    threats.forEach((t) => {
        const ts = t.timestamp ? new Date(t.timestamp) : null;
        const key = ts && !Number.isNaN(ts.getTime()) ? ts.toISOString().slice(0, 10) : days[days.length - 1].key;
        const bucket = byKey.get(key) || days[days.length - 1];
        bucket.threats += 1;
        if (t.status === 'resolved') {
            bucket.blocked += 1;
        }
    });

    return days;
}
