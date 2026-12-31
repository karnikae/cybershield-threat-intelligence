/**
 * Client-side CSV and JSON report export helpers using real displayed data.
 */

function escapeCsvCell(val) {
    if (val === null || val === undefined) return '';
    const str = typeof val === 'object' ? JSON.stringify(val) : String(val);
    if (/[",\r\n]/.test(str)) {
        return `"${str.replace(/"/g, '""')}"`;
    }
    return str;
}

export function exportToCsv(filename, rows, columns) {
    const safeRows = Array.isArray(rows) ? rows : [];
    const cols =
        Array.isArray(columns) && columns.length > 0
            ? columns
            : safeRows.length > 0
                ? Object.keys(safeRows[0]).map((k) => ({ key: k, label: k }))
                : [];

    if (cols.length === 0) return;

    const header = cols.map((c) => escapeCsvCell(c.label)).join(',');
    const body = safeRows.map((row) =>
        cols
            .map((c) => {
                const value = typeof c.accessor === 'function' ? c.accessor(row) : row[c.key];
                return escapeCsvCell(value);
            })
            .join(',')
    );

    const csv = [header, ...body].join('\r\n');
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = filename.endsWith('.csv') ? filename : `${filename}.csv`;
    link.click();
    URL.revokeObjectURL(url);
}

export function exportToJson(filename, data) {
    const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = filename.endsWith('.json') ? filename : `${filename}.json`;
    link.click();
    URL.revokeObjectURL(url);
}
