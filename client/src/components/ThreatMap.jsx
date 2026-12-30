import React from 'react';
import { MapContainer, TileLayer, Popup, CircleMarker } from 'react-leaflet';
import L from 'leaflet';

delete L.Icon.Default.prototype._getIconUrl;
L.Icon.Default.mergeOptions({
    iconRetinaUrl: 'https://unpkg.com/leaflet@1.9.4/dist/images/marker-icon-2x.png',
    iconUrl: 'https://unpkg.com/leaflet@1.9.4/dist/images/marker-icon.png',
    shadowUrl: 'https://unpkg.com/leaflet@1.9.4/dist/images/marker-shadow.png',
});

const SEVERITY_COLOR = {
    high: '#ef4444',
    medium: '#8b5cf6',
    low: '#10b981',
};

const DEMO_THREATS = [
    { _id: 'd1', type: 'DDoS', severity: 'high', source_ip: '103.21.244.0', country: 'China', lat: 35.86, lon: 104.19 },
    { _id: 'd2', type: 'Phishing', severity: 'medium', source_ip: '185.220.101.1', country: 'Russia', lat: 55.75, lon: 37.61 },
    { _id: 'd3', type: 'Malware', severity: 'high', source_ip: '5.188.10.10', country: 'Germany', lat: 51.16, lon: 10.45 },
    { _id: 'd4', type: 'Brute Force', severity: 'low', source_ip: '192.168.0.10', country: 'India', lat: 20.59, lon: 78.96 },
    { _id: 'd5', type: 'SQL Inject', severity: 'medium', source_ip: '45.33.32.156', country: 'USA', lat: 37.09, lon: -95.71 },
    { _id: 'd6', type: 'Ransomware', severity: 'high', source_ip: '41.57.1.1', country: 'South Africa', lat: -28.46, lon: 24.69 },
    { _id: 'd7', type: 'Scan', severity: 'low', source_ip: '220.181.0.1', country: 'Brazil', lat: -14.23, lon: -51.93 },
];

const ThreatMap = ({ threats = [] }) => {
    const geoThreats = threats.filter((t) => Number.isFinite(t.lat) && Number.isFinite(t.lon) && (t.lat !== 0 || t.lon !== 0));
    const markers = geoThreats.length > 0 ? geoThreats : DEMO_THREATS;

    return (
        <MapContainer
            center={[20, 10]}
            zoom={2}
            minZoom={1}
            scrollWheelZoom={false}
            style={{ height: '500px', width: '100%', borderRadius: '2.2rem', background: '#0a0a0b' }}
            className="leaflet-map-override"
        >
            <TileLayer
                url="https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png"
                attribution='&copy; <a href="https://www.openstreetmap.org/copyright" target="_blank" rel="noreferrer">OpenStreetMap</a> &copy; <a href="https://carto.com/attributions" target="_blank" rel="noreferrer">CARTO</a>'
                maxZoom={20}
            />

            {markers.map((t) => {
                const color = SEVERITY_COLOR[t.severity] || '#3b82f6';
                const radius = t.severity === 'high' ? 12 : t.severity === 'medium' ? 9 : 7;

                return (
                    <CircleMarker
                        key={t._id}
                        center={[t.lat, t.lon]}
                        radius={radius}
                        pathOptions={{
                            color,
                            fillColor: color,
                            fillOpacity: 0.85,
                            weight: 2,
                        }}
                    >
                        <Popup>
                            <div style={{ minWidth: 160 }}>
                                <div style={{ fontWeight: 900, fontSize: 13, marginBottom: 4 }}>
                                    {t.type}
                                </div>
                                <div style={{ fontSize: 11, color: '#555', fontFamily: 'monospace', lineHeight: 1.7 }}>
                                    <span style={{
                                        background: color,
                                        color: '#fff',
                                        borderRadius: 4,
                                        padding: '1px 6px',
                                        fontSize: 9,
                                        fontWeight: 900,
                                        textTransform: 'uppercase',
                                        letterSpacing: 1,
                                        marginRight: 6,
                                    }}>
                                        {t.severity}
                                    </span>
                                    {t.country || 'Unknown'}<br />
                                    IP: {t.source_ip}
                                </div>
                            </div>
                        </Popup>
                    </CircleMarker>
                );
            })}
        </MapContainer>
    );
};

export default ThreatMap;
