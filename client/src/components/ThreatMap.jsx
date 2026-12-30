import React, { useEffect, useState } from 'react';
import { MapContainer, TileLayer, Popup, CircleMarker, ZoomControl, useMap } from 'react-leaflet';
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

const CARTO_DARK_URL = 'https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png';
const OSM_FALLBACK_URL = 'https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png';

/**
 * Ensure Leaflet recalculates dimensions after CSS transitions / container layout settle.
 */
function MapResizeController() {
    const map = useMap();

    useEffect(() => {
        const t1 = setTimeout(() => map.invalidateSize(), 150);
        const t2 = setTimeout(() => map.invalidateSize(), 600);
        const onResize = () => map.invalidateSize();
        window.addEventListener('resize', onResize);

        return () => {
            clearTimeout(t1);
            clearTimeout(t2);
            window.removeEventListener('resize', onResize);
        };
    }, [map]);

    return null;
}

const ThreatMap = ({ threats = [] }) => {
    const [useFallbackTiles, setUseFallbackTiles] = useState(false);

    const geoThreats = threats.filter(
        (t) => Number.isFinite(Number(t.lat)) && Number.isFinite(Number(t.lon)) && (Number(t.lat) !== 0 || Number(t.lon) !== 0)
    );
    const markers = geoThreats.length > 0 ? geoThreats : DEMO_THREATS;

    return (
        <div className="relative w-full h-[450px] md:h-[500px] rounded-[2.2rem] overflow-hidden bg-[#0a0a0b]">
            <MapContainer
                center={[20, 10]}
                zoom={2}
                minZoom={2}
                maxZoom={18}
                zoomControl={false}
                scrollWheelZoom={false}
                worldCopyJump={true}
                maxBounds={[[-85, -180], [85, 180]]}
                maxBoundsViscosity={0.85}
                style={{ height: '100%', width: '100%', background: '#0b0f17' }}
                className={`leaflet-map-override ${useFallbackTiles ? 'leaflet-osm-dark' : ''}`}
            >
                <MapResizeController />
                <ZoomControl position="topright" />

                <TileLayer
                    url={useFallbackTiles ? OSM_FALLBACK_URL : CARTO_DARK_URL}
                    attribution={
                        useFallbackTiles
                            ? '&copy; <a href="https://www.openstreetmap.org/copyright" target="_blank" rel="noreferrer">OpenStreetMap</a>'
                            : '&copy; <a href="https://www.openstreetmap.org/copyright" target="_blank" rel="noreferrer">OpenStreetMap</a> &copy; <a href="https://carto.com/attributions" target="_blank" rel="noreferrer">CARTO</a>'
                    }
                    maxZoom={19}
                    eventHandlers={{
                        tileerror: () => {
                            if (!useFallbackTiles) setUseFallbackTiles(true);
                        },
                    }}
                />

                {markers.map((t) => {
                    const color = SEVERITY_COLOR[t.severity] || '#3b82f6';
                    const radius = t.severity === 'high' ? 12 : t.severity === 'medium' ? 9 : 7;

                    return (
                        <CircleMarker
                            key={t._id}
                            center={[Number(t.lat), Number(t.lon)]}
                            radius={radius}
                            pathOptions={{
                                color,
                                fillColor: color,
                                fillOpacity: 0.85,
                                weight: 2,
                            }}
                        >
                            <Popup>
                                <div style={{ minWidth: 170, color: '#f8fafc' }}>
                                    <div style={{ fontWeight: 800, fontSize: 13, marginBottom: 6, color: '#ffffff' }}>
                                        {t.type}
                                    </div>
                                    <div style={{ fontSize: 11, color: '#cbd5e1', fontFamily: 'monospace', lineHeight: 1.7 }}>
                                        <span
                                            style={{
                                                background: color,
                                                color: '#ffffff',
                                                borderRadius: 4,
                                                padding: '2px 6px',
                                                fontSize: 9,
                                                fontWeight: 900,
                                                textTransform: 'uppercase',
                                                letterSpacing: 1,
                                                marginRight: 6,
                                            }}
                                        >
                                            {t.severity}
                                        </span>
                                        {t.country || 'Unknown'}
                                        <br />
                                        IP: {t.source_ip}
                                    </div>
                                </div>
                            </Popup>
                        </CircleMarker>
                    );
                })}
            </MapContainer>

            {/* Severity Legend */}
            <div className="absolute bottom-4 left-4 z-[1000] px-4 py-2 rounded-2xl bg-[#0a0a0b]/85 backdrop-blur-md border border-white/10 flex items-center gap-4 text-[10px] font-bold uppercase tracking-wider text-white/70 pointer-events-none">
                <span className="flex items-center gap-1.5">
                    <span className="w-2.5 h-2.5 rounded-full bg-danger" /> High
                </span>
                <span className="flex items-center gap-1.5">
                    <span className="w-2.5 h-2.5 rounded-full bg-accent" /> Medium
                </span>
                <span className="flex items-center gap-1.5">
                    <span className="w-2.5 h-2.5 rounded-full bg-emerald-500" /> Low
                </span>
                <span className="text-white/40 hidden sm:inline">• {markers.length} nodes</span>
            </div>
        </div>
    );
};

export default ThreatMap;
