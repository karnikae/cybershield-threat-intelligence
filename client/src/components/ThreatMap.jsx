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
    high: '#dc2626',
    medium: '#7c3aed',
    low: '#059669',
};

const DEMO_THREATS = [
    { _id: 'd1', type: 'DDoS', severity: 'high', source_ip: '103.21.244.0', country: 'China', lat: 35.86, lon: 104.19, dataOrigin: 'demo', source: 'Demo Baseline' },
    { _id: 'd2', type: 'Phishing', severity: 'medium', source_ip: '185.220.101.1', country: 'Russia', lat: 55.75, lon: 37.61, dataOrigin: 'demo', source: 'Demo Baseline' },
    { _id: 'd3', type: 'Malware', severity: 'high', source_ip: '5.188.10.10', country: 'Germany', lat: 51.16, lon: 10.45, dataOrigin: 'demo', source: 'Demo Baseline' },
    { _id: 'd4', type: 'Brute Force', severity: 'low', source_ip: '192.168.0.10', country: 'India', lat: 20.59, lon: 78.96, dataOrigin: 'demo', source: 'Demo Baseline' },
    { _id: 'd5', type: 'SQL Inject', severity: 'medium', source_ip: '45.33.32.156', country: 'USA', lat: 37.09, lon: -95.71, dataOrigin: 'demo', source: 'Demo Baseline' },
    { _id: 'd6', type: 'Ransomware', severity: 'high', source_ip: '41.57.1.1', country: 'South Africa', lat: -28.46, lon: 24.69, dataOrigin: 'demo', source: 'Demo Baseline' },
    { _id: 'd7', type: 'Scan', severity: 'low', source_ip: '220.181.0.1', country: 'Brazil', lat: -14.23, lon: -51.93, dataOrigin: 'demo', source: 'Demo Baseline' },
];

const ESRI_GRAY_BASE_URL = 'https://server.arcgisonline.com/ArcGIS/rest/services/Canvas/World_Light_Gray_Base/MapServer/tile/{z}/{y}/{x}';
const ESRI_GRAY_LABELS_URL = 'https://server.arcgisonline.com/ArcGIS/rest/services/Canvas/World_Light_Gray_Reference/MapServer/tile/{z}/{y}/{x}';
const OSM_FALLBACK_URL = 'https://tile.openstreetmap.org/{z}/{x}/{y}.png';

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
    const usingDemo = geoThreats.length === 0;
    const markers = usingDemo ? DEMO_THREATS : geoThreats;
    const liveGeoCount = geoThreats.filter((t) => t.dataOrigin === 'live').length;

    return (
        <div className="relative w-full h-[420px] md:h-[480px] rounded-2xl overflow-hidden bg-slate-100 border border-slate-200">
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
                style={{ height: '100%', width: '100%', background: '#e2e8f0' }}
                className="leaflet-map-override"
            >
                <MapResizeController />
                <ZoomControl position="topright" />

                <TileLayer
                    url={useFallbackTiles ? OSM_FALLBACK_URL : ESRI_GRAY_BASE_URL}
                    attribution={
                        useFallbackTiles
                            ? '&copy; <a href="https://www.openstreetmap.org/copyright" target="_blank" rel="noreferrer">OpenStreetMap</a>'
                            : 'Tiles &copy; Esri &mdash; Esri, DeLorme, NAVTEQ'
                    }
                    maxZoom={16}
                    eventHandlers={{
                        tileerror: () => {
                            if (!useFallbackTiles) setUseFallbackTiles(true);
                        },
                    }}
                />
                {!useFallbackTiles && (
                    <TileLayer
                        url={ESRI_GRAY_LABELS_URL}
                        maxZoom={16}
                        pane="overlayPane"
                    />
                )}

                {markers.map((t) => {
                    const color = SEVERITY_COLOR[t.severity] || '#2563eb';
                    const radius = t.severity === 'high' ? 11 : t.severity === 'medium' ? 8 : 6;

                    return (
                        <CircleMarker
                            key={t._id}
                            center={[Number(t.lat), Number(t.lon)]}
                            radius={radius}
                            pathOptions={{
                                color,
                                fillColor: color,
                                fillOpacity: 0.78,
                                weight: 2,
                            }}
                        >
                            <Popup>
                                <div style={{ minWidth: 185, color: '#0f172a' }}>
                                    <div style={{ fontWeight: 700, fontSize: 13, marginBottom: 6, color: '#0f172a' }}>
                                        {t.type}
                                    </div>
                                    <div style={{ fontSize: 11, color: '#334155', fontFamily: 'monospace', lineHeight: 1.7 }}>
                                        <span
                                            style={{
                                                background: color,
                                                color: '#ffffff',
                                                borderRadius: 4,
                                                padding: '2px 6px',
                                                fontSize: 9,
                                                fontWeight: 800,
                                                textTransform: 'uppercase',
                                                letterSpacing: 0.5,
                                                marginRight: 6,
                                            }}
                                        >
                                            {t.severity}
                                        </span>
                                        {t.country || 'Unknown'}
                                        <br />
                                        IP: {t.source_ip}
                                        {t.malwareFamily ? (
                                            <>
                                                <br />
                                                Family: {t.malwareFamily}
                                            </>
                                        ) : null}
                                        <br />
                                        Source: {t.source || (usingDemo ? 'Demo Fallback' : 'Manual')} ({t.dataOrigin || (usingDemo ? 'demo' : 'manual')})
                                        {Number.isFinite(Number(t.confidence)) ? ` • ${t.confidence}%` : ''}
                                    </div>
                                </div>
                            </Popup>
                        </CircleMarker>
                    );
                })}
            </MapContainer>

            {/* Severity Legend + Provenance */}
            <div className="absolute bottom-4 left-4 z-[1000] px-4 py-2 rounded-xl bg-white/95 backdrop-blur-sm border border-slate-200 shadow-sm flex flex-wrap items-center gap-4 text-[11px] font-semibold text-slate-700 pointer-events-none">
                <span className="flex items-center gap-1.5">
                    <span className="w-2.5 h-2.5 rounded-full bg-danger" /> High
                </span>
                <span className="flex items-center gap-1.5">
                    <span className="w-2.5 h-2.5 rounded-full bg-accent" /> Medium
                </span>
                <span className="flex items-center gap-1.5">
                    <span className="w-2.5 h-2.5 rounded-full bg-emerald-600" /> Low
                </span>
                <span className="text-slate-500 hidden sm:inline">
                    • {markers.length} nodes ({usingDemo ? 'Demo fallback' : `${liveGeoCount} live`})
                </span>
            </div>
        </div>
    );
};

export default ThreatMap;
