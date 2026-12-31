import axios from 'axios';

const rawApiUrl = (import.meta.env.VITE_API_URL || '').trim().replace(/\/+$/, '');
const fallbackUrl = import.meta.env.DEV ? 'http://localhost:5000/api' : '/api';
const baseURL = rawApiUrl
    ? (rawApiUrl.endsWith('/api') ? rawApiUrl : `${rawApiUrl}/api`)
    : fallbackUrl;

const api = axios.create({
    baseURL,
    timeout: 15000,
    headers: { 'Content-Type': 'application/json' },
});

// Attach JWT token to every request
api.interceptors.request.use((config) => {
    const token = localStorage.getItem('token');
    if (token) {
        config.headers.Authorization = `Bearer ${token}`;
    }
    return config;
});

// Centralized response error handling
api.interceptors.response.use(
    (response) => response,
    (error) => {
        if (!error.response) {
            error.userMessage = 'Network error: Unable to reach the CyberShield API server.';
            return Promise.reject(error);
        }

        const { status, data } = error.response;
        const serverMsg = data?.message;

        switch (status) {
            case 400:
                error.userMessage = serverMsg || 'Invalid request. Please check your input.';
                break;
            case 401: {
                error.userMessage = serverMsg || 'Session expired or unauthorized. Please log in again.';
                const path = window.location.pathname;
                if (path !== '/login' && path !== '/register') {
                    localStorage.removeItem('token');
                    localStorage.removeItem('role');
                    localStorage.removeItem('email');
                    localStorage.removeItem('name');
                    window.location.href = '/login';
                }
                break;
            }
            case 403:
                error.userMessage = serverMsg || 'Access denied: Insufficient permissions.';
                break;
            case 404:
                error.userMessage = serverMsg || 'Requested resource was not found.';
                break;
            default:
                error.userMessage = serverMsg || 'Server error occurred. Please try again later.';
                break;
        }

        return Promise.reject(error);
    }
);

// Auth
export const login = (data) => api.post('/auth/login', data);
export const register = (data) => api.post('/auth/register', data);
export const getMe = () => api.get('/auth/me');

// Threats
export const getThreats = (params) => api.get('/threats/getThreats', { params });
export const getHighRiskThreats = () => api.get('/threats/highRisk');
export const getPredictions = () => api.get('/threats/predictions');
export const getRiskScore = () => api.get('/threats/risk-score');
export const getRecommendations = () => api.get('/threats/recommendations');
export const chatbot = (message) => api.post('/threats/chatbot', { message });
export const addThreat = (data) => api.post('/threats/addThreat', data);
export const deleteThreat = (id) => api.delete(`/threats/${id}`);
export const resolveThreat = (id) => api.put(`/threats/${id}/resolve`);
export const blockIp = (ip) => api.post('/threats/block-ip', { ip });

// Real-Time Threat Feeds & CVEs
export const getFeedStatuses = () => api.get('/feeds/status');
export const refreshFeeds = (feedId) =>
    api.post('/feeds/refresh', null, { params: feedId ? { feed: feedId } : undefined });
export const getCves = (params) => api.get('/feeds/cves', { params });

// AI / Machine Learning Prediction Engine
export const getMlHealth = () => api.get('/ml/health');
export const getMlMetrics = () => api.get('/ml/metrics');
export const getMlHistory = (limit = 30) => api.get('/ml/history', { params: { limit } });
export const getMlForecast = (horizon = 4) => api.get('/ml/forecast', { params: { horizon } });
export const predictIndicator = (data) => api.post('/ml/predict/indicator', data);
export const predictVulnerability = (data) => api.post('/ml/predict/vulnerability', data);
export const retrainMlModels = (data) => api.post('/ml/retrain', data, { timeout: 120000 });

// Phase 5: Advanced Threat Intelligence
export const getIntelOverview = () => api.get('/intel/overview');
export const getIocRelationships = (params) => api.get('/intel/iocs/relationships', { params });
export const getEnhancedCves = (params) => api.get('/intel/cves', { params });
export const browseMitreCatalog = (params) => api.get('/intel/mitre', { params });

// Phase 6: Generative AI Cybersecurity Analyst (RAG)
export const chatWithAnalyst = (message, mode = 'auto') => api.post('/analyst/chat', { message, mode });
export const searchAnalystEvidence = (q) => api.get('/analyst/search', { params: { q } });
export const generateAnalystReport = () => api.get('/analyst/report');

// Phase 7: Smart Incident Response
export const getAlertNotifications = () => api.get('/incidents/alerts');
export const getIncidents = (params) => api.get('/incidents', { params });
export const createIncident = (data) => api.post('/incidents', data);
export const addIncidentNote = (id, content) => api.post(`/incidents/${id}/notes`, { content });
export const updateIncidentStatus = (id, status) => api.patch(`/incidents/${id}/status`, { status });
export const approveIncidentAction = (id) => api.post(`/incidents/${id}/approve-action`, { confirm: true });

// Vulnerabilities
export const getVulnerabilities = () => api.get('/vulnerabilities');
export const addVulnerability = (data) => api.post('/vulnerabilities', data);
export const resolveVulnerability = (id) => api.put(`/vulnerabilities/${id}/resolve`);

// Activity Logs
export const getLogs = () => api.get('/logs');
export const addLog = (data) => api.post('/logs/addLog', data);

export default api;
