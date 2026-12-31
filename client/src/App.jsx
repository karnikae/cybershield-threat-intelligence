import React from 'react';
import { BrowserRouter as Router, Routes, Route, Navigate, useLocation } from 'react-router-dom';
import Navbar from './components/Navbar';
import ThreatList from './pages/ThreatList';
import VulnerabilityReport from './pages/VulnerabilityReport';
import Predictions from './pages/Predictions';
import Recommendations from './pages/Recommendations';
import Chatbot from './pages/Chatbot';
import AdminDashboard from './pages/AdminDashboard';
import UserDashboard from './pages/UserDashboard';
import Insights from './pages/Insights';
import ThreatIntel from './pages/ThreatIntel';
import Incidents from './pages/Incidents';
import ActivityLogs from './pages/ActivityLogs';
import Login from './pages/Login';
import Register from './pages/Register';

// Protected Route — requires token
const ProtectedRoute = ({ children }) => {
  const token = localStorage.getItem('token');
  if (!token) return <Navigate to="/login" replace />;
  return children;
};

// Admin Route — requires admin role
const AdminRoute = ({ children }) => {
  const token = localStorage.getItem('token');
  const role = localStorage.getItem('role');
  if (!token) return <Navigate to="/login" replace />;
  if (role !== 'admin') {
    return <Navigate to="/user" replace />;
  }
  return children;
};

// Layout wraps all protected pages with the Navbar
const Layout = ({ children }) => {
  const token = localStorage.getItem('token');
  const location = useLocation();
  const isAuthPage = ['/login', '/register'].includes(location.pathname);

  return (
    <div className="flex min-h-screen bg-slate-100 text-slate-900 selection:bg-primary/20">
      {token && !isAuthPage && <Navbar />}
      <main className={`flex-1 min-w-0 ${token && !isAuthPage ? 'ml-0 md:ml-64 pt-20 md:pt-8' : ''} p-4 md:p-8 overflow-y-auto`}>
        {children}
      </main>
    </div>
  );
};

// Helper to handle root redirection based on role
const RootRedirect = () => {
  const role = localStorage.getItem('role');
  if (role === 'admin') return <Navigate to="/admin" replace />;
  return <Navigate to="/user" replace />;
};

function App() {
  return (
    <Router>
      <Layout>
        <Routes>
          {/* Public */}
          <Route path="/login" element={<Login />} />
          <Route path="/register" element={<Register />} />

          {/* Protected Area */}
          <Route path="/" element={
            <ProtectedRoute>
              <RootRedirect />
            </ProtectedRoute>
          } />

          <Route path="/admin" element={<AdminRoute><AdminDashboard /></AdminRoute>} />
          <Route path="/user" element={<ProtectedRoute><UserDashboard /></ProtectedRoute>} />
          <Route path="/threats" element={<ProtectedRoute><ThreatList /></ProtectedRoute>} />
          <Route path="/intelligence" element={<ProtectedRoute><ThreatIntel /></ProtectedRoute>} />
          <Route path="/incidents" element={<ProtectedRoute><Incidents /></ProtectedRoute>} />
          <Route path="/insights" element={<ProtectedRoute><Insights /></ProtectedRoute>} />
          <Route path="/vulnerabilities" element={<ProtectedRoute><VulnerabilityReport /></ProtectedRoute>} />
          <Route path="/logs" element={<ProtectedRoute><ActivityLogs /></ProtectedRoute>} />
          <Route path="/chatbot" element={<ProtectedRoute><Chatbot /></ProtectedRoute>} />

          {/* Admin-only Features */}
          <Route path="/predictions" element={<AdminRoute><Predictions /></AdminRoute>} />
          <Route path="/recommendations" element={<AdminRoute><Recommendations /></AdminRoute>} />

          {/* Fallback */}
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </Layout>
    </Router>
  );
}

export default App;
