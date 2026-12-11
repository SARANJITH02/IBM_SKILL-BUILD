import React, { useEffect, useState } from 'react';
import { useTheme } from '../theme/ThemeContext';
import { ApiClient } from '../api/client';
import { wsService } from '../api/websocket';
import {
  Sun,
  Moon,
  LogOut,
  Shield,
  Activity,
  Lock,
  Bell,
  Flame,
  Sparkles,
  Bot,
  Volume2,
} from 'lucide-react';
import { useNavigate } from 'react-router-dom';

interface TopBarProps {
  onOpenCopilot?: (incidentId?: string) => void;
}

export const TopBar: React.FC<TopBarProps> = ({ onOpenCopilot }) => {
  const { theme, toggleTheme } = useTheme();
  const navigate = useNavigate();
  const [timeUtc, setTimeUtc] = useState('');
  const [alertCount, setAlertCount] = useState(0);
  const [latestAlert, setLatestAlert] = useState<string | null>(null);
  const [criticalIncident, setCriticalIncident] = useState<{ key: string; narrative: string } | null>(null);
  const user = ApiClient.getCurrentUser();

  useEffect(() => {
    const updateTime = () => {
      const now = new Date();
      setTimeUtc(now.toISOString().replace('T', ' ').substring(0, 19) + ' UTC');
    };
    updateTime();
    const interval = setInterval(updateTime, 1000);
    return () => clearInterval(interval);
  }, []);

  // Poll or check for open critical incidents to enable voice briefing
  useEffect(() => {
    const checkCritical = async () => {
      try {
        const incidents = await ApiClient.listIncidents('OPEN');
        const crit = incidents.find((i) => i.severity === 'CRITICAL');
        if (crit) {
          setCriticalIncident({
            key: crit.incidentKey,
            narrative: crit.narrativeText || 'Multi-stage breach detected across MITRE kill-chain',
          });
        }
      } catch (err) {
        // Silently catch in disconnected / early states
      }
    };

    checkCritical();
    const incidentCheckInterval = setInterval(checkCritical, 15000);
    return () => clearInterval(incidentCheckInterval);
  }, []);

  useEffect(() => {
    const unsub = wsService.onAlert((alert) => {
      setAlertCount((prev) => prev + 1);
      const title = alert.ruleTitle || alert.parserName || alert.alertType || 'Security Alert';
      setLatestAlert(title);

      if (alert.severity === 'CRITICAL' || alert.ruleSeverity === 'CRITICAL') {
        setCriticalIncident({
          key: alert.incidentKey || 'INC-CRITICAL-LIVE',
          narrative: title,
        });
      }

      setTimeout(() => setLatestAlert(null), 6000);
    });
    return () => {
      unsub();
    };
  }, []);

  const handleLogout = () => {
    ApiClient.logout();
    navigate('/login');
  };

  const handleTriggerCopilot = (incidentKey?: string) => {
    if (onOpenCopilot) {
      onOpenCopilot(incidentKey);
    } else {
      window.dispatchEvent(
        new CustomEvent('open-copilot', { detail: { incidentId: incidentKey } })
      );
    }
  };

  return (
    <header
      style={{
        height: '64px',
        backgroundColor: 'var(--bg-secondary)',
        borderBottom: '1px solid var(--border-color)',
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'space-between',
        padding: '0 1.5rem',
        position: 'sticky',
        top: 0,
        zIndex: 40,
      }}
    >
      {/* Left Indicators */}
      <div style={{ display: 'flex', alignItems: 'center', gap: '1.25rem' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
          <span className="live-dot" />
          <span style={{ fontSize: '0.8125rem', fontWeight: 700, color: 'var(--text-primary)' }}>
            PIPELINE ACTIVE
          </span>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
          <span className="badge badge-info" style={{ fontSize: '0.7rem' }}>
            <Activity size={12} /> UDP/TCP :1514
          </span>
          <span className="badge badge-success" style={{ fontSize: '0.7rem' }}>
            <Lock size={12} /> AIR-GAPPED
          </span>
        </div>
      </div>

      {/* Right Controls */}
      <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
        {/* CRITICAL Incident Voice Briefing Pulse Badge */}
        {criticalIncident && (
          <button
            onClick={() => handleTriggerCopilot(criticalIncident.key)}
            className="btn btn-danger"
            style={{
              padding: '0.45rem 0.75rem',
              borderRadius: 'var(--radius-md)',
              display: 'flex',
              alignItems: 'center',
              gap: '0.45rem',
              fontSize: '0.78rem',
              fontWeight: 700,
              backgroundColor: 'rgba(239, 68, 68, 0.18)',
              border: '1px solid #ef4444',
              color: '#ef4444',
              cursor: 'pointer',
              animation: 'pulse 1.8s infinite',
            }}
            title="Critical Incident Detected — Click for Gnani Timbre voice briefing"
          >
            <Volume2 size={15} />
            <span>CRITICAL: Hear Voice Briefing</span>
          </button>
        )}

        {/* AI SOC Co-Pilot (Gnani AI) Trigger Button */}
        <button
          onClick={() => handleTriggerCopilot()}
          className="btn btn-secondary"
          style={{
            padding: '0.45rem 0.85rem',
            borderRadius: 'var(--radius-md)',
            display: 'flex',
            alignItems: 'center',
            gap: '0.45rem',
            fontSize: '0.8125rem',
            fontWeight: 700,
            background: 'linear-gradient(135deg, rgba(14, 165, 233, 0.15) 0%, rgba(99, 102, 241, 0.15) 100%)',
            border: '1px solid rgba(99, 102, 241, 0.45)',
            color: 'var(--text-primary)',
            boxShadow: '0 2px 6px rgba(0, 0, 0, 0.15)',
            cursor: 'pointer',
          }}
          title="Open AI SOC Co-Pilot (Powered by Gnani.ai)"
        >
          <Sparkles size={16} color="#0ea5e9" />
          <span>AI SOC Co-Pilot (Gnani AI)</span>
          <span
            className="badge badge-info"
            style={{
              fontSize: '0.65rem',
              padding: '0.1rem 0.35rem',
              background: 'rgba(14, 165, 233, 0.25)',
              color: '#38bdf8',
            }}
          >
            Voice
          </span>
        </button>

        {/* Live Alert Toast / Badge */}
        <button
          onClick={() => {
            setAlertCount(0);
            navigate('/detections');
          }}
          className={`btn ${alertCount > 0 ? 'btn-primary' : 'btn-secondary'}`}
          style={{
            padding: '0.45rem 0.75rem',
            borderRadius: 'var(--radius-md)',
            display: 'flex',
            alignItems: 'center',
            gap: '0.45rem',
            position: 'relative',
            fontSize: '0.8rem',
            fontWeight: 700,
          }}
          title="View Live Detections & Alerts"
        >
          {alertCount > 0 ? <Flame size={16} className="pulse" /> : <Bell size={16} />}
          <span>{alertCount > 0 ? `${alertCount} Alert${alertCount === 1 ? '' : 's'}` : 'Alerts'}</span>
          {alertCount > 0 && (
            <span
              style={{
                position: 'absolute',
                top: '-4px',
                right: '-4px',
                width: '10px',
                height: '10px',
                borderRadius: '50%',
                backgroundColor: 'var(--status-danger)',
                border: '2px solid var(--bg-secondary)',
              }}
            />
          )}
        </button>

        {/* Transient Alert Toast */}
        {latestAlert && (
          <div
            onClick={() => navigate('/detections')}
            style={{
              cursor: 'pointer',
              fontSize: '0.75rem',
              fontWeight: 700,
              backgroundColor: 'var(--status-danger-bg)',
              color: 'var(--status-danger)',
              border: '1px solid var(--status-danger)',
              padding: '0.35rem 0.65rem',
              borderRadius: 'var(--radius-md)',
              display: 'flex',
              alignItems: 'center',
              gap: '0.35rem',
              maxWidth: '220px',
              overflow: 'hidden',
              textOverflow: 'ellipsis',
              whiteSpace: 'nowrap',
            }}
          >
            <Flame size={12} /> {latestAlert}
          </div>
        )}

        {/* UTC Clock */}
        <div
          style={{
            fontFamily: 'JetBrains Mono, monospace',
            fontSize: '0.8rem',
            color: 'var(--text-secondary)',
            backgroundColor: 'var(--bg-tertiary)',
            padding: '0.35rem 0.75rem',
            borderRadius: 'var(--radius-md)',
            border: '1px solid var(--border-color)',
          }}
        >
          {timeUtc}
        </div>

        {/* Theme Toggle Button */}
        <button
          onClick={toggleTheme}
          className="btn btn-secondary"
          style={{ padding: '0.45rem', borderRadius: 'var(--radius-md)', display: 'flex', alignItems: 'center', justifyContent: 'center' }}
          title={`Switch to ${theme === 'dark' ? 'Light' : 'Dark'} mode`}
        >
          {theme === 'dark' ? <Sun size={18} color="#ffb300" /> : <Moon size={18} color="#2563eb" />}
        </button>

        {/* User Info & Logout */}
        {user ? (
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
            <div style={{ textAlign: 'right' }}>
              <div style={{ fontSize: '0.8125rem', fontWeight: 700, color: 'var(--text-primary)' }}>
                {user.fullName || user.username}
              </div>
              <div style={{ fontSize: '0.7rem', color: 'var(--accent-cyan)', fontWeight: 600 }}>
                {user.role}
              </div>
            </div>
            <button
              onClick={handleLogout}
              className="btn btn-ghost"
              style={{ padding: '0.45rem', borderRadius: 'var(--radius-md)', color: 'var(--status-danger)' }}
              title="Logout"
            >
              <LogOut size={18} />
            </button>
          </div>
        ) : (
          <button onClick={() => navigate('/login')} className="btn btn-primary" style={{ fontSize: '0.8125rem' }}>
            Login
          </button>
        )}
      </div>
    </header>
  );
};
