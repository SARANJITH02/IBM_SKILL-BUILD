import React, { useState, useEffect } from 'react';
import { Outlet } from 'react-router-dom';
import { Sidebar } from './Sidebar';
import { TopBar } from './TopBar';
import { SocCopilotDrawer } from './SocCopilotDrawer';

export const Layout: React.FC = () => {
  const [copilotOpen, setCopilotOpen] = useState(false);
  const [targetIncidentId, setTargetIncidentId] = useState<string | null>(null);
  const [targetEventId, setTargetEventId] = useState<string | null>(null);
  const [targetRawMessage, setTargetRawMessage] = useState<string | null>(null);

  useEffect(() => {
    const handleOpenCopilot = (event: any) => {
      if (event?.detail?.incidentId !== undefined) {
        setTargetIncidentId(event.detail.incidentId);
      }
      if (event?.detail?.eventId !== undefined) {
        setTargetEventId(event.detail.eventId);
      }
      if (event?.detail?.rawMessage !== undefined) {
        setTargetRawMessage(event.detail.rawMessage);
      }
      setCopilotOpen(true);
    };

    window.addEventListener('open-copilot', handleOpenCopilot);
    return () => {
      window.removeEventListener('open-copilot', handleOpenCopilot);
    };
  }, []);

  const handleOpenCopilotDirect = (incidentId?: string) => {
    if (incidentId) {
      setTargetIncidentId(incidentId);
    }
    setCopilotOpen(true);
  };

  return (
    <div style={{ display: 'flex', minHeight: '100vh', backgroundColor: 'var(--bg-primary)' }}>
      <Sidebar />
      <div style={{ flex: 1, display: 'flex', flexDirection: 'column', minWidth: 0 }}>
        <TopBar onOpenCopilot={handleOpenCopilotDirect} />
        <main style={{ flex: 1, padding: '1.75rem', overflowY: 'auto' }}>
          <Outlet />
        </main>
      </div>
      <SocCopilotDrawer
        isOpen={copilotOpen}
        onClose={() => setCopilotOpen(false)}
        initialIncidentId={targetIncidentId}
        initialEventId={targetEventId}
        initialRawMessage={targetRawMessage}
      />
    </div>
  );
};
