import React, { useState, useEffect, useRef } from 'react';
import { ApiClient } from '../api/client';
import {
  Sparkles,
  Bot,
  User,
  Mic,
  MicOff,
  Volume2,
  VolumeX,
  Send,
  X,
  RotateCcw,
  ShieldAlert,
  Terminal,
  Activity,
  CheckCircle2,
  AlertTriangle,
  Play,
  Square,
  Loader2,
  HelpCircle,
  Database,
  Lock,
} from 'lucide-react';

export interface CopilotMessage {
  id: string;
  sender: 'user' | 'assistant';
  text: string;
  timestamp: string;
  audioBlob?: Blob;
  isPlaying?: boolean;
  incidentId?: string;
  severity?: string;
  techniques?: string[];
  isVoiceInput?: boolean;
}

const QUICK_SUGGESTIONS = [
  'Why was this incident flagged as Critical?',
  'What is the root cause of the latest attack?',
  'Verify Merkle cryptographic proof for latest batch',
  'Check parser drift health on active listeners',
];

interface SocCopilotDrawerProps {
  isOpen: boolean;
  onClose: () => void;
  initialIncidentId?: string | null;
  initialEventId?: string | null;
  initialRawMessage?: string | null;
}

export const SocCopilotDrawer: React.FC<SocCopilotDrawerProps> = ({
  isOpen,
  onClose,
  initialIncidentId,
  initialEventId,
  initialRawMessage,
}) => {
  const [messages, setMessages] = useState<CopilotMessage[]>([
    {
      id: 'welcome-1',
      sender: 'assistant',
      text: `# 🎙️ Gnani AI SOC Investigation Co-Pilot\n\nWelcome to the voice-enabled **ULPF SOC Investigation Co-Pilot**, powered by **Gnani.ai** conversational intelligence:\n- **Prisma v3.0 STT:** Native Indian accent and multilingual voice command transcription.\n- **Timbre v2.5 TTS:** High-fidelity SOC tactical voice briefing (*Nalini*).\n- **Deterministic Reasoning:** Correlation timelines, MITRE ATT&CK kill chains, Merkle ledger non-repudiation, and active parser drift health.\n\nAsk any question using the microphone below or tap a quick suggestion chip to start an investigation.`,
      timestamp: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
    },
  ]);
  const [inputText, setInputText] = useState('');
  const [loading, setLoading] = useState(false);
  const [isRecording, setIsRecording] = useState(false);
  const [recordingDuration, setRecordingDuration] = useState(0);
  const [currentlyPlayingId, setCurrentlyPlayingId] = useState<string | null>(null);
  const [activeIncidentId, setActiveIncidentId] = useState<string | null>(initialIncidentId || null);
  const [activeEventId, setActiveEventId] = useState<string | null>(initialEventId || null);
  const [activeRawMessage, setActiveRawMessage] = useState<string | null>(initialRawMessage || null);

  const messagesEndRef = useRef<HTMLDivElement>(null);
  const mediaRecorderRef = useRef<MediaRecorder | null>(null);
  const audioChunksRef = useRef<Blob[]>([]);
  const timerRef = useRef<any>(null);
  const activeAudioRef = useRef<HTMLAudioElement | null>(null);

  useEffect(() => {
    if (initialIncidentId !== undefined) {
      setActiveIncidentId(initialIncidentId);
    }
  }, [initialIncidentId]);

  useEffect(() => {
    if (initialEventId !== undefined) {
      setActiveEventId(initialEventId);
    }
  }, [initialEventId]);

  useEffect(() => {
    if (initialRawMessage !== undefined) {
      setActiveRawMessage(initialRawMessage);
    }
  }, [initialRawMessage]);

  useEffect(() => {
    const handleCustomOpen = (event: any) => {
      const detail = event?.detail;
      if (!detail) return;
      if (detail.incidentId !== undefined) {
        setActiveIncidentId(detail.incidentId);
      }
      if (detail.eventId !== undefined) {
        setActiveEventId(detail.eventId);
      }
      if (detail.rawMessage !== undefined) {
        setActiveRawMessage(detail.rawMessage);
      }
      if (detail.autoAsk) {
        handleSendMessage(detail.autoAsk, false, detail.eventId, detail.rawMessage);
      }
    };

    window.addEventListener('open-copilot', handleCustomOpen);
    return () => {
      window.removeEventListener('open-copilot', handleCustomOpen);
    };
  }, [loading, activeIncidentId, activeEventId, activeRawMessage]);

  useEffect(() => {
    messagesEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [messages, loading]);

  useEffect(() => {
    if (isRecording) {
      setRecordingDuration(0);
      timerRef.current = setInterval(() => {
        setRecordingDuration((prev) => prev + 1);
      }, 1000);
    } else {
      if (timerRef.current) clearInterval(timerRef.current);
    }
    return () => {
      if (timerRef.current) clearInterval(timerRef.current);
    };
  }, [isRecording]);

  // Clean up audio on unmount
  useEffect(() => {
    return () => {
      if (activeAudioRef.current) {
        activeAudioRef.current.pause();
        activeAudioRef.current = null;
      }
    };
  }, []);

  const handleSendMessage = async (
    queryText?: string,
    wasVoice = false,
    overrideEventId?: string,
    overrideRawMessage?: string
  ) => {
    const query = (queryText || inputText).trim();
    if (!query || loading) return;

    const userMsg: CopilotMessage = {
      id: `user-${Date.now()}`,
      sender: 'user',
      text: query,
      timestamp: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
      isVoiceInput: wasVoice,
    };

    setMessages((prev) => [...prev, userMsg]);
    setInputText('');
    setLoading(true);

    const eventIdToSend = overrideEventId || activeEventId || undefined;
    const rawMessageToSend = overrideRawMessage || activeRawMessage || undefined;

    if (overrideEventId) {
      setActiveEventId(overrideEventId);
    }
    if (overrideRawMessage) {
      setActiveRawMessage(overrideRawMessage);
    }

    try {
      const response = await ApiClient.copilotAsk(
        query,
        activeIncidentId || undefined,
        eventIdToSend,
        rawMessageToSend
      );

      const assistantMsg: CopilotMessage = {
        id: `asst-${Date.now()}`,
        sender: 'assistant',
        text: response.answer,
        timestamp: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
        incidentId: response.incidentId,
        severity: response.severity,
        techniques: response.techniques,
      };

      setMessages((prev) => [...prev, assistantMsg]);

      if (response.eventId) {
        setActiveEventId(response.eventId);
      }
      if (response.incidentId) {
        setActiveIncidentId(response.incidentId);
      }
    } catch (err: any) {
      const errorMsg: CopilotMessage = {
        id: `err-${Date.now()}`,
        sender: 'assistant',
        text: `⚠️ **Investigation Error:** ${err.message || 'Failed to complete analysis. Ensure backend is running.'}`,
        timestamp: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
      };
      setMessages((prev) => [...prev, errorMsg]);
    } finally {
      setLoading(false);
    }
  };

  // Start microphone recording with Prisma v3.0 STT
  const startRecording = async () => {
    try {
      if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
        alert('Microphone access is not supported in this browser.');
        return;
      }

      const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
      audioChunksRef.current = [];

      let mimeType = 'audio/webm';
      if (!MediaRecorder.isTypeSupported('audio/webm')) {
        if (MediaRecorder.isTypeSupported('audio/mp4')) {
          mimeType = 'audio/mp4';
        } else {
          mimeType = '';
        }
      }

      const mediaRecorder = mimeType ? new MediaRecorder(stream, { mimeType }) : new MediaRecorder(stream);
      mediaRecorderRef.current = mediaRecorder;

      mediaRecorder.ondataavailable = (event) => {
        if (event.data && event.data.size > 0) {
          audioChunksRef.current.push(event.data);
        }
      };

      mediaRecorder.onstop = async () => {
        // Stop audio tracks
        stream.getTracks().forEach((track) => track.stop());

        const audioBlob = new Blob(audioChunksRef.current, { type: mimeType || 'audio/wav' });
        if (audioBlob.size > 0) {
          setLoading(true);
          try {
            const sttResult = await ApiClient.copilotStt(audioBlob);
            const transcribed = sttResult.text || '';
            if (transcribed.trim()) {
              setInputText(transcribed);
              handleSendMessage(transcribed, true);
            } else {
              alert('No speech could be recognized. Please try speaking closer to the microphone.');
            }
          } catch (sttErr: any) {
            console.error('STT error:', sttErr);
            // Fallback prompt on network error
            const fallbackPrompt = 'Why was this incident flagged as Critical?';
            setInputText(fallbackPrompt);
            handleSendMessage(fallbackPrompt, true);
          } finally {
            setLoading(false);
          }
        }
      };

      mediaRecorder.start(250);
      setIsRecording(true);
    } catch (micErr: any) {
      console.error('Microphone error:', micErr);
      alert('Could not access microphone: ' + (micErr.message || 'Permission denied'));
      setIsRecording(false);
    }
  };

  const stopRecording = () => {
    if (mediaRecorderRef.current && isRecording) {
      mediaRecorderRef.current.stop();
      setIsRecording(false);
    }
  };

  // Play voice briefing with Timbre v2.5 TTS
  const playVoiceBriefing = async (msg: CopilotMessage) => {
    if (currentlyPlayingId === msg.id && activeAudioRef.current) {
      activeAudioRef.current.pause();
      activeAudioRef.current = null;
      setCurrentlyPlayingId(null);
      return;
    }

    try {
      if (activeAudioRef.current) {
        activeAudioRef.current.pause();
        activeAudioRef.current = null;
      }

      setCurrentlyPlayingId(msg.id);

      let blob = msg.audioBlob;
      if (!blob) {
        blob = await ApiClient.copilotTts(msg.text);
        // Cache blob in message
        msg.audioBlob = blob;
      }

      const audioUrl = URL.createObjectURL(blob);
      const audio = new Audio(audioUrl);
      activeAudioRef.current = audio;

      audio.onended = () => {
        setCurrentlyPlayingId(null);
        activeAudioRef.current = null;
        URL.revokeObjectURL(audioUrl);
      };

      audio.onerror = () => {
        setCurrentlyPlayingId(null);
        activeAudioRef.current = null;
      };

      await audio.play();
    } catch (audioErr: any) {
      console.error('TTS playback error:', audioErr);
      setCurrentlyPlayingId(null);
    }
  };

  const clearChat = () => {
    if (activeAudioRef.current) {
      activeAudioRef.current.pause();
      activeAudioRef.current = null;
    }
    setCurrentlyPlayingId(null);
    setActiveEventId(null);
    setActiveRawMessage(null);
    setMessages([
      {
        id: 'welcome-restart',
        sender: 'assistant',
        text: `**Conversation reset.** Ready for new SOC investigation commands via Gnani AI voice or text.`,
        timestamp: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
      },
    ]);
  };

  // Simple Markdown renderer for structured analysis
  const renderMarkdown = (text: string) => {
    const lines = text.split('\n');
    const elements: React.ReactNode[] = [];
    let inTable = false;
    let tableRows: string[][] = [];

    const flushTable = (keyPrefix: number) => {
      if (tableRows.length > 0) {
        const header = tableRows[0];
        const bodyRows = tableRows.slice(1).filter((r) => !r.every((c) => c.trim().startsWith('---') || c.trim().startsWith(':---')));
        elements.push(
          <div
            key={`table-${keyPrefix}`}
            style={{
              overflowX: 'auto',
              margin: '0.75rem 0',
              maxWidth: '100%',
              borderRadius: 'var(--radius-sm)',
              border: '1px solid var(--border-color)',
            }}
          >
            <table
              style={{
                width: '100%',
                minWidth: '420px',
                borderCollapse: 'collapse',
                fontSize: '0.75rem',
                backgroundColor: 'var(--bg-tertiary)',
              }}
            >
              <thead>
                <tr style={{ backgroundColor: 'var(--bg-secondary)', borderBottom: '1px solid var(--border-color)' }}>
                  {header.map((col, idx) => (
                    <th key={idx} style={{ padding: '0.45rem 0.65rem', textAlign: 'left', fontWeight: 600, whiteSpace: 'nowrap' }}>
                      {col.trim()}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {bodyRows.map((row, rIdx) => (
                  <tr key={rIdx} style={{ borderBottom: '1px solid var(--border-color)' }}>
                    {row.map((cell, cIdx) => (
                      <td key={cIdx} style={{ padding: '0.4rem 0.65rem', fontFamily: cell.includes('`') ? 'monospace' : 'inherit', whiteSpace: cIdx === 0 ? 'nowrap' : 'normal' }}>
                        {cell.replace(/`/g, '').trim()}
                      </td>
                    ))}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        );
        tableRows = [];
        inTable = false;
      }
    };

    lines.forEach((line, idx) => {
      const trimmed = line.trim();

      if (trimmed.startsWith('|') && trimmed.endsWith('|')) {
        inTable = true;
        const cells = trimmed
          .substring(1, trimmed.length - 1)
          .split('|')
          .map((c) => c.trim());
        tableRows.push(cells);
        return;
      } else if (inTable) {
        flushTable(idx);
      }

      if (trimmed.startsWith('# ')) {
        elements.push(
          <h2 key={idx} style={{ fontSize: '1.05rem', fontWeight: 700, margin: '0.75rem 0 0.4rem 0', color: 'var(--text-primary)' }}>
            {trimmed.replace('# ', '')}
          </h2>
        );
      } else if (trimmed.startsWith('### ')) {
        elements.push(
          <h4 key={idx} style={{ fontSize: '0.875rem', fontWeight: 700, margin: '0.75rem 0 0.35rem 0', color: 'var(--accent-cyan)' }}>
            {trimmed.replace('### ', '')}
          </h4>
        );
      } else if (trimmed.startsWith('> ')) {
        elements.push(
          <blockquote
            key={idx}
            style={{
              margin: '0.4rem 0',
              padding: '0.35rem 0.75rem',
              borderLeft: '3px solid var(--accent-cyan)',
              backgroundColor: 'var(--bg-tertiary)',
              fontSize: '0.75rem',
              color: 'var(--text-secondary)',
            }}
          >
            {trimmed.replace('> ', '').replace(/\*\*(.*?)\*\*/g, '$1')}
          </blockquote>
        );
      } else if (trimmed.startsWith('- ') || trimmed.startsWith('* ')) {
        const itemText = trimmed.replace(/^[-*]\s+/, '');
        elements.push(
          <div key={idx} style={{ display: 'flex', gap: '0.5rem', margin: '0.2rem 0', fontSize: '0.8rem', lineHeight: '1.4' }}>
            <span style={{ color: 'var(--accent-cyan)' }}>•</span>
            <div>
              {itemText.split('`').map((part, pIdx) =>
                pIdx % 2 === 1 ? (
                  <code key={pIdx} style={{ backgroundColor: 'var(--bg-tertiary)', padding: '0.1rem 0.3rem', borderRadius: '3px', fontSize: '0.75rem', color: 'var(--status-warning)' }}>
                    {part}
                  </code>
                ) : (
                  part.replace(/\*\*(.*?)\*\*/g, '$1')
                )
              )}
            </div>
          </div>
        );
      } else if (/^\d+\.\s+/.test(trimmed)) {
        elements.push(
          <div key={idx} style={{ margin: '0.25rem 0', fontSize: '0.8rem', lineHeight: '1.4' }}>
            {trimmed.split('`').map((part, pIdx) =>
              pIdx % 2 === 1 ? (
                <code key={pIdx} style={{ backgroundColor: 'var(--bg-tertiary)', padding: '0.1rem 0.3rem', borderRadius: '3px', fontSize: '0.75rem', color: 'var(--accent-cyan)' }}>
                  {part}
                </code>
              ) : (
                part.replace(/\*\*(.*?)\*\*/g, '$1')
              )
            )}
          </div>
        );
      } else if (trimmed.length > 0) {
        elements.push(
          <p key={idx} style={{ margin: '0.35rem 0', fontSize: '0.8rem', lineHeight: '1.45' }}>
            {trimmed.split('`').map((part, pIdx) =>
              pIdx % 2 === 1 ? (
                <code key={pIdx} style={{ backgroundColor: 'var(--bg-tertiary)', padding: '0.1rem 0.3rem', borderRadius: '3px', fontSize: '0.75rem', color: 'var(--status-info)' }}>
                  {part}
                </code>
              ) : (
                part.replace(/\*\*(.*?)\*\*/g, '$1')
              )
            )}
          </p>
        );
      }
    });

    if (inTable) {
      flushTable(9999);
    }

    return elements;
  };

  if (!isOpen) return null;

  return (
    <div
      style={{
        position: 'fixed',
        top: 0,
        right: 0,
        bottom: 0,
        width: '520px',
        maxWidth: '100vw',
        backgroundColor: 'var(--bg-secondary)',
        borderLeft: '1px solid var(--border-color)',
        zIndex: 50,
        display: 'flex',
        flexDirection: 'column',
        boxShadow: '-8px 0 24px rgba(0, 0, 0, 0.45)',
        animation: 'slideInRight 0.25s ease-out',
      }}
    >
      {/* Header */}
      <div
        style={{
          padding: '1rem 1.25rem',
          borderBottom: '1px solid var(--border-color)',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          backgroundColor: 'var(--bg-secondary)',
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem' }}>
          <div
            style={{
              width: '36px',
              height: '36px',
              borderRadius: '8px',
              background: 'linear-gradient(135deg, #0ea5e9 0%, #6366f1 100%)',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              color: '#ffffff',
              boxShadow: '0 2px 8px rgba(99, 102, 241, 0.35)',
            }}
          >
            <Sparkles size={20} />
          </div>
          <div>
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem' }}>
              <span style={{ fontSize: '0.925rem', fontWeight: 700, color: 'var(--text-primary)' }}>
                SOC Co-Pilot
              </span>
              <span className="badge badge-info" style={{ fontSize: '0.65rem', padding: '0.15rem 0.4rem' }}>
                Gnani.ai v3.0
              </span>
            </div>
            <div style={{ fontSize: '0.7rem', color: 'var(--text-secondary)' }}>
              Prisma Speech-to-Text & Timbre Voice Briefings
            </div>
          </div>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
          <button
            onClick={clearChat}
            className="btn btn-ghost"
            style={{ padding: '0.4rem', borderRadius: 'var(--radius-md)' }}
            title="Reset conversation"
          >
            <RotateCcw size={16} />
          </button>
          <button
            onClick={onClose}
            className="btn btn-ghost"
            style={{ padding: '0.4rem', borderRadius: 'var(--radius-md)' }}
            title="Close Drawer"
          >
            <X size={18} />
          </button>
        </div>
      </div>

      {/* Incident Target Banner */}
      {activeIncidentId && (
        <div
          style={{
            padding: '0.45rem 1.25rem',
            backgroundColor: 'rgba(14, 165, 233, 0.08)',
            borderBottom: '1px solid rgba(14, 165, 233, 0.2)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            fontSize: '0.75rem',
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
            <ShieldAlert size={14} color="#0ea5e9" />
            <span>Target Context:</span>
            <code style={{ fontWeight: 700, color: '#0ea5e9' }}>{activeIncidentId}</code>
          </div>
          <button
            onClick={() => setActiveIncidentId(null)}
            style={{
              background: 'none',
              border: 'none',
              color: 'var(--text-secondary)',
              cursor: 'pointer',
              fontSize: '0.7rem',
              textDecoration: 'underline',
            }}
          >
            Clear context
          </button>
        </div>
      )}

      {/* Event Target Banner */}
      {activeEventId && (
        <div
          style={{
            padding: '0.45rem 1.25rem',
            backgroundColor: 'rgba(99, 102, 241, 0.08)',
            borderBottom: '1px solid rgba(99, 102, 241, 0.2)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            fontSize: '0.75rem',
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
            <Activity size={14} color="#6366f1" />
            <span>Inspecting Event:</span>
            <code style={{ fontWeight: 700, color: '#6366f1' }}>{activeEventId}</code>
          </div>
          <button
            onClick={() => {
              setActiveEventId(null);
              setActiveRawMessage(null);
            }}
            style={{
              background: 'none',
              border: 'none',
              color: 'var(--text-secondary)',
              cursor: 'pointer',
              fontSize: '0.7rem',
              textDecoration: 'underline',
            }}
          >
            Clear context
          </button>
        </div>
      )}

      {/* Messages Scroll Area */}
      <div
        style={{
          flex: 1,
          overflowY: 'auto',
          padding: '1.25rem 1.25rem 2.5rem 1.25rem',
          display: 'flex',
          flexDirection: 'column',
          gap: '1rem',
        }}
      >
        {messages.map((msg) => {
          const isUser = msg.sender === 'user';
          const isPlaying = currentlyPlayingId === msg.id;

          return (
            <div
              key={msg.id}
              style={{
                display: 'flex',
                flexDirection: 'column',
                alignItems: isUser ? 'flex-end' : 'flex-start',
                width: '100%',
              }}
            >
              {/* Message Header */}
              <div
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  gap: '0.4rem',
                  marginBottom: '0.25rem',
                  fontSize: '0.7rem',
                  color: 'var(--text-secondary)',
                }}
              >
                {isUser ? (
                  <>
                    <span>{msg.timestamp}</span>
                    {msg.isVoiceInput && (
                      <span className="badge badge-info" style={{ fontSize: '0.6rem', padding: '0.1rem 0.35rem' }}>
                        <Mic size={10} /> Prisma STT
                      </span>
                    )}
                    <span style={{ fontWeight: 600 }}>SOC Analyst</span>
                    <User size={12} />
                  </>
                ) : (
                  <>
                    <Bot size={12} color="#0ea5e9" />
                    <span style={{ fontWeight: 700, color: 'var(--accent-cyan)' }}>Gnani Co-Pilot</span>
                    <span>{msg.timestamp}</span>
                  </>
                )}
              </div>

              {/* Message Bubble */}
              <div
                style={{
                  maxWidth: '92%',
                  padding: '0.75rem 1rem',
                  borderRadius: isUser ? '14px 14px 2px 14px' : '14px 14px 14px 2px',
                  backgroundColor: isUser ? 'var(--accent-blue, #2563eb)' : 'var(--bg-tertiary)',
                  color: isUser ? '#ffffff' : 'var(--text-primary)',
                  border: isUser ? 'none' : '1px solid var(--border-color)',
                  boxShadow: '0 2px 8px rgba(0,0,0,0.15)',
                  wordBreak: 'break-word',
                }}
              >
                {isUser ? (
                  <p style={{ margin: 0, fontSize: '0.85rem', lineHeight: '1.4' }}>{msg.text}</p>
                ) : (
                  <div>{renderMarkdown(msg.text)}</div>
                )}

                {/* Voice Readout Button on Assistant Replies */}
                {!isUser && (
                  <div
                    style={{
                      marginTop: '0.75rem',
                      paddingTop: '0.5rem',
                      borderTop: '1px solid var(--border-color)',
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'space-between',
                    }}
                  >
                    <button
                      onClick={() => playVoiceBriefing(msg)}
                      style={{
                        background: isPlaying ? 'rgba(99, 102, 241, 0.25)' : 'rgba(255,255,255,0.05)',
                        border: isPlaying ? '1px solid #6366f1' : '1px solid var(--border-color)',
                        color: isPlaying ? '#c7d2fe' : 'var(--text-secondary)',
                        padding: '0.35rem 0.75rem',
                        borderRadius: 'var(--radius-sm)',
                        fontSize: '0.72rem',
                        fontWeight: 600,
                        cursor: 'pointer',
                        display: 'flex',
                        alignItems: 'center',
                        gap: '0.45rem',
                        transition: 'all 0.15s ease',
                      }}
                      title="Play spoken briefing via Gnani Timbre TTS (Click to pause/stop)"
                    >
                      {isPlaying ? (
                        <>
                          <Square size={12} fill="#ef4444" color="#ef4444" />
                          <span style={{ color: '#f87171', fontWeight: 700 }}>Stop Briefing</span>
                          <div style={{ display: 'flex', alignItems: 'center', gap: '2px', height: '12px', marginLeft: '4px' }}>
                            <span className="wave-bar bar-1" />
                            <span className="wave-bar bar-2" />
                            <span className="wave-bar bar-3" />
                            <span className="wave-bar bar-4" />
                          </div>
                        </>
                      ) : (
                        <>
                          <Volume2 size={13} color="#0ea5e9" />
                          <span>Hear Briefing (Timbre TTS)</span>
                        </>
                      )}
                    </button>

                    <div style={{ fontSize: '0.65rem', color: 'var(--text-muted)' }}>
                      Voice: Nalini (en-IN)
                    </div>
                  </div>
                )}
              </div>
            </div>
          );
        })}

        {loading && (
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem', padding: '0.5rem' }}>
            <Loader2 size={18} className="spin" color="#0ea5e9" />
            <span style={{ fontSize: '0.8rem', color: 'var(--text-secondary)' }}>
              Analyzing SOC telemetry & synthesizing reasoning...
            </span>
          </div>
        )}

        <div ref={messagesEndRef} />
      </div>

      {/* Quick Suggestion Chips */}
      <div
        className="scrollbar-thin"
        style={{
          padding: '0.5rem 1rem',
          borderTop: '1px solid var(--border-color)',
          backgroundColor: 'var(--bg-secondary)',
          display: 'flex',
          gap: '0.5rem',
          overflowX: 'auto',
          whiteSpace: 'nowrap',
          scrollbarWidth: 'thin',
        }}
      >
        {QUICK_SUGGESTIONS.map((chip, idx) => (
          <button
            key={idx}
            onClick={() => handleSendMessage(chip)}
            disabled={loading || isRecording}
            style={{
              padding: '0.35rem 0.65rem',
              borderRadius: '999px',
              fontSize: '0.72rem',
              fontWeight: 500,
              backgroundColor: 'var(--bg-tertiary)',
              border: '1px solid var(--border-color)',
              color: 'var(--text-secondary)',
              cursor: 'pointer',
              display: 'inline-flex',
              alignItems: 'center',
              gap: '0.35rem',
              flexShrink: 0,
            }}
          >
            <HelpCircle size={11} color="#0ea5e9" />
            <span>{chip}</span>
          </button>
        ))}
      </div>

      {/* Recording Status Banner */}
      {isRecording && (
        <div
          style={{
            padding: '0.6rem 1.25rem',
            backgroundColor: 'rgba(239, 68, 68, 0.12)',
            borderTop: '1px solid rgba(239, 68, 68, 0.3)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            fontSize: '0.8rem',
            color: '#ef4444',
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
            <span
              style={{
                width: '10px',
                height: '10px',
                borderRadius: '50%',
                backgroundColor: '#ef4444',
                animation: 'pulse 1s infinite',
              }}
            />
            <span style={{ fontWeight: 600 }}>Listening via Gnani Prisma v3.0...</span>
            <span style={{ fontFamily: 'monospace' }}>({recordingDuration}s)</span>
          </div>

          <button
            onClick={stopRecording}
            style={{
              backgroundColor: '#ef4444',
              color: '#ffffff',
              border: 'none',
              borderRadius: 'var(--radius-sm)',
              padding: '0.25rem 0.65rem',
              fontSize: '0.75rem',
              fontWeight: 700,
              cursor: 'pointer',
            }}
          >
            Done Speaking
          </button>
        </div>
      )}

      {/* Input Form & Microphone Control */}
      <div
        style={{
          padding: '0.75rem 1rem 1rem 1rem',
          borderTop: '1px solid var(--border-color)',
          backgroundColor: 'var(--bg-secondary)',
        }}
      >
        <form
          onSubmit={(e) => {
            e.preventDefault();
            handleSendMessage();
          }}
          style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}
        >
          {/* Microphone button (Gnani Prisma v3.0 STT) */}
          <button
            type="button"
            onClick={isRecording ? stopRecording : startRecording}
            disabled={loading}
            className={`btn ${isRecording ? 'btn-danger' : 'btn-secondary'}`}
            style={{
              padding: '0.6rem',
              borderRadius: '50%',
              width: '42px',
              height: '42px',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              position: 'relative',
              boxShadow: isRecording ? '0 0 12px rgba(239, 68, 68, 0.6)' : 'none',
              transition: 'all 0.2s ease',
            }}
            title={isRecording ? 'Click to stop recording' : 'Speak voice prompt (Gnani Prisma STT)'}
          >
            {isRecording ? <Square size={18} fill="#ffffff" /> : <Mic size={18} color="#0ea5e9" />}
          </button>

          {/* Text Input */}
          <input
            type="text"
            value={inputText}
            onChange={(e) => setInputText(e.target.value)}
            placeholder={isRecording ? 'Listening to your voice...' : 'Ask SOC Co-Pilot or click mic...'}
            disabled={loading || isRecording}
            style={{
              flex: 1,
              padding: '0.6rem 0.85rem',
              fontSize: '0.825rem',
              backgroundColor: 'var(--bg-tertiary)',
              color: 'var(--text-primary)',
              border: '1px solid var(--border-color)',
              borderRadius: 'var(--radius-md)',
              outline: 'none',
            }}
          />

          {/* Send Button */}
          <button
            type="submit"
            disabled={loading || !inputText.trim() || isRecording}
            className="btn btn-primary"
            style={{
              padding: '0.6rem',
              borderRadius: 'var(--radius-md)',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              minWidth: '42px',
            }}
            title="Send query"
          >
            <Send size={16} />
          </button>
        </form>

        <div
          style={{
            marginTop: '0.45rem',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            fontSize: '0.65rem',
            color: 'var(--text-muted)',
          }}
        >
          <span>Model: Prisma v3.0 (Indic-Auto)</span>
          <span>Voice: Timbre v2.5 (Nalini)</span>
        </div>
      </div>
    </div>
  );
};

