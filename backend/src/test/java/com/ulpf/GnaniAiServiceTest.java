package com.ulpf;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.ulpf.controller.CopilotApiController;
import com.ulpf.copilot.GnaniAiService;
import com.ulpf.domain.CorrelatedIncident;
import com.ulpf.domain.MerkleBatch;
import com.ulpf.domain.NormalizedEvent;
import com.ulpf.domain.RawEvent;
import com.ulpf.repository.CorrelatedIncidentRepository;
import com.ulpf.repository.DriftAlertRepository;
import com.ulpf.repository.MerkleBatchRepository;
import com.ulpf.repository.NormalizedEventRepository;
import com.ulpf.repository.RawEventRepository;
import com.ulpf.repository.SigmaMatchRepository;
import com.ulpf.rules.SigmaRuleEvaluator;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.http.ResponseEntity;

import java.time.Instant;
import java.util.*;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
public class GnaniAiServiceTest {

    @Mock
    private CorrelatedIncidentRepository correlatedIncidentRepository;

    @Mock
    private SigmaMatchRepository sigmaMatchRepository;

    @Mock
    private MerkleBatchRepository merkleBatchRepository;

    @Mock
    private DriftAlertRepository driftAlertRepository;

    @Mock
    private SigmaRuleEvaluator sigmaRuleEvaluator;

    @Mock
    private NormalizedEventRepository normalizedEventRepository;

    @Mock
    private RawEventRepository rawEventRepository;

    private GnaniAiService gnaniAiService;
    private CopilotApiController controller;

    @BeforeEach
    void setUp() {
        ObjectMapper objectMapper = new ObjectMapper();
        gnaniAiService = new GnaniAiService(
                correlatedIncidentRepository,
                sigmaMatchRepository,
                merkleBatchRepository,
                driftAlertRepository,
                sigmaRuleEvaluator,
                normalizedEventRepository,
                rawEventRepository,
                objectMapper
        );
        controller = new CopilotApiController(gnaniAiService);
    }

    @Test
    void testSynthesizeSpeechReturnsValidWav() {
        byte[] audio = gnaniAiService.synthesizeSpeech("Critical alert detected on entity 192.168.10.99");
        assertNotNull(audio);
        assertTrue(audio.length > 44, "Audio must be longer than WAV 44-byte header");

        // Verify standard RIFF/WAVE header
        assertEquals('R', (char) audio[0]);
        assertEquals('I', (char) audio[1]);
        assertEquals('F', (char) audio[2]);
        assertEquals('F', (char) audio[3]);
        assertEquals('W', (char) audio[8]);
        assertEquals('A', (char) audio[9]);
        assertEquals('V', (char) audio[10]);
        assertEquals('E', (char) audio[11]);
    }

    @Test
    void testAnalyzeSocQueryWithIncidentContext() {
        CorrelatedIncident incident = CorrelatedIncident.builder()
                .incidentKey("INC-TEST-001")
                .correlationKey("10.0.0.50")
                .keyType("IP")
                .rootEventId("RAW-ROOT-001")
                .severity("CRITICAL")
                .status("OPEN")
                .eventCount(12)
                .distinctTacticCount(3)
                .tacticChain("[\"Discovery\", \"Credential Access\"]")
                .narrativeText("Sequential port scan followed by credential stuffing.")
                .firstSeenAt(Instant.now().minusSeconds(600))
                .lastSeenAt(Instant.now())
                .build();

        when(correlatedIncidentRepository.findByIncidentKey("INC-TEST-001")).thenReturn(Optional.of(incident));
        when(sigmaMatchRepository.findTop50ByOrderByMatchedAtDesc()).thenReturn(Collections.emptyList());
        when(merkleBatchRepository.findFirstByOrderByCreatedAtDesc()).thenReturn(Optional.of(
                MerkleBatch.builder()
                        .id("BATCH-101")
                        .merkleRoot("abcdef1234567890")
                        .eventCount(100)
                        .createdAt(Instant.now())
                        .periodStart(Instant.now().minusSeconds(3600))
                        .periodEnd(Instant.now())
                        .build()
        ));
        when(merkleBatchRepository.sumAllBatchedEvents()).thenReturn(500L);

        Map<String, Object> analysis = gnaniAiService.analyzeSocQuery("Why is INC-TEST-001 critical?", "INC-TEST-001");

        assertNotNull(analysis);
        assertEquals("INC-TEST-001", analysis.get("incidentId"));
        assertEquals("CRITICAL", analysis.get("severity"));
        assertEquals("10.0.0.50", analysis.get("entity"));

        String answer = (String) analysis.get("answer");
        assertTrue(answer.contains("INC-TEST-001"));
        assertTrue(answer.contains("10.0.0.50"));
        assertTrue(answer.contains("RAW-ROOT-001"));
        assertTrue(answer.contains("BATCH-101"));
        assertTrue(answer.contains("Gnani.ai"));
    }

    @Test
    void testAnalyzeSocQueryParserDriftIntent() {
        when(driftAlertRepository.findByStatusOrderByDetectedAtDesc("ACTIVE")).thenReturn(Collections.emptyList());
        when(driftAlertRepository.findByStatusOrderByDetectedAtDesc("OPEN")).thenReturn(Collections.emptyList());

        Map<String, Object> result = gnaniAiService.analyzeSocQuery("Check parser drift health on active listeners", null);

        assertNotNull(result);
        String answer = (String) result.get("answer");
        assertTrue(answer.contains("Parser Ecosystem & Drift Diagnostics"));
        assertTrue(answer.contains("Syslog Netty Listener"));
        assertTrue(answer.contains("1514"));
        assertFalse(answer.contains("Executive Incident Summary"));
    }

    @Test
    void testAnalyzeSocQueryMerkleLedgerIntent() {
        when(merkleBatchRepository.findFirstByOrderByCreatedAtDesc()).thenReturn(Optional.of(
                MerkleBatch.builder()
                        .id("BATCH-LEDGER-99")
                        .merkleRoot("123456abcdef")
                        .eventCount(42)
                        .periodStart(Instant.now().minusSeconds(120))
                        .periodEnd(Instant.now())
                        .build()
        ));
        when(merkleBatchRepository.sumAllBatchedEvents()).thenReturn(150L);

        Map<String, Object> result = gnaniAiService.analyzeSocQuery("Verify Merkle cryptographic proof for latest batch", null);

        assertNotNull(result);
        String answer = (String) result.get("answer");
        assertTrue(answer.contains("Merkle Cryptographic Non-Repudiation Audit"));
        assertTrue(answer.contains("BATCH-LEDGER-99"));
        assertTrue(answer.contains("123456abcdef"));
        assertFalse(answer.contains("Executive Incident Summary"));
    }

    @Test
    void testAnalyzeSocQuerySingleEventDoubtIntent() {
        NormalizedEvent mockEvent = NormalizedEvent.builder()
                .eventId("ULPF-TEST-EVT-1")
                .rawEventId("RAW-TEST-001")
                .sourceIp("192.168.10.99")
                .sourcePort(49214)
                .destinationIp("10.0.0.15")
                .destinationPort(22)
                .protocol("TCP")
                .action("DROP")
                .severity("HIGH")
                .format("SYSLOG")
                .parserName("syslog_rfc_parser")
                .rawHashSha256("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
                .build();

        when(normalizedEventRepository.findByEventId("ULPF-TEST-EVT-1")).thenReturn(Optional.of(mockEvent));

        Map<String, Object> result = gnaniAiService.analyzeSocQuery(
                "Can you explain this event ULPF-TEST-EVT-1? What does code %ASA-4-106023 mean?",
                null,
                "ULPF-TEST-EVT-1",
                "%ASA-4-106023: Deny tcp src outside:192.168.10.99/49214 dst inside:10.0.0.15/22 by access-group 'outside_in'"
        );

        assertNotNull(result);
        assertEquals("ULPF-TEST-EVT-1", result.get("eventId"));
        String answer = (String) result.get("answer");
        assertTrue(answer.contains("ULPF-TEST-EVT-1"));
        assertTrue(answer.contains("Cisco ASA Message Code `%ASA-4-106023`"));
        assertTrue(answer.contains("192.168.10.99:49214"));
        assertTrue(answer.contains("10.0.0.15:22"));
    }

    @Test
    void testAnalyzeSocQueryTargetedIptablesQuestion() {
        NormalizedEvent mockEvent = NormalizedEvent.builder()
                .eventId("ULPF-TEST-EVT-2")
                .rawEventId("RAW-TEST-002")
                .sourceIp("192.168.10.99")
                .sourcePort(49214)
                .destinationIp("10.0.0.15")
                .destinationPort(22)
                .protocol("TCP")
                .action("BLOCKED")
                .severity("HIGH")
                .format("SYSLOG")
                .parserName("syslog_rfc_parser")
                .build();

        when(normalizedEventRepository.findByEventId("ULPF-TEST-EVT-2")).thenReturn(Optional.of(mockEvent));

        Map<String, Object> result = gnaniAiService.analyzeSocQuery(
                "How do I block 192.168.10.99 in iptables?",
                null,
                "ULPF-TEST-EVT-2",
                null
        );

        assertNotNull(result);
        assertEquals("ULPF-TEST-EVT-2", result.get("eventId"));
        String answer = (String) result.get("answer");
        assertTrue(answer.contains("iptables -A INPUT -s 192.168.10.99 -j DROP"));
        assertTrue(answer.contains("Key Telemetry Facts"));
        assertTrue(answer.contains("192.168.10.99:49214"));
        assertFalse(answer.contains("Event Telemetry & Ingestion Metadata"), "Targeted doubt must NOT dump full 5-section report");
    }

    @Test
    void testTranscribeEmptyAudioReturnsError() {
        Map<String, Object> result = gnaniAiService.transcribeAudio(null);
        assertEquals("error", result.get("status"));
    }

    @Test
    void testControllerTtsEndpoint() {
        Map<String, Object> req = Map.of("text", "Voice test");
        ResponseEntity<byte[]> response = controller.synthesizeBriefing(req, null);

        assertEquals(200, response.getStatusCode().value());
        assertEquals("audio/wav", response.getHeaders().getContentType().toString());
        assertNotNull(response.getBody());
    }

    @Test
    void testControllerAskEndpoint() {
        when(correlatedIncidentRepository.findTop10ByOrderByLastSeenAtDesc()).thenReturn(Collections.emptyList());
        when(sigmaMatchRepository.findTop50ByOrderByMatchedAtDesc()).thenReturn(Collections.emptyList());
        when(merkleBatchRepository.findFirstByOrderByCreatedAtDesc()).thenReturn(Optional.empty());

        Map<String, Object> req = Map.of("query", "Latest attack summary");
        ResponseEntity<Map<String, Object>> response = controller.askCopilot(req);

        assertEquals(200, response.getStatusCode().value());
        assertNotNull(response.getBody());
        assertTrue(response.getBody().containsKey("answer"));
    }
}
