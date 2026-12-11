package com.ulpf.controller;

import com.ulpf.copilot.GnaniAiService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;

import java.util.Map;

@RestController
@RequestMapping("/api/v1/copilot")
@RequiredArgsConstructor
@Slf4j
@CrossOrigin(origins = "*")
public class CopilotApiController {

    private final GnaniAiService gnaniAiService;

    /**
     * Speech-to-Text: Accepts audio blob and proxies to Gnani Prisma v3.0.
     */
    @PostMapping(value = "/stt", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    public ResponseEntity<Map<String, Object>> transcribeVoice(
            @RequestParam(value = "audio_file", required = false) MultipartFile audioFile,
            @RequestParam(value = "file", required = false) MultipartFile file) {
        
        MultipartFile effectiveFile = audioFile != null ? audioFile : file;
        if (effectiveFile == null) {
            return ResponseEntity.badRequest().body(Map.of("error", "No audio file provided in request"));
        }

        Map<String, Object> result = gnaniAiService.transcribeAudio(effectiveFile);
        return ResponseEntity.ok(result);
    }

    /**
     * Text-to-Speech: Converts text briefing to voice audio stream using Gnani Timbre v2.5.
     */
    @PostMapping(value = "/tts", produces = "audio/wav")
    public ResponseEntity<byte[]> synthesizeBriefing(@RequestBody(required = false) Map<String, Object> request,
                                                    @RequestParam(value = "text", required = false) String queryText) {
        String textToSynthesize = queryText;
        if (request != null && request.containsKey("text")) {
            textToSynthesize = String.valueOf(request.get("text"));
        }

        if (textToSynthesize == null || textToSynthesize.isBlank()) {
            textToSynthesize = "SOC Investigation briefing: All log streams operating within normal parameters.";
        }

        byte[] audioBytes = gnaniAiService.synthesizeSpeech(textToSynthesize);

        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_TYPE, "audio/wav")
                .header(HttpHeaders.CONTENT_DISPOSITION, "inline; filename=\"briefing.wav\"")
                .header(HttpHeaders.CACHE_CONTROL, "no-cache")
                .body(audioBytes);
    }

    /**
     * Investigation Reasoning: Deep deterministic SOC root-cause analysis.
     */
    @PostMapping("/ask")
    public ResponseEntity<Map<String, Object>> askCopilot(@RequestBody(required = false) Map<String, Object> request) {
        String query = request != null && request.containsKey("query") && request.get("query") != null ? String.valueOf(request.get("query")) : "";
        String incidentId = request != null && request.containsKey("incidentId") && request.get("incidentId") != null ? String.valueOf(request.get("incidentId")) : null;
        String eventId = request != null && request.containsKey("eventId") && request.get("eventId") != null ? String.valueOf(request.get("eventId")) : null;
        String rawMessage = request != null && request.containsKey("rawMessage") && request.get("rawMessage") != null ? String.valueOf(request.get("rawMessage")) : null;

        Map<String, Object> analysis = gnaniAiService.analyzeSocQuery(query, incidentId, eventId, rawMessage);
        return ResponseEntity.ok(analysis);
    }
}

