package com.amux.zeroflaw.report.ai;

import com.amux.zeroflaw.model.FindingDetail;
import com.amux.zeroflaw.scan.RemediationProvider;
import com.amux.zeroflaw.security.RawFinding;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Primary;
import org.springframework.http.MediaType;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClientException;
import org.springframework.web.client.RestClient;

import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

@Component
@Primary
public class GeminiRemediationProvider implements RemediationProvider {
    private final RestClient restClient;
    private final ObjectMapper objectMapper;
    private final String apiKey;
    private final String model;
    private final int timeoutMs;

    public GeminiRemediationProvider(RestClient.Builder builder,
                                      ObjectMapper objectMapper,
                                      @Value("${zeroflaw.ai.gemini.api-key:}") String apiKey,
                                      @Value("${zeroflaw.ai.gemini.model:gemini-2.5-flash}") String model,
                                      @Value("${zeroflaw.ai.gemini.timeout-ms:12000}") int timeoutMs) {
        this.objectMapper = objectMapper;
        this.apiKey = apiKey;
        this.model = model;
        this.timeoutMs = timeoutMs;
        SimpleClientHttpRequestFactory requestFactory = new SimpleClientHttpRequestFactory();
        requestFactory.setConnectTimeout(Duration.ofMillis(timeoutMs));
        requestFactory.setReadTimeout(Duration.ofMillis(timeoutMs));
        this.restClient = builder
                .baseUrl("https://generativelanguage.googleapis.com")
                .requestFactory(requestFactory)
                .build();
    }

    @Override
    public List<FindingDetail> remediations(List<RawFinding> findings) {
        if (apiKey == null || apiKey.isBlank()) {
            return deterministicFallback(findings);
        }

        try {
            Map<String, Object> body = buildRequest(findings);
            String response = restClient.post()
                    .uri("/v1beta/models/{model}:generateContent?key={apiKey}",
                            model, apiKey)
                    .contentType(MediaType.APPLICATION_JSON)
                    .accept(MediaType.APPLICATION_JSON)
                    .body(body)
                    .retrieve()
                    .body(String.class);
            return parseResponse(response, findings);
        } catch (RestClientException | IllegalArgumentException exception) {
            return deterministicFallback(findings);
        }
    }

    @Override
    public String executiveSummary(List<RawFinding> findings) {
        return findings.isEmpty()
                ? "No SQL injection vulnerabilities were detected."
                : findings.size() + " deterministic SQL injection finding(s) require remediation.";
    }

    Map<String, Object> buildRequest(List<RawFinding> findings) {
        List<Map<String, Object>> isolatedFindings = findings.stream()
                .map(finding -> Map.<String, Object>of(
                        "language", finding.language().name(),
                        "line", finding.line(),
                        "sink", finding.sink(),
                        "vulnerableExpression", finding.vulnerableExpression()
                ))
                .toList();

        Map<String, Object> findingSchema = Map.of(
                "type", "OBJECT",
                "properties", Map.of(
                        "severity", Map.of("type", "STRING", "enum", List.of("HIGH", "CRITICAL")),
                        "whyItIsUnsafe", Map.of("type", "STRING"),
                        "exploitExample", Map.of("type", "STRING"),
                        "secureCodeFix", Map.of("type", "STRING")
                ),
                "required", List.of("severity", "whyItIsUnsafe", "exploitExample", "secureCodeFix")
        );

        Map<String, Object> responseSchema = Map.of(
                "type", "OBJECT",
                "properties", Map.of(
                        "executiveSummary", Map.of("type", "STRING"),
                        "findings", Map.of("type", "ARRAY", "items", findingSchema)
                ),
                "required", List.of("executiveSummary", "findings")
        );

        String prompt = """
                Explain and remediate only the following AST-confirmed SQL injection findings.
                Never decide whether any item is vulnerable. Return valid JSON only.
                Provide one finding object per input finding, in the same order.
                Use only parameterized or prepared-statement fixes.
                Findings:
                """ + isolatedFindings;

        Map<String, Object> generationConfig = new LinkedHashMap<>();
        generationConfig.put("temperature", 0.1);
        generationConfig.put("responseMimeType", "application/json");
        generationConfig.put("responseSchema", responseSchema);

        Map<String, Object> content = Map.of(
                "role", "user",
                "parts", List.of(Map.of("text", prompt))
        );

        return Map.of(
                "contents", List.of(content),
                "generationConfig", generationConfig
        );
    }

    List<FindingDetail> parseResponse(String response, List<RawFinding> findings) {
        try {
            JsonNode root = objectMapper.readTree(response);
            JsonNode text = root.path("candidates").path(0).path("content")
                    .path("parts").path(0).path("text");
            if (text.isMissingNode() || !text.isTextual()) {
                return deterministicFallback(findings);
            }

            JsonNode payload = objectMapper.readTree(text.asText());
            JsonNode aiFindings = payload.path("findings");
            if (!aiFindings.isArray() || aiFindings.isEmpty()) {
                return deterministicFallback(findings);
            }

            List<FindingDetail> details = new ArrayList<>();
            for (int i = 0; i < findings.size(); i++) {
                RawFinding finding = findings.get(i);
                JsonNode aiFinding = aiFindings.size() > i ? aiFindings.get(i) : null;
                if (aiFinding == null
                        || aiFinding.path("whyItIsUnsafe").isMissingNode()
                        || aiFinding.path("exploitExample").isMissingNode()
                        || aiFinding.path("secureCodeFix").isMissingNode()) {
                    details.addAll(deterministicFallback(List.of(finding)));
                    continue;
                }

                String severity = aiFinding.path("severity").asText("HIGH");
                if (!"HIGH".equals(severity) && !"CRITICAL".equals(severity)) {
                    severity = "HIGH";
                }
                details.add(new FindingDetail(
                        finding.line(),
                        finding.column(),
                        finding.sink(),
                        finding.ruleId(),
                        severity,
                        aiFinding.path("whyItIsUnsafe").asText(),
                        aiFinding.path("exploitExample").asText(),
                        aiFinding.path("secureCodeFix").asText()
                ));
            }
            return List.copyOf(details);
        } catch (Exception exception) {
            return deterministicFallback(findings);
        }
    }

    private List<FindingDetail> deterministicFallback(List<RawFinding> findings) {
        return findings.stream()
                .map(finding -> new FindingDetail(
                        finding.line(),
                        finding.column(),
                        finding.sink(),
                        finding.ruleId(),
                        "HIGH",
                        "The AST-verified SQL sink receives a dynamically constructed value. "
                                + "Attacker-controlled input can alter the query structure.",
                        "Example: ' OR 1=1 --",
                        deterministicParameterFix(finding)
                ))
                .toList();
    }

    private String deterministicParameterFix(RawFinding finding) {
        String sink = finding.sink().toLowerCase(Locale.ROOT);
        return switch (finding.language()) {
            case JAVA ->
                    "PreparedStatement ps = conn.prepareStatement(\"<SQL WITH ?>\");\n"
                            + "ps.setObject(1, untrustedValue);\n"
                            + "ResultSet rs = ps.executeQuery();";
            case CSHARP ->
                    "using var command = new SqlCommand(\"<SQL WITH @value>\", connection);\n"
                            + "command.Parameters.AddWithValue(\"@value\", untrustedValue);\n"
                            + "using var reader = command.ExecuteReader();";
            case PYTHON ->
                    "cursor.execute(\"<SQL WITH %s>\", (untrusted_value,))";
            case JAVASCRIPT, TYPESCRIPT ->
                    "const rows = await db.query(\"<SQL WITH $1>\", [untrustedValue]);";
            case PHP ->
                    "$stmt = $db->prepare(\"<SQL WITH ?>\");\n"
                            + "$stmt->execute([untrustedValue]);";
            case GO ->
                    "rows, err := db.Query(\"<SQL WITH $1>\", untrustedValue)";
            default ->
                    "Use a prepared statement with a placeholder and bind untrustedValue.";
        };
    }
}
