package com.amux.zeroflaw.report.ai;

import com.amux.zeroflaw.model.FindingDetail;
import com.amux.zeroflaw.security.RawFinding;
import com.amux.zeroflaw.security.SupportedLanguage;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.web.client.RestClient;

import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.requestTo;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withSuccess;

class GeminiRemediationProviderTest {
    @Test
    void missingApiKeyUsesDeterministicFallback() {
        RestClient.Builder builder = RestClient.builder();
        GeminiRemediationProvider provider = new GeminiRemediationProvider(
                builder, new ObjectMapper(), "", "gemini-2.5-flash", 12000);

        List<FindingDetail> details = provider.remediations(List.of(
                new RawFinding("SQLI_GUARD", SupportedLanguage.JAVA, 4, 9,
                        "executequery", "stmt.executeQuery(sql)", "SQLI-001")));

        assertThat(details).hasSize(1);
        assertThat(details.getFirst().secureCodeFix()).contains("PreparedStatement");
        assertThat(details.getFirst().severity()).isEqualTo("HIGH");
    }

    @Test
    void parsesStrictGeminiJsonResponse() throws Exception {
        ObjectMapper objectMapper = new ObjectMapper();
        GeminiRemediationProvider provider = new GeminiRemediationProvider(
                RestClient.builder(), objectMapper, "test-key", "gemini-2.5-flash", 12000);

        String nestedJson = objectMapper.writeValueAsString(Map.of(
                "executiveSummary", "Test summary",
                "findings", List.of(Map.of(
                        "severity", "CRITICAL",
                        "whyItIsUnsafe", "Dynamic SQL taint",
                        "exploitExample", "x OR 1 equals 1",
                        "secureCodeFix", "Use PreparedStatement with a placeholder"
                ))
        ));
        String geminiResponse = objectMapper.writeValueAsString(Map.of(
                "candidates", List.of(Map.of(
                        "content", Map.of(
                                "parts", List.of(Map.of("text", nestedJson))
                        )
                ))
        ));

        List<FindingDetail> details = provider.parseResponse(geminiResponse, List.of(
                new RawFinding("SQLI_GUARD", SupportedLanguage.JAVA, 4, 9,
                        "executequery", "stmt.executeQuery(sql)", "SQLI-001")));

        assertThat(details).hasSize(1);
        assertThat(details.getFirst().severity()).isEqualTo("CRITICAL");
        assertThat(details.getFirst().whyItIsUnsafe()).contains("Dynamic SQL taint");
        assertThat(details.getFirst().secureCodeFix()).contains("PreparedStatement");
    }
}
