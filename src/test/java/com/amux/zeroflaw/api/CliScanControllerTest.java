package com.amux.zeroflaw.api;

import com.amux.zeroflaw.model.ScanRecord;
import com.amux.zeroflaw.model.ScanRecordRepository;
import com.amux.zeroflaw.report.pdf.PdfReportService;
import com.amux.zeroflaw.service.MetricsService;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.validation.beanvalidation.LocalValidatorFactoryBean;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class CliScanControllerTest {
    private MockMvc mvc;
    private ScanRecordRepository scans;
    private MetricsService metricsService;
    private ObjectMapper json;

    @BeforeEach
    void setUp() {
        scans = mock(ScanRecordRepository.class);
        metricsService = mock(MetricsService.class);
        json = new ObjectMapper().findAndRegisterModules();
        LocalValidatorFactoryBean validator = new LocalValidatorFactoryBean();
        validator.afterPropertiesSet();
        mvc = MockMvcBuilders.standaloneSetup(
                        new CliScanController(scans, mock(PdfReportService.class), metricsService))
                .setControllerAdvice(new GlobalExceptionHandler())
                .setValidator(validator)
                .build();
    }

    @Test
    void syncPersistsOnlyWhitelistedMetadataAndDropsUnknownSourceFields() throws Exception {
        when(scans.save(any(ScanRecord.class))).thenAnswer(invocation -> invocation.getArgument(0));
        String payload = """
                {
                  "repoName":"acme/shop",
                  "branch":"main",
                  "commitHash":"0123456789012345678901234567890123456789",
                  "scannedFilesCount":12,
                  "scanDurationMs":1200,
                  "securityScore":85,
                  "sourceCode":"NEVER_STORE_THIS",
                  "findings":[{
                    "filePath":"src/UserController.java",
                    "lineNumber":42,
                    "language":"JAVA",
                    "severity":"HIGH",
                    "ruleId":"SQLI-001",
                    "remediationSummary":"Use parameterized SQL with bound values.",
                    "snippet":"NEVER_STORE_THIS_EITHER"
                  }]
                }
                """;
        TestingAuthenticationToken authentication = new TestingAuthenticationToken(
                "developer-1", null, "ROLE_DEVELOPER");

        mvc.perform(post("/api/cli/scans").principal(authentication)
                        .contentType(MediaType.APPLICATION_JSON).content(payload))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.scanId").isNotEmpty());

        org.mockito.ArgumentCaptor<ScanRecord> captor =
                org.mockito.ArgumentCaptor.forClass(ScanRecord.class);
        org.mockito.Mockito.verify(scans).save(captor.capture());
        ScanRecord stored = captor.getValue();
        assertThat(stored.userId()).isEqualTo("developer-1");
        assertThat(stored.repoFullName()).isEqualTo("acme/shop");
        assertThat(stored.cliFindings()).hasSize(1);
        String persistedJson = json.writeValueAsString(stored);
        assertThat(persistedJson).doesNotContain("NEVER_STORE_THIS", "snippet", "sourceCode");
        verify(metricsService).recordScan(12, 1, 1200);
    }

    @Test
    void rejectsAbsoluteAndTraversalFindingPaths() throws Exception {
        String payload = """
                {
                  "repoName":"acme/shop",
                  "branch":"main",
                  "commitHash":"",
                  "scannedFilesCount":1,
                  "securityScore":50,
                  "findings":[{
                    "filePath":"../secrets.txt",
                    "lineNumber":2,
                    "language":"JAVA",
                    "severity":"HIGH",
                    "ruleId":"SQLI-001",
                    "remediationSummary":"Use parameterized SQL with bound values."
                  }]
                }
                """;

        mvc.perform(post("/api/cli/scans")
                        .principal(new TestingAuthenticationToken(
                                "developer-1", null, "ROLE_DEVELOPER"))
                        .contentType(MediaType.APPLICATION_JSON).content(payload))
                .andExpect(status().isBadRequest());
    }
}
