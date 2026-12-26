package com.amux.zeroflaw.api;

import com.amux.zeroflaw.model.ScanRecord;
import com.amux.zeroflaw.model.VulnerabilityReport;
import com.amux.zeroflaw.report.pdf.PdfReportService;
import com.amux.zeroflaw.scan.ScanResponse;
import com.amux.zeroflaw.scan.ScanService;
import com.amux.zeroflaw.service.MetricsService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import java.time.Instant;
import java.util.List;

import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;

class ScanControllerTest {
    private MockMvc mvc;
    private ScanService scanService;
    private PdfReportService pdfReportService;
    private MetricsService metricsService;

    @BeforeEach
    void setUp() {
        scanService = mock(ScanService.class);
        pdfReportService = mock(PdfReportService.class);
        metricsService = mock(MetricsService.class);
        mvc = MockMvcBuilders.standaloneSetup(
                        new ScanController(scanService, pdfReportService, metricsService))
                .setControllerAdvice(new GlobalExceptionHandler())
                .build();
    }

    @Test
    void validateJsonReturnsGuestRedactedResponse() throws Exception {
        when(scanService.validateCode(anyString(), anyString(), any(), any(), any(), anyString()))
                .thenReturn(new ScanResponse("scan-1", "VULNERABLE", 1, false, List.of()));

        mvc.perform(post("/api/v1/scans/validate")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"sourceCode":"String sql = \\\"SELECT * FROM users WHERE id = \\\" + id;","language":"java","inputType":"PASTE"}
                                """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.scanId").value("scan-1"))
                .andExpect(jsonPath("$.status").value("VULNERABLE"))
                .andExpect(jsonPath("$.reportUnlocked").value(false))
                .andExpect(jsonPath("$.findings").isEmpty());

        verify(metricsService).recordScan(eq(1L), eq(1L), anyLong());
    }

    @Test
    void unlockEndpointRequiresUserHeaderAndReturnsReport() throws Exception {
        when(scanService.unlockReport(eq("scan-1"), any(), eq("developer-1")))
                .thenReturn(new VulnerabilityReport(
                        "report-1", "scan-1", "1 finding requires remediation",
                        List.of(), "hash", Instant.now()));

        mvc.perform(post("/api/v1/scans/scan-1/unlock-report")
                        .header("X-User-Id", "developer-1")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"sourceCode":"statement.executeQuery(sql);","language":"java","fileName":null}
                                """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.scanId").value("scan-1"));
    }

    @Test
    void reportEndpointFetchesOwnedReport() throws Exception {
        when(scanService.getReport("scan-1", "developer-1"))
                .thenReturn(new VulnerabilityReport(
                        "report-1", "scan-1", "Audit summary",
                        List.of(), "hash", Instant.now()));

        mvc.perform(get("/api/v1/scans/scan-1/report")
                        .header("X-User-Id", "developer-1"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.executiveSummary").value("Audit summary"));
    }

    @Test
    void vulnerablePdfRequiresPaymentWhenUserIsMissing() throws Exception {
        when(scanService.getScanRecord("scan-1")).thenReturn(new ScanRecord(
                "scan-1", "developer-1", null, "SQLI_GUARD", "JAVA",
                ScanRecord.InputType.PASTE, ScanRecord.Status.VULNERABLE,
                1, 10, Instant.now()));

        mvc.perform(get("/api/v1/scans/scan-1/pdf"))
                .andExpect(status().isPaymentRequired());
    }

    @Test
    void safePdfReturnsApplicationPdfAttachment() throws Exception {
        ScanRecord record = new ScanRecord(
                "scan-1", null, "guest-hash", "SQLI_GUARD", "JAVA",
                ScanRecord.InputType.PASTE, ScanRecord.Status.SAFE,
                0, 10, Instant.now());
        when(scanService.getScanRecord("scan-1")).thenReturn(record);
        when(pdfReportService.generate("scan-1", record, null))
                .thenReturn("%PDF-1.7\ntest".getBytes(java.nio.charset.StandardCharsets.UTF_8));

        mvc.perform(get("/api/v1/scans/scan-1/pdf"))
                .andExpect(status().isOk())
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PDF))
                .andExpect(header().string("Content-Disposition",
                        "attachment; filename=\"ZeroFlaw-Audit-scan-1.pdf\""));
        verify(metricsService).incrementStat("REPORT");
    }

    @Test
    void unlockedVulnerablePdfReturnsApplicationPdf() throws Exception {
        ScanRecord record = new ScanRecord(
                "scan-1", "developer-1", null, "SQLI_GUARD", "JAVA",
                ScanRecord.InputType.PASTE, ScanRecord.Status.VULNERABLE,
                1, 10, Instant.now());
        VulnerabilityReport report = new VulnerabilityReport(
                "report-1", "scan-1", "Audit summary",
                List.of(), "hash", Instant.now());
        when(scanService.getScanRecord("scan-1")).thenReturn(record);
        when(scanService.getReport("scan-1", "developer-1")).thenReturn(report);
        when(pdfReportService.generate("scan-1", record, report))
                .thenReturn("%PDF-1.7\ntest".getBytes(java.nio.charset.StandardCharsets.UTF_8));

        mvc.perform(get("/api/v1/scans/scan-1/pdf")
                        .header("X-User-Id", "developer-1"))
                .andExpect(status().isOk())
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PDF));
    }
}