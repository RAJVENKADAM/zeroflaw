package com.amux.zeroflaw.report.pdf;

import com.amux.zeroflaw.model.FindingDetail;
import com.amux.zeroflaw.model.ScanRecord;
import com.amux.zeroflaw.model.VulnerabilityReport;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class PdfReportServiceTest {
    private final PdfReportService service = new PdfReportService();

    @Test
    void generatesValidNonEmptyPdfAndConsistentHash() {
        ScanRecord record = new ScanRecord(
                "scan-1", "developer-1", null, "SQLI_GUARD", "JAVA",
                ScanRecord.InputType.PASTE, ScanRecord.Status.VULNERABLE,
                1, 12, Instant.parse("2026-12-20T12:00:00Z"));
        VulnerabilityReport report = new VulnerabilityReport(
                "report-1", "scan-1", "SQL injection finding",
                List.of(new FindingDetail(
                        4, 9, "executequery", "SQLI-001", "HIGH",
                        "Dynamic SQL",
                        "' OR 1=1 --",
                        "PreparedStatement ps = conn.prepareStatement(\"SELECT * FROM users WHERE id=?\");")),
                "hash", Instant.now());

        byte[] pdf = service.generate("scan-1", record, report);
        String hash = service.verificationHash(
                "scan-1", "VULNERABLE", "JAVA", 1,
                record.createdAt().toString());
        String repeatedHash = service.verificationHash(
                "scan-1", "VULNERABLE", "JAVA", 1,
                record.createdAt().toString());

        assertThat(pdf).isNotEmpty();
        assertThat(new String(pdf, 0, Math.min(5, pdf.length), StandardCharsets.US_ASCII))
                .isEqualTo("%PDF-");
        assertThat(hash).hasSize(64);
        assertThat(repeatedHash).isEqualTo(hash);
    }
}
