package com.amux.zeroflaw.api;

import com.amux.zeroflaw.model.CliFindingMetadata;
import com.amux.zeroflaw.model.FindingDetail;
import com.amux.zeroflaw.model.ScanRecord;
import com.amux.zeroflaw.model.ScanRecordRepository;
import com.amux.zeroflaw.model.VulnerabilityReport;
import com.amux.zeroflaw.report.pdf.PdfReportService;
import com.amux.zeroflaw.service.MetricsService;
import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

@RestController
@RequestMapping("/api/cli")
public class CliScanController {
    private static final String REMEDIATION_SUMMARY =
            "Use parameterized SQL with bound values.";
    private final ScanRecordRepository scans;
    private final PdfReportService pdfReports;
    private final MetricsService metricsService;

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record FindingPayload(
            @NotBlank @Size(max = 512) String filePath,
            @Min(1) @Max(10_000_000) int lineNumber,
            @Pattern(regexp = "JAVA|PYTHON|JAVASCRIPT|TYPESCRIPT|PHP|CSHARP|GO") String language,
            @Pattern(regexp = "CRITICAL|HIGH|MEDIUM|LOW") String severity,
            @NotBlank @Pattern(regexp = "SQLI-[A-Z0-9-]{1,30}") String ruleId,
            @NotBlank @Pattern(regexp = "Use parameterized SQL with bound values\\.")
            String remediationSummary
    ) {}

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record CliScanRequest(
            @NotBlank @Pattern(regexp = "[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}")
            String repoName,
            @NotBlank @Size(max = 255) @Pattern(regexp = "[A-Za-z0-9._/-]+")
            String branch,
            @NotNull @Pattern(regexp = "(|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})")
            String commitHash,
            @Min(0) @Max(100_000) int scannedFilesCount,
            @Min(0) @Max(86_400_000) long scanDurationMs,
            @Min(0) @Max(100) int securityScore,
            @NotNull @Size(max = 1000) List<@Valid FindingPayload> findings
    ) {}

    public CliScanController(ScanRecordRepository scans, PdfReportService pdfReports) {
        this(scans, pdfReports, null);
    }

    @Autowired
    public CliScanController(ScanRecordRepository scans, PdfReportService pdfReports,
                             MetricsService metricsService) {
        this.scans = scans;
        this.pdfReports = pdfReports;
        this.metricsService = metricsService;
    }

    @PostMapping("/scans")
    public ScanAccepted sync(@Valid @RequestBody CliScanRequest request,
                             Authentication authentication) {
        String userId = authenticatedUserId(authentication);
        for (FindingPayload finding : request.findings()) validateFindingPath(finding.filePath());
        List<CliFindingMetadata> findings = request.findings().stream()
                .map(finding -> new CliFindingMetadata(finding.filePath(), finding.lineNumber(),
                        finding.language(), finding.severity(), finding.ruleId(),
                        REMEDIATION_SUMMARY))
                .toList();
        List<String> vulnerableFiles = findings.stream().map(CliFindingMetadata::filePath)
                .distinct().toList();
        String scanId = UUID.randomUUID().toString();
        ScanRecord record = new ScanRecord(scanId, userId, null, "SQLI_GUARD", "MULTI",
                ScanRecord.InputType.REPOSITORY,
                findings.isEmpty() ? ScanRecord.Status.SAFE : ScanRecord.Status.VULNERABLE,
                findings.size(), 0, Instant.now(), request.repoName(), request.branch(), null,
                request.scannedFilesCount(), vulnerableFiles, request.commitHash(),
                request.securityScore(), findings);
        scans.save(record);
        if (metricsService != null) {
            metricsService.recordScan(request.scannedFilesCount(), findings.size(),
                    request.scanDurationMs());
        }
        return new ScanAccepted(scanId, record.createdAt());
    }

    @GetMapping("/scans/{scanId}/report.pdf")
    public ResponseEntity<byte[]> reportPdf(@PathVariable String scanId,
                                             Authentication authentication) {
        String userId = authenticatedUserId(authentication);
        ScanRecord record = scans.findById(scanId)
                .filter(scan -> userId.equals(scan.userId())
                        && scan.inputType() == ScanRecord.InputType.REPOSITORY
                        && scan.commitHash() != null)
                .orElseThrow(() -> new IllegalArgumentException("CLI scan report not found"));
        List<FindingDetail> details = record.cliFindings().stream().map(finding ->
                new FindingDetail(finding.lineNumber(), 1, "SQL execution sink",
                        finding.ruleId(), finding.severity(), finding.remediationSummary(),
                        "Source snippets are not synchronized to ZeroFlaw.",
                        finding.remediationSummary(), finding.filePath())).toList();
        VulnerabilityReport report = new VulnerabilityReport(
                UUID.randomUUID().toString(), scanId,
                "CLI metadata-only audit for " + record.repoFullName() + " at " + record.repoBranch(),
                details, "metadata-only", record.createdAt(), record.repoFullName(), record.filesScanned());
        byte[] pdf = pdfReports.generateCli(scanId, record, report);
        if (metricsService != null) {
            metricsService.incrementStat("REPORT");
        }
        return ResponseEntity.ok().contentType(MediaType.APPLICATION_PDF)
                .header(HttpHeaders.CONTENT_DISPOSITION,
                        "attachment; filename=\"ZeroFlaw-CLI-Audit-" + scanId + ".pdf\"")
                .body(pdf);
    }

    private static String authenticatedUserId(Authentication authentication) {
        if (authentication == null || !authentication.isAuthenticated()
                || !(authentication.getPrincipal() instanceof String principal)
                || "anonymousUser".equals(principal)) {
            throw new SecurityException("CLI authentication required");
        }
        return principal;
    }

    private static void validateFindingPath(String path) {
        if (path.startsWith("/") || path.startsWith("\\") || path.contains("\\")
                || path.matches("^[A-Za-z]:.*")) {
            throw new IllegalArgumentException("Finding paths must be repository-relative");
        }
        for (String segment : path.split("/", -1)) {
            if (segment.isBlank() || ".".equals(segment) || "..".equals(segment)) {
                throw new IllegalArgumentException("Finding path contains an invalid segment");
            }
        }
    }

    public record ScanAccepted(String scanId, Instant createdAt) {}
}
