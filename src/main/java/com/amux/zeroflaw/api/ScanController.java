package com.amux.zeroflaw.api;

import com.amux.zeroflaw.model.ScanRecord;
import com.amux.zeroflaw.model.VulnerabilityReport;
import com.amux.zeroflaw.scan.ScanResponse;
import com.amux.zeroflaw.scan.ScanService;
import com.amux.zeroflaw.scan.UnlockRequest;
import com.amux.zeroflaw.scan.ValidateRequest;
import com.amux.zeroflaw.scan.RepoScanRequest;
import com.amux.zeroflaw.scan.RepoScanResponse;
import com.amux.zeroflaw.service.MetricsService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;
import com.amux.zeroflaw.report.pdf.PdfReportService;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.beans.factory.annotation.Autowired;

import java.nio.charset.StandardCharsets;

@RestController
@RequestMapping("/api/v1/scans")
public class ScanController {
    private final ScanService scanService;
    private final PdfReportService pdfReportService;
    private final MetricsService metricsService;

    public ScanController(ScanService scanService,
                          PdfReportService pdfReportService) {
        this(scanService, pdfReportService, null);
    }

    @Autowired
    public ScanController(ScanService scanService, PdfReportService pdfReportService,
                          MetricsService metricsService) {
        this.scanService = scanService;
        this.pdfReportService = pdfReportService;
        this.metricsService = metricsService;
    }

    @PostMapping(value = "/validate", consumes = MediaType.APPLICATION_JSON_VALUE)
    @CrossOrigin(origins = "*")
    public ScanResponse validate(@Valid @RequestBody ValidateRequest request,
                                 @RequestHeader(value = "X-User-Id", required = false) String userId,
                                 HttpServletRequest servletRequest) {
        long startedAt = System.nanoTime();
        ScanResponse response = scanService.validateCode(
                request.sourceCode(),
                request.language(),
                request.fileName(),
                request.inputType() == null ? ScanRecord.InputType.PASTE : request.inputType(),
                resolveUserId(userId),
                servletRequest.getRemoteAddr()
        );
        if (metricsService != null) {
            long files = "UNSUPPORTED_LANGUAGE".equals(response.status()) ? 0 : 1;
            metricsService.recordScan(files, response.vulnerabilityCount(),
                    (System.nanoTime() - startedAt) / 1_000_000);
        }
        return response;
    }

    @PostMapping(value = "/validate", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    public ScanResponse validateFile(@RequestParam("file") MultipartFile file,
                                     @RequestParam(value = "language", required = false) String language,
                                     @RequestHeader(value = "X-User-Id", required = false) String userId,
                                     HttpServletRequest servletRequest) throws Exception {
        if (file.getSize() > ScanService.MAX_BYTES) {
            throw new IllegalArgumentException("Source payload exceeds the 5 MB limit");
        }

        long startedAt = System.nanoTime();
        ScanResponse response = scanService.validateCode(
                new String(file.getBytes(), StandardCharsets.UTF_8),
                language,
                file.getOriginalFilename(),
                ScanRecord.InputType.FILE,
                resolveUserId(userId),
                servletRequest.getRemoteAddr()
        );
        if (metricsService != null) {
            long files = "UNSUPPORTED_LANGUAGE".equals(response.status()) ? 0 : 1;
            metricsService.recordScan(files, response.vulnerabilityCount(),
                    (System.nanoTime() - startedAt) / 1_000_000);
        }
        return response;
    }

    @PostMapping("/validate-repo")
    public RepoScanResponse validateRepository(@Valid @RequestBody RepoScanRequest request,
                                                @RequestHeader(value = "X-User-Id", required = false) String userId,
                                                HttpServletRequest servletRequest) {
        RepoScanResponse response = scanService.validateRepository(request, resolveUserId(userId),
                servletRequest.getRemoteAddr());
        if (metricsService != null) {
            long findings = response.findings().size() + response.findingPreviews().size();
            metricsService.recordScan(response.filesScanned(), findings, response.scanDurationMs());
        }
        return response;
    }

    @PostMapping("/{scanId}/unlock-repo-report")
    public VulnerabilityReport unlockRepository(@PathVariable String scanId,
                                                 @RequestHeader(value = "X-User-Id", required = false) String userId) {
        return scanService.unlockRepositoryReport(scanId, resolveUserId(userId));
    }

    @PostMapping("/{scanId}/unlock-report")
    public VulnerabilityReport unlock(@PathVariable String scanId,
                                      @Valid @RequestBody UnlockRequest request,
                                      @RequestHeader(value = "X-User-Id", required = false) String userId) {
        return scanService.unlockReport(scanId, request, resolveUserId(userId));
    }

    @GetMapping("/{scanId}/report")
    public VulnerabilityReport report(@PathVariable String scanId,
                                      @RequestHeader(value = "X-User-Id", required = false) String userId) {
        return scanService.getReport(scanId, resolveUserId(userId));
    }

    @GetMapping(value = "/{scanId}/pdf", produces = MediaType.APPLICATION_PDF_VALUE)
    public ResponseEntity<byte[]> pdf(@PathVariable String scanId,
                                      @RequestHeader(value = "X-User-Id", required = false) String userId) {
        ScanRecord record = scanService.getScanRecord(scanId);
        VulnerabilityReport report = null;
        String resolvedUserId = resolveUserId(userId);

        if (record.status() == ScanRecord.Status.VULNERABLE) {
            if (resolvedUserId == null || resolvedUserId.isBlank()) {
                throw new GlobalExceptionHandler.PaymentRequiredException();
            }
            report = scanService.getReport(scanId, resolvedUserId);
            if (report == null) {
                throw new GlobalExceptionHandler.PaymentRequiredException();
            }
        }

        byte[] pdf = pdfReportService.generate(scanId, record, report);
        if (metricsService != null) {
            metricsService.incrementStat("REPORT");
        }
        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_PDF);
        headers.set(HttpHeaders.CONTENT_DISPOSITION,
                "attachment; filename=\"ZeroFlaw-Audit-" + scanId + ".pdf\"");
        headers.setContentLength(pdf.length);
        return new ResponseEntity<>(pdf, headers, 200);
    }

    private String resolveUserId(String headerUserId) {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        if (authentication != null
                && authentication.isAuthenticated()
                && authentication.getPrincipal() instanceof String principal
                && !"anonymousUser".equals(principal)) {
            return principal;
        }
        return headerUserId;
    }
}
