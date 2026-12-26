package com.amux.zeroflaw.api;

import com.amux.zeroflaw.model.SystemMetrics;
import com.amux.zeroflaw.service.MetricsService;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.CrossOrigin;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;

@RestController
@RequestMapping("/api/v1")
@CrossOrigin(origins = "*")
public class PublicStatsController {
    private final MetricsService metricsService;

    public PublicStatsController(MetricsService metricsService) {
        this.metricsService = metricsService;
    }

    /**
     * Lightweight liveness probe for Render / UptimeRobot. Never touches MongoDB so a cold
     * or unavailable database cannot take the health check down.
     */
    @GetMapping("/health")
    public ResponseEntity<Map<String, String>> health() {
        return ResponseEntity.ok(Map.of("status", "OK"));
    }

    @GetMapping("/public/stats")
    public ResponseEntity<Map<String, Object>> stats() {
        SystemMetrics metrics = metricsService.getMetrics();
        long totalDownloads = metrics.npmDownloads()
                + metrics.githubWindowsDownloads()
                + metrics.githubMacDownloads()
                + metrics.githubLinuxDownloads();
        double averageScanSeconds = metrics.totalScans() == 0
                ? 0
                : metrics.totalScanDurationMs() / (double) metrics.totalScans() / 1000.0;
        double cleanPassRate = metrics.totalScans() == 0
                ? 0
                : metrics.cleanScans() * 100.0 / metrics.totalScans();

        Map<String, Object> response = new LinkedHashMap<>();
        response.put("totalScans", metrics.totalScans());
        response.put("cleanScans", metrics.cleanScans());
        response.put("totalVulnerabilitiesCaught", metrics.totalVulnerabilitiesCaught());
        response.put("totalFilesScanned", metrics.totalFilesScanned());
        response.put("totalScanDurationMs", metrics.totalScanDurationMs());
        response.put("totalReportsGenerated", metrics.totalReportsGenerated());
        response.put("totalCertificatesIssued", metrics.totalCertificatesIssued());
        response.put("npmDownloads", metrics.npmDownloads());
        response.put("githubWindowsDownloads", metrics.githubWindowsDownloads());
        response.put("githubMacDownloads", metrics.githubMacDownloads());
        response.put("githubLinuxDownloads", metrics.githubLinuxDownloads());
        response.put("githubStars", metrics.githubStars());
        response.put("latestReleaseTag", metrics.latestReleaseTag());
        response.put("lastUpdated", metrics.lastUpdated());
        response.put("totalDownloads", totalDownloads);
        response.put("avgScanSeconds", averageScanSeconds);
        response.put("cleanPassRate", cleanPassRate);
        response.put("codeRetainedBytes", 0);
        response.put("npmDownloadsPeriod", "last-year");
        return ResponseEntity.ok(response);
    }

    @PostMapping("/public/telemetry")
    public ResponseEntity<Void> telemetry(@RequestBody(required = false) TelemetryRequest request) {
        if (request == null || request.event() == null) {
            return ResponseEntity.badRequest().build();
        }
        String event = request.event().toUpperCase(Locale.ROOT);
        if (!event.equals("SCAN") && !event.equals("REPORT") && !event.equals("CERTIFICATE")) {
            return ResponseEntity.badRequest().build();
        }
        if (event.equals("SCAN") && request.files() != null) {
            metricsService.recordScan(request.files(),
                    request.findings() != null ? request.findings() : 0L,
                    request.durationMs() != null ? request.durationMs() : 0L);
        } else {
            metricsService.incrementStat(event);
        }
        return ResponseEntity.noContent().build();
    }

    /**
     * Anonymous, aggregate-only telemetry. Source code, file paths and repo names
     * are never accepted here; any extra fields from the CLI body are ignored.
     */
    public record TelemetryRequest(String event, Long files, Long findings, Long durationMs) {
        public TelemetryRequest(String event) {
            this(event, null, null, null);
        }
    }
}
