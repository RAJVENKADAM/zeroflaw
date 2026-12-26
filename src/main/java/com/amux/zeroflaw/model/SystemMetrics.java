package com.amux.zeroflaw.model;

import org.springframework.data.annotation.Id;
import org.springframework.data.mongodb.core.mapping.Document;

import java.time.Instant;

@Document("system_metrics")
public record SystemMetrics(
        @Id String id,
        long totalScans,
        long cleanScans,
        long totalVulnerabilitiesCaught,
        long totalFilesScanned,
        long totalScanDurationMs,
        long totalReportsGenerated,
        long totalCertificatesIssued,
        long npmDownloads,
        long githubWindowsDownloads,
        long githubMacDownloads,
        long githubLinuxDownloads,
        long githubStars,
        String latestReleaseTag,
        Instant lastUpdated
) {
    public static final String GLOBAL_ID = "GLOBAL_STATS";

    public static SystemMetrics empty() {
        return new SystemMetrics(GLOBAL_ID, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, "", Instant.EPOCH);
    }
}
