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

    /**
     * Compact constructor: documents written by older releases may omit newer fields,
     * so Spring Data MongoDB passes {@code null} for primitive parameters. Normalize every
     * missing value to a safe zero-default instead of throwing
     * {@code IllegalArgumentException: Parameter ... must not be null}.
     */
    public SystemMetrics {
        id = (id == null || id.isBlank()) ? GLOBAL_ID : id;
        latestReleaseTag = latestReleaseTag == null ? "" : latestReleaseTag;
        lastUpdated = lastUpdated == null ? Instant.EPOCH : lastUpdated;
    }

    public static SystemMetrics empty() {
        return new SystemMetrics(GLOBAL_ID, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, "", Instant.EPOCH);
    }
}
