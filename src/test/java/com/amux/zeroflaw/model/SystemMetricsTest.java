package com.amux.zeroflaw.model;

import org.junit.jupiter.api.Test;

import java.time.Instant;

import static org.assertj.core.api.Assertions.assertThat;

class SystemMetricsTest {

    @Test
    void legacyDocumentMissingNullFieldsFallsBackToSafeDefaults() {
        // Mirrors Spring Data MongoDB mapping an older document that lacks newer fields:
        // the canonical constructor receives null for every absent value.
        SystemMetrics metrics = new SystemMetrics(
                null, 0L, 0L, 0L, 0L, 0L, 0L, 0L, 0L, 0L, 0L, 0L, 0L,
                null, null);

        assertThat(metrics.id()).isEqualTo(SystemMetrics.GLOBAL_ID);
        assertThat(metrics.latestReleaseTag()).isEmpty();
        assertThat(metrics.lastUpdated()).isEqualTo(Instant.EPOCH);
        assertThat(metrics.totalScans()).isZero();
        assertThat(metrics.cleanScans()).isZero();
        assertThat(metrics.totalScanDurationMs()).isZero();
        assertThat(metrics.totalCertificatesIssued()).isZero();
        assertThat(metrics.githubLinuxDownloads()).isZero();
    }

    @Test
    void populatedDocumentIsPreserved() {
        Instant now = Instant.parse("2025-01-01T00:00:00Z");
        SystemMetrics metrics = new SystemMetrics(
                SystemMetrics.GLOBAL_ID, 4, 3, 2, 20, 8_000,
                5, 6, 100, 10, 20, 30, 40, "v1.0.18", now);

        assertThat(metrics.id()).isEqualTo(SystemMetrics.GLOBAL_ID);
        assertThat(metrics.latestReleaseTag()).isEqualTo("v1.0.18");
        assertThat(metrics.lastUpdated()).isEqualTo(now);
        assertThat(metrics.totalScans()).isEqualTo(4);
        assertThat(metrics.cleanScans()).isEqualTo(3);
        assertThat(metrics.totalVulnerabilitiesCaught()).isEqualTo(2);
        assertThat(metrics.totalFilesScanned()).isEqualTo(20);
        assertThat(metrics.totalScanDurationMs()).isEqualTo(8_000);
        assertThat(metrics.totalReportsGenerated()).isEqualTo(5);
        assertThat(metrics.totalCertificatesIssued()).isEqualTo(6);
        assertThat(metrics.npmDownloads()).isEqualTo(100);
        assertThat(metrics.githubWindowsDownloads()).isEqualTo(10);
        assertThat(metrics.githubMacDownloads()).isEqualTo(20);
        assertThat(metrics.githubLinuxDownloads()).isEqualTo(30);
        assertThat(metrics.githubStars()).isEqualTo(40);
    }
}
