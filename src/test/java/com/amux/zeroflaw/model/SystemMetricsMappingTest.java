package com.amux.zeroflaw.model;

import java.time.Instant;
import java.util.Date;

import static org.assertj.core.api.Assertions.assertThat;
import org.bson.Document;
import org.junit.jupiter.api.Test;
import org.springframework.data.convert.Jsr310Converters;
import org.springframework.data.mongodb.core.convert.MappingMongoConverter;
import org.springframework.data.mongodb.core.convert.MongoCustomConversions;
import org.springframework.data.mongodb.core.convert.NoOpDbRefResolver;
import org.springframework.data.mongodb.core.mapping.MongoMappingContext;

/**
 * Verifies that a partial GLOBAL_STATS document (as created by an older upsert)
 * maps cleanly onto {@link SystemMetrics} through the real Spring Data MongoDB
 * converter, without throwing MappingException or falling back to 1970-01-01.
 */
class SystemMetricsMappingTest {

    private static MappingMongoConverter converter() {
        MongoCustomConversions conversions = new MongoCustomConversions(
                new java.util.ArrayList<>(Jsr310Converters.getConvertersToRegister()));
        MongoMappingContext context = new MongoMappingContext();
        context.setSimpleTypeHolder(conversions.getSimpleTypeHolder());
        context.afterPropertiesSet();
        MappingMongoConverter converter
                = new MappingMongoConverter(NoOpDbRefResolver.INSTANCE, context);
        converter.setCustomConversions(conversions);
        converter.afterPropertiesSet();
        return converter;
    }

    @Test
    void partialDocumentWithMissingPrimitiveFieldsMapsWithoutMappingException() {
        // Mirrors a document produced by e.g. an `$inc: { totalScans: 1 }` upsert:
        // most numeric fields and latestReleaseTag are simply absent.
        Document partial = new Document("_id", SystemMetrics.GLOBAL_ID)
                .append("totalScans", 7L);

        SystemMetrics metrics = converter().read(SystemMetrics.class, partial);

        assertThat(metrics.id()).isEqualTo(SystemMetrics.GLOBAL_ID);
        assertThat(metrics.totalScans()).isEqualTo(7L);
        assertThat(metrics.cleanScans()).isZero();
        assertThat(metrics.totalVulnerabilitiesCaught()).isZero();
        assertThat(metrics.totalFilesScanned()).isZero();
        assertThat(metrics.totalScanDurationMs()).isZero();
        assertThat(metrics.totalReportsGenerated()).isZero();
        assertThat(metrics.totalCertificatesIssued()).isZero();
        assertThat(metrics.npmDownloads()).isZero();
        assertThat(metrics.githubWindowsDownloads()).isZero();
        assertThat(metrics.githubMacDownloads()).isZero();
        assertThat(metrics.githubLinuxDownloads()).isZero();
        assertThat(metrics.githubStars()).isZero();
        assertThat(metrics.latestReleaseTag()).isEmpty();
        assertThat(metrics.lastUpdated()).isEqualTo(Instant.EPOCH);
    }

    @Test
    void partialDocumentWithExplicitNullFieldsMapsSafely() {
        Document partial = new Document("_id", SystemMetrics.GLOBAL_ID)
                .append("totalScans", 3L)
                .append("cleanScans", null)
                .append("npmDownloads", null)
                .append("latestReleaseTag", null)
                .append("lastUpdated", null);

        SystemMetrics metrics = converter().read(SystemMetrics.class, partial);

        assertThat(metrics.totalScans()).isEqualTo(3L);
        assertThat(metrics.cleanScans()).isZero();
        assertThat(metrics.npmDownloads()).isZero();
        assertThat(metrics.latestReleaseTag()).isEmpty();
        assertThat(metrics.lastUpdated()).isEqualTo(Instant.EPOCH);
    }

    @Test
    void fullyPopulatedDocumentPreservesValuesAndTimestamp() {
        Instant now = Instant.parse("2025-01-01T00:00:00Z");
        Document full = new Document("_id", SystemMetrics.GLOBAL_ID)
                .append("totalScans", 4L)
                .append("cleanScans", 3L)
                .append("totalVulnerabilitiesCaught", 2L)
                .append("totalFilesScanned", 20L)
                .append("totalScanDurationMs", 8_000L)
                .append("totalReportsGenerated", 5L)
                .append("totalCertificatesIssued", 6L)
                .append("npmDownloads", 100L)
                .append("githubWindowsDownloads", 10L)
                .append("githubMacDownloads", 20L)
                .append("githubLinuxDownloads", 30L)
                .append("githubStars", 40L)
                .append("latestReleaseTag", "v1.0.18")
                .append("lastUpdated", Date.from(now));

        SystemMetrics metrics = converter().read(SystemMetrics.class, full);

        assertThat(metrics.totalScans()).isEqualTo(4L);
        assertThat(metrics.cleanScans()).isEqualTo(3L);
        assertThat(metrics.totalVulnerabilitiesCaught()).isEqualTo(2L);
        assertThat(metrics.totalFilesScanned()).isEqualTo(20L);
        assertThat(metrics.totalScanDurationMs()).isEqualTo(8_000L);
        assertThat(metrics.totalReportsGenerated()).isEqualTo(5L);
        assertThat(metrics.totalCertificatesIssued()).isEqualTo(6L);
        assertThat(metrics.npmDownloads()).isEqualTo(100L);
        assertThat(metrics.githubWindowsDownloads()).isEqualTo(10L);
        assertThat(metrics.githubMacDownloads()).isEqualTo(20L);
        assertThat(metrics.githubLinuxDownloads()).isEqualTo(30L);
        assertThat(metrics.githubStars()).isEqualTo(40L);
        assertThat(metrics.latestReleaseTag()).isEqualTo("v1.0.18");
        assertThat(metrics.lastUpdated()).isEqualTo(now);
    }
}
