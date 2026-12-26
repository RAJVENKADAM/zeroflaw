package com.amux.zeroflaw.service;

import com.amux.zeroflaw.model.SystemMetrics;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.bson.Document;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.data.mongodb.core.MongoTemplate;
import org.springframework.data.mongodb.core.query.Query;
import org.springframework.data.mongodb.core.query.Update;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.when;

class MetricsServiceTest {
    private final MongoTemplate mongoTemplate = mock(MongoTemplate.class);
    private final MetricsService metricsService = new MetricsService(mongoTemplate, new ObjectMapper());

    @Test
    void recordScanUsesAtomicIncrementsAndTracksCleanScans() {
        metricsService.recordScan(3, 0, 1200);

        ArgumentCaptor<Update> update = ArgumentCaptor.forClass(Update.class);
        verify(mongoTemplate).upsert(any(Query.class), update.capture(), eq(SystemMetrics.class));
        Document increments = (Document) update.getValue().getUpdateObject().get("$inc");
        assertThat(increments)
                .containsEntry("totalScans", 1)
                .containsEntry("cleanScans", 1)
                .containsEntry("totalFilesScanned", 3L)
                .containsEntry("totalVulnerabilitiesCaught", 0L)
                .containsEntry("totalScanDurationMs", 1200L);
    }

    @Test
    void recordScanRejectsNegativeValuesBeforeWriting() {
        assertThatThrownBy(() -> metricsService.recordScan(-1, 0, 0))
                .isInstanceOf(IllegalArgumentException.class);
        verify(mongoTemplate, never()).upsert(any(Query.class), any(Update.class), eq(SystemMetrics.class));
    }

    @Test
    void getMetricsDegradesToEmptyStatsWhenDocumentMappingFails() {
        // A stored document written by an older release can fail to map onto the record
        // (e.g. MissingPrimitiveField/MappingException), which is not a DataAccessException.
        when(mongoTemplate.findById(SystemMetrics.GLOBAL_ID, SystemMetrics.class))
                .thenThrow(new org.springframework.data.mapping.MappingException("Parameter must not be null"));

        SystemMetrics metrics = metricsService.getMetrics();

        assertThat(metrics.totalScans()).isZero();
        assertThat(metrics.npmDownloads()).isZero();
        assertThat(metrics.latestReleaseTag()).isEmpty();
    }
}
