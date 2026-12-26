package com.amux.zeroflaw.api;

import com.amux.zeroflaw.model.SystemMetrics;
import com.amux.zeroflaw.service.MetricsService;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoMoreInteractions;
import static org.mockito.Mockito.when;

class PublicStatsControllerTest {
    private final MetricsService metricsService = mock(MetricsService.class);
    private final PublicStatsController controller = new PublicStatsController(metricsService);

    @Test
    void healthIsAvailableWithoutLoadingMetrics() {
        assertThat(controller.health().getStatusCode().value()).isEqualTo(200);
        assertThat(controller.health().getBody()).containsEntry("status", "OK");
        org.mockito.Mockito.verifyNoInteractions(metricsService);
    }

    @Test
    void statsCombinesCountersAndCalculatesRates() {
        when(metricsService.getMetrics()).thenReturn(new SystemMetrics(
                SystemMetrics.GLOBAL_ID, 4, 3, 2, 20, 8_000,
                5, 6, 100, 10, 20, 30, 40, "v1.0.16", Instant.parse("2025-01-01T00:00:00Z")));

        Map<String, Object> stats = controller.stats().getBody();

        assertThat(stats)
                .containsEntry("totalDownloads", 160L)
                .containsEntry("avgScanSeconds", 2.0)
                .containsEntry("cleanPassRate", 75.0)
                .containsEntry("codeRetainedBytes", 0)
                .containsEntry("npmDownloadsPeriod", "last-year");
    }

    @Test
    void telemetryNormalizesSupportedEventsAndRejectsUnknownOnes() {
        assertThat(controller.telemetry(new PublicStatsController.TelemetryRequest("report"))
                .getStatusCode().value()).isEqualTo(204);
        assertThat(controller.telemetry(new PublicStatsController.TelemetryRequest("invalid"))
                .getStatusCode().value()).isEqualTo(400);

        verify(metricsService).incrementStat("REPORT");
    }

    @Test
    void scanTelemetryWithFilesRecordsFullScanMetrics() {
        assertThat(controller.telemetry(
                new PublicStatsController.TelemetryRequest("SCAN", 12L, 3L, 850L))
                .getStatusCode().value()).isEqualTo(204);

        verify(metricsService).recordScan(12L, 3L, 850L);
        verifyNoMoreInteractions(metricsService);
    }

    @Test
    void scanTelemetryWithFilesDefaultsMissingFindingsAndDurationToZero() {
        assertThat(controller.telemetry(
                new PublicStatsController.TelemetryRequest("SCAN", 5L, null, null))
                .getStatusCode().value()).isEqualTo(204);

        verify(metricsService).recordScan(5L, 0L, 0L);
        verifyNoMoreInteractions(metricsService);
    }

    @Test
    void scanTelemetryWithoutFilesFallsBackToIncrementOnly() {
        assertThat(controller.telemetry(new PublicStatsController.TelemetryRequest("scan"))
                .getStatusCode().value()).isEqualTo(204);

        verify(metricsService).incrementStat("SCAN");
        verifyNoMoreInteractions(metricsService);
    }
}
