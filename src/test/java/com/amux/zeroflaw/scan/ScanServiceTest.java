package com.amux.zeroflaw.scan;

import com.amux.zeroflaw.model.*;
import com.amux.zeroflaw.security.EngineRegistry;
import com.amux.zeroflaw.security.sqli.TreeSitterSqliAnalyzer;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.MockitoAnnotations;

import java.math.BigDecimal;
import java.time.Instant;
import java.util.List;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

class ScanServiceTest {
    @Mock private ScanRecordRepository scanRecords;
    @Mock private SubscriptionRepository subscriptions;
    @Mock private VulnerabilityReportRepository reports;

    private ScanService service;

    @BeforeEach
    void setUp() {
        MockitoAnnotations.openMocks(this);
        EngineRegistry registry = new EngineRegistry(List.of(new TreeSitterSqliAnalyzer()));
        service = new ScanService(
                registry,
                scanRecords,
                subscriptions,
                reports,
                new StubRemediationProvider()
        );
    }

    @Test
    void guestSafeScanIsUnlockedAndStoresOnlyMetadata() {
        String source = """
                PreparedStatement ps = conn.prepareStatement("SELECT * FROM users WHERE name = ?");
                ps.setString(1, name);
                ps.executeQuery();
                """;

        ScanResponse response = service.validateCode(
                source, "java", null, ScanRecord.InputType.PASTE, null, "127.0.0.1");

        assertThat(response.status()).isEqualTo("SAFE");
        assertThat(response.reportUnlocked()).isTrue();
        assertThat(response.findings()).isEmpty();

        ArgumentCaptor<ScanRecord> captor = ArgumentCaptor.forClass(ScanRecord.class);
        verify(scanRecords).save(captor.capture());
        ScanRecord record = captor.getValue();
        assertThat(record.status()).isEqualTo(ScanRecord.Status.SAFE);
        assertThat(record.guestIpHash()).hasSize(64);
        assertThat(record).asString().doesNotContain(source);
    }

    @Test
    void guestVulnerableScanIsRedacted() {
        String source = """
                String sql = "SELECT * FROM users WHERE name = '" + name + "'";
                Statement stmt = conn.createStatement();
                stmt.executeQuery(sql);
                """;

        ScanResponse response = service.validateCode(
                source, "java", null, ScanRecord.InputType.PASTE, null, "127.0.0.1");

        assertThat(response.status()).isEqualTo("VULNERABLE");
        assertThat(response.vulnerabilityCount()).isGreaterThanOrEqualTo(1);
        assertThat(response.reportUnlocked()).isFalse();
        assertThat(response.findings()).isEmpty();
        verify(reports, never()).save(any());
    }

    @Test
    void paidVulnerableScanIsUnlockedAndQuotaIsConsumed() {
        when(subscriptions.findByUserId("developer-1"))
                .thenReturn(Optional.of(activeSubscription("developer-1", 149)));
        when(reports.save(any(VulnerabilityReport.class)))
                .thenAnswer(invocation -> invocation.getArgument(0));

        String source = """
                String sql = "SELECT * FROM users WHERE name = '" + name + "'";
                statement.executeQuery(sql);
                """;

        ScanResponse response = service.validateCode(
                source, "java", null, ScanRecord.InputType.PASTE,
                "developer-1", null);

        assertThat(response.status()).isEqualTo("VULNERABLE");
        assertThat(response.reportUnlocked()).isTrue();
        assertThat(response.findings()).isNotEmpty();
        verify(subscriptions).save(argThat(subscription ->
                subscription.scansUsedThisCycle() == 150));
        verify(reports).save(any(VulnerabilityReport.class));
    }

    @Test
    void unlockReportRerunsAstAndPersistsPaidReport() {
        when(subscriptions.findByUserId("developer-1"))
                .thenReturn(Optional.of(activeSubscription("developer-1", 10)));
        when(reports.save(any(VulnerabilityReport.class)))
                .thenAnswer(invocation -> invocation.getArgument(0));
        when(scanRecords.findById("scan-123")).thenReturn(Optional.of(new ScanRecord(
                "scan-123", null, "guest-hash", "SQLI_GUARD", "JAVA",
                ScanRecord.InputType.PASTE, ScanRecord.Status.VULNERABLE,
                1, 10, Instant.now())));

        VulnerabilityReport report = service.unlockReport(
                "scan-123",
                new UnlockRequest(
                        """
                        String sql = "SELECT * FROM users WHERE id = " + id;
                        statement.executeQuery(sql);
                        """,
                        "java",
                        null),
                "developer-1");

        assertThat(report.scanId()).isEqualTo("scan-123");
        assertThat(report.findings()).isNotEmpty();
        verify(reports).save(any(VulnerabilityReport.class));
        verify(scanRecords).save(argThat(record ->
                "developer-1".equals(record.userId())));
    }

    @Test
    void unsupportedLanguageIsHonestAndDoesNotCreateVulnerabilityReport() {
        ScanResponse response = service.validateCode(
                "puts 'hello'",
                "ruby",
                "script.rb",
                ScanRecord.InputType.PASTE,
                null,
                "127.0.0.1");

        assertThat(response.status()).isEqualTo("UNSUPPORTED_LANGUAGE");
        assertThat(response.reportUnlocked()).isFalse();
        assertThat(response.findings()).isEmpty();
        verify(reports, never()).save(any());
    }

    private Subscription activeSubscription(String userId, int used) {
        return new Subscription(
                "subscription-1",
                userId,
                null,
                new BigDecimal("100.00"),
                new BigDecimal("2.00"),
                "INR",
                Subscription.Status.ACTIVE,
                150,
                used,
                null,
                Instant.now(),
                Instant.now().plusSeconds(86_400 * 30)
        );
    }
}
