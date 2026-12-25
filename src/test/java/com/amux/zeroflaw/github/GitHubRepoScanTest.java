package com.amux.zeroflaw.github;

import com.amux.zeroflaw.model.*;
import com.amux.zeroflaw.api.GlobalExceptionHandler;
import com.amux.zeroflaw.api.ScanController;
import com.amux.zeroflaw.report.pdf.PdfReportService;
import com.amux.zeroflaw.scan.*;
import com.amux.zeroflaw.security.EngineRegistry;
import com.amux.zeroflaw.security.SupportedLanguage;
import com.amux.zeroflaw.security.sqli.TreeSitterSqliAnalyzer;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class GitHubRepoScanTest {
    @Test
    void filtersNoiseOversizedAndUnsupportedFilesAndRoutesSourceExtensions() {
        assertThat(GitHubService.isEligibleSourcePath("node_modules/foo.js", 100, 512_000)).isFalse();
        assertThat(GitHubService.isEligibleSourcePath(".git/config.java", 100, 512_000)).isFalse();
        assertThat(GitHubService.isEligibleSourcePath("assets/logo.png", 100, 512_000)).isFalse();
        assertThat(GitHubService.isEligibleSourcePath("src/Large.java", 512_001, 512_000)).isFalse();
        assertThat(GitHubService.isEligibleSourcePath("package-lock.json", 100, 512_000)).isFalse();
        assertThat(GitHubService.isEligibleSourcePath("src/test/UserDaoTest.java", 100, 512_000)).isFalse();
        assertThat(GitHubService.isEligibleSourcePath("api/users_test.go", 100, 512_000)).isFalse();
        assertThat(GitHubService.isEligibleSourcePath("test_users.py", 100, 512_000)).isFalse();
        assertThat(GitHubService.isEligibleSourcePath("routes/users.spec.ts", 100, 512_000)).isFalse();
        assertThat(GitHubService.isEligibleSourcePath("routes/users.test.js", 100, 512_000)).isFalse();
        assertThat(SupportedLanguage.fromFileName("src/User.java")).isEqualTo(SupportedLanguage.JAVA);
        assertThat(SupportedLanguage.fromFileName("api/users.py")).isEqualTo(SupportedLanguage.PYTHON);
        assertThat(SupportedLanguage.fromFileName("routes/users.ts")).isEqualTo(SupportedLanguage.TYPESCRIPT);
    }

    @Test
    void guestRepoScanAttributesAndRedactsFindingsThenUnlockRefetchesForPdf() {
        ScanRecordRepository scanRecords = mock(ScanRecordRepository.class);
        SubscriptionRepository subscriptions = mock(SubscriptionRepository.class);
        VulnerabilityReportRepository reports = mock(VulnerabilityReportRepository.class);
        UserRepository users = mock(UserRepository.class);
        GitHubService github = mock(GitHubService.class);
        when(github.parseRepoUrl("https://github.com/acme/demo"))
                .thenReturn(new GitHubService.RepoAddress("acme", "demo", "main", ""));
        byte[] javaBytes = vulnerableJava().getBytes(StandardCharsets.UTF_8);
        byte[] pythonBytes = vulnerablePython().getBytes(StandardCharsets.UTF_8);
        byte[] tsBytes = vulnerableTypeScript().getBytes(StandardCharsets.UTF_8);
        byte[] javaBytesOnUnlock = vulnerableJava().getBytes(StandardCharsets.UTF_8);
        byte[] pythonBytesOnUnlock = vulnerablePython().getBytes(StandardCharsets.UTF_8);
        byte[] tsBytesOnUnlock = vulnerableTypeScript().getBytes(StandardCharsets.UTF_8);
        when(github.fetchFilteredSourceFiles("acme", "demo", "main", "", null))
                .thenReturn(List.of(
                        new GitHubService.SourceFile("backend/src/UserDao.java", SupportedLanguage.JAVA, javaBytes),
                        new GitHubService.SourceFile("backend/api/users.py", SupportedLanguage.PYTHON, pythonBytes),
                        new GitHubService.SourceFile("frontend/routes/users.ts", SupportedLanguage.TYPESCRIPT, tsBytes)),
                        List.of(
                                new GitHubService.SourceFile("backend/src/UserDao.java", SupportedLanguage.JAVA, javaBytesOnUnlock),
                                new GitHubService.SourceFile("backend/api/users.py", SupportedLanguage.PYTHON, pythonBytesOnUnlock),
                                new GitHubService.SourceFile("frontend/routes/users.ts", SupportedLanguage.TYPESCRIPT, tsBytesOnUnlock)));
        ScanService service = new ScanService(new EngineRegistry(List.of(new TreeSitterSqliAnalyzer())),
                scanRecords, subscriptions, reports, new StubRemediationProvider(), null, github, users);

        RepoScanResponse guest = service.validateRepository(
                new RepoScanRequest("https://github.com/acme/demo", null, false), null, "127.0.0.1");

        assertThat(guest.status()).isEqualTo("VULNERABLE");
        assertThat(guest.filesScanned()).isEqualTo(3);
        assertThat(guest.vulnerableFilePaths()).containsExactlyInAnyOrder(
                "backend/src/UserDao.java", "backend/api/users.py", "frontend/routes/users.ts");
        assertThat(guest.findingPreviews()).allSatisfy(preview -> {
            assertThat(preview.filePath()).isNotBlank();
            assertThat(preview.line()).isNull();
            assertThat(preview.exploitExample()).isEqualTo("[REDACTED]");
            assertThat(preview.secureCodeFix()).isEqualTo("[REDACTED]");
        });
        assertThat(javaBytes).containsOnly((byte) 0);
        assertThat(pythonBytes).containsOnly((byte) 0);
        assertThat(tsBytes).containsOnly((byte) 0);

        ScanRecord record = new ScanRecord(
                guest.scanId(), null, null, "SQLI_GUARD", "MULTI",
                ScanRecord.InputType.REPOSITORY, ScanRecord.Status.VULNERABLE,
                guest.findingPreviews().size(), guest.scanDurationMs(), Instant.now(),
                "acme/demo", "main", "", guest.filesScanned(), guest.vulnerableFilePaths());
        when(scanRecords.findById(guest.scanId())).thenReturn(Optional.of(record));
        when(subscriptions.findByUserId("dev-1")).thenReturn(Optional.of(activeSubscription()));
        when(reports.save(any(VulnerabilityReport.class))).thenAnswer(invocation -> invocation.getArgument(0));
        VulnerabilityReport unlocked = service.unlockRepositoryReport(guest.scanId(), "dev-1");

        assertThat(unlocked.findings()).extracting(FindingDetail::filePath)
                .contains("backend/src/UserDao.java", "backend/api/users.py", "frontend/routes/users.ts");
        assertThat(unlocked.findings()).allSatisfy(finding -> {
            assertThat(finding.line()).isPositive();
            assertThat(finding.secureCodeFix()).isNotEqualTo("[REDACTED]");
        });
        ScanRecord pdfRecord = new ScanRecord(record.id(), "dev-1", null, record.engineCode(),
                record.language(), record.inputType(), record.status(), record.vulnerabilityCount(),
                record.scanDurationMs(), record.createdAt(), record.repoFullName(), record.repoBranch(),
                record.repoSubpath(), record.filesScanned(), record.vulnerableFiles());
        byte[] pdf = new PdfReportService().generate(guest.scanId(), pdfRecord, unlocked);
        assertThat(new String(pdf, 0, 5, StandardCharsets.US_ASCII)).isEqualTo("%PDF-");
        assertThat(javaBytesOnUnlock).containsOnly((byte) 0);
        assertThat(pythonBytesOnUnlock).containsOnly((byte) 0);
        assertThat(tsBytesOnUnlock).containsOnly((byte) 0);
        verify(subscriptions).save(any(Subscription.class));
    }

    @Test
    void rejectsNonGithubRepositoryHostsWithBadRequest() throws Exception {
        GitHubService service = new GitHubService(new ObjectMapper(), "", "", "",
                "test-secret", 25, 512_000, 10_485_760);

        assertThatThrownBy(() -> service.parseRepoUrl("https://evil.example/acme/demo"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("Only HTTPS GitHub");
        assertThatThrownBy(() -> service.parseRepoUrl("http://github.com/acme/demo"))
                .isInstanceOf(IllegalArgumentException.class);

        ScanService scanService = new ScanService(new EngineRegistry(List.of(new TreeSitterSqliAnalyzer())),
                mock(ScanRecordRepository.class), mock(SubscriptionRepository.class),
                mock(VulnerabilityReportRepository.class), new StubRemediationProvider(),
                null, service, mock(UserRepository.class));
        MockMvc mvc = MockMvcBuilders.standaloneSetup(
                        new ScanController(scanService, new PdfReportService()))
                .setControllerAdvice(new GlobalExceptionHandler()).build();
        mvc.perform(post("/api/v1/scans/validate-repo")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"repoUrl":"https://evil.example/acme/demo","useConnectedGithub":false}
                                """))
                .andExpect(status().isBadRequest());
    }

    private static String vulnerableJava() {
        return "String sql = \"SELECT * FROM users WHERE id = \" + id;\n"
                + "statement.executeQuery(sql);\n";
    }

    private static String vulnerableTypeScript() {
        return "const query = \"SELECT * FROM users WHERE id = \" + id;\n"
                + "db.query(query);\n";
    }

    private static String vulnerablePython() {
        return "query = f\"SELECT * FROM users WHERE id = {user_id}\"\n"
                + "cursor.execute(query)\n";
    }

    private static Subscription activeSubscription() {
        return new Subscription("sub-1", "dev-1", null, new BigDecimal("100"),
                new BigDecimal("2"), "INR", Subscription.Status.ACTIVE, 150, 0,
                null, Instant.now(), Instant.now().plusSeconds(86_400));
    }
}
