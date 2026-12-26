package com.amux.zeroflaw.cli;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import picocli.CommandLine;
import com.lowagie.text.pdf.PdfReader;
import com.lowagie.text.pdf.parser.PdfTextExtractor;

import java.nio.file.Files;
import java.nio.file.Path;

import static org.assertj.core.api.Assertions.assertThat;

class ZeroFlawCliTest {
    @TempDir
    Path temporary;

    @Test
    void connectDetectsGitHubOriginAndSavesTokenAndBinding() throws Exception {
        Path project = Files.createDirectory(temporary.resolve("repository"));
        runGit(project, "init");
        runGit(project, "remote", "add", "origin", "https://github.com/acme/sample.git");
        System.setProperty("zeroflaw.home", temporary.resolve("home").toString());
        try {
            int exitCode = new CommandLine(new ZeroFlawCli()).execute(
                    "connect", "--path", project.toString(), "--token", "test-token",
                    "--api-url", "http://localhost:8080");

            assertThat(exitCode).isZero();
            ZeroFlawCli.Config config = ZeroFlawCli.JSON.readValue(
                    ZeroFlawCli.userConfig().toFile(), ZeroFlawCli.Config.class);
            assertThat(config.token()).isEqualTo("test-token");
            assertThat(config.repoName()).isEqualTo("acme/sample");
            assertThat(config.repoUrl()).isEqualTo("https://github.com/acme/sample.git");
        } finally {
            System.clearProperty("zeroflaw.home");
        }
    }

    @Test
    void scanFileAndLineRangeReportsOnlyMatchingFindingAndUsesVulnerabilityExitCode() throws Exception {
        Path project = Files.createDirectory(temporary.resolve("project"));
        Path sourceFile = project.resolve("controller.js");
        Files.writeString(sourceFile, """
                const userId = req.params.id;
                const sql = "SELECT * FROM users WHERE id = " + userId;
                db.query(sql);
                """);

        int exitCode = new CommandLine(new ZeroFlawCli()).execute(
                "scan", project.toString(), "--file", "controller.js", "--lines", "3-3");

        assertThat(exitCode).isEqualTo(1);
        ZeroFlawCli.ScanResult result = ZeroFlawCli.loadScan(project);
        assertThat(result.scannedFilesCount()).isEqualTo(1);
        assertThat(result.findings()).hasSize(1);
        assertThat(result.findings().getFirst().lineNumber()).isEqualTo(3);
    }

    @Test
    void scanAcceptsSingleFilePathOutsideGitRepository() throws Exception {
        Path project = Files.createDirectory(temporary.resolve("single file project"));
        Path sourceFile = project.resolve("controller.js");
        Files.writeString(sourceFile, """
                const sql = "SELECT * FROM users WHERE id = " + req.query.id;
                db.query(sql);
                """);

        int exitCode = new CommandLine(new ZeroFlawCli()).execute("scan", sourceFile.toString());

        assertThat(exitCode).isEqualTo(1);
        ZeroFlawCli.ScanResult result = ZeroFlawCli.loadScan(project);
        assertThat(result.scannedFilesCount()).isEqualTo(1);
        assertThat(result.findings()).hasSize(1);
        assertThat(result.repoName()).isNull();
        assertThat(result.branch()).isEqualTo("unknown");
    }

    @Test
    void cleanParameterizedQueryReturnsZero() throws Exception {
        Path project = Files.createDirectory(temporary.resolve("safe-project"));
        Path sourceFile = project.resolve("repository.js");
        Files.writeString(sourceFile,
                "db.query(\"SELECT * FROM users WHERE id = ?\", [id]);\n");

        int exitCode = new CommandLine(new ZeroFlawCli()).execute(
                "scan", project.toString(), "--file", sourceFile.toString());

        assertThat(exitCode).isZero();
        assertThat(ZeroFlawCli.loadScan(project).findings()).isEmpty();
    }

    @Test
    void excludesTestFixturesFromProjectScanButAllowsExplicitFileScan() throws Exception {
        Path project = Files.createDirectory(temporary.resolve("test-file-filter"));
        Path production = project.resolve("src/main/controller.js");
        Path testFixture = project.resolve("src/test/controller.test.js");
        Files.createDirectories(production.getParent());
        Files.createDirectories(testFixture.getParent());
        Files.writeString(production, "db.query(\"SELECT * FROM users WHERE id = ?\", [id]);\n");
        Files.writeString(testFixture, """
                const sql = "SELECT * FROM users WHERE id = " + userId;
                db.query(sql);
                """);

        int projectExitCode = new CommandLine(new ZeroFlawCli()).execute("scan", project.toString());

        assertThat(projectExitCode).isZero();
        assertThat(ZeroFlawCli.loadScan(project).scannedFilesCount()).isEqualTo(1);
        assertThat(ZeroFlawCli.loadScan(project).findings()).isEmpty();

        int explicitFileExitCode = new CommandLine(new ZeroFlawCli()).execute(
                "scan", project.toString(), "--file", "src/test/controller.test.js");

        assertThat(explicitFileExitCode).isEqualTo(1);
        assertThat(ZeroFlawCli.loadScan(project).findings()).hasSize(1);
    }

    @Test
    void exportsCachedReportAsMarkdownAndExecutivePdf() throws Exception {
        Path project = Files.createDirectory(temporary.resolve("report-project"));
        ZeroFlawCli.ScanResult result = new ZeroFlawCli.ScanResult("scan-id",
                "acme/sample", "main", java.time.Instant.now(), 1,
                java.util.List.of(new ZeroFlawCli.CliFinding("src/user.js", 12, 1,
                        "JAVASCRIPT", "HIGH", "SQLI-001", "query",
                        "db.query(sql)", "db.query(sql);",
                        ZeroFlawCli.fixFor(com.amux.zeroflaw.security.SupportedLanguage.JAVASCRIPT),
                        "Use a prepared query with bound values.")));
        ZeroFlawCli.saveScan(project, result);

        for (String format : java.util.List.of("md", "pdf")) {
            Path output = project.resolve("audit." + (format.equals("md") ? "md" : format));
            int exitCode = new CommandLine(new ZeroFlawCli()).execute(
                    "report", "--project", project.toString(),
                    "--format", format, "--out", output.toString());
            assertThat(exitCode).isZero();
            assertThat(Files.size(output)).isPositive();
            if (format.equals("md")) assertThat(Files.readString(output)).contains("Security Audit Report");
            if (format.equals("pdf")) {
                byte[] bytes = Files.readAllBytes(output);
                assertThat(bytes).startsWith(
                        "%PDF-1.4".getBytes(java.nio.charset.StandardCharsets.US_ASCII));
                PdfReader reader = new PdfReader(bytes);
                try {
                    StringBuilder reportText = new StringBuilder();
                    for (int page = 1; page <= reader.getNumberOfPages(); page++) {
                        reportText.append(new PdfTextExtractor(reader).getTextFromPage(page)).append('\n');
                    }
                    String overview = new PdfTextExtractor(reader).getTextFromPage(1);
                    String remediation = new PdfTextExtractor(reader).getTextFromPage(2);
                    assertThat(overview).contains("EXECUTIVE SUMMARY", "SEVERITY SUMMARY",
                            "SHA-256 VERIFICATION HASH", "Confidential client delivery")
                            .doesNotContain("src/user.js");
                    assertThat(remediation).contains("src/user.js", "REMEDIATION DOSSIER")
                            .doesNotContain("VERIFIED AMUX");
                    assertThat(reportText.toString()).contains("ZeroFlaw by AMUX",
                            "OFFICIAL SQL INJECTION SECURITY CERTIFICATE", "REPORT ID", "GENERATED AT",
                            "SECURITY SCORE", "85 / 100", "EXECUTIVE SUMMARY", "SEVERITY SUMMARY",
                            "HIGH", "MEDIUM", "LOW", "SHA-256 VERIFICATION HASH",
                            "src/user.js", "Line 12", "SQLI-001", "SINK: query",
                            "EXPLOIT VECTOR", "RECOMMENDED PARAMETERIZED FIX", "await db.query");
                } finally {
                    reader.close();
                }
            }
        }
    }

    @Test
    void pdfIsTheDefaultAndHtmlFormatIsNoLongerAccepted() throws Exception {
        Path project = Files.createDirectory(temporary.resolve("default-report"));
        ZeroFlawCli.saveScan(project, new ZeroFlawCli.ScanResult("default-scan",
                "acme/default", "main", java.time.Instant.now(), 0, java.util.List.of()));
        Path defaultPdf = project.resolve("default.pdf");

        int defaultExit = new CommandLine(new ZeroFlawCli()).execute(
                "report", "--project", project.toString(), "--out", defaultPdf.toString());
        CommandLine htmlCommand = new CommandLine(new ZeroFlawCli());
        htmlCommand.setExecutionExceptionHandler((exception, commandLine, parseResult) -> 2);
        int htmlExit = htmlCommand.execute(
                "report", "--project", project.toString(), "--format", "html",
                "--out", project.resolve("report.html").toString());

        assertThat(defaultExit).isZero();
        assertThat(Files.readAllBytes(defaultPdf)).startsWith(
                "%PDF-1.4".getBytes(java.nio.charset.StandardCharsets.US_ASCII));
        assertThat(htmlExit).isNotZero();
        assertThat(project.resolve("report.html")).doesNotExist();
    }

    @Test
    void pdfReportPaginatesLongFindingDetails() throws Exception {
        Path project = Files.createDirectory(temporary.resolve("long-report-project"));
        String repeatedSnippet = "db.query(\"SELECT * FROM users WHERE id = userId\");\n".repeat(12);
        java.util.List<ZeroFlawCli.CliFinding> findings = new java.util.ArrayList<>();
        for (int index = 0; index < 6; index++) {
            findings.add(new ZeroFlawCli.CliFinding("src/LongFinding-" + index + ".java",
                    index + 1, 1, "JAVA", "HIGH", "SQLI-001", "executeQuery",
                    repeatedSnippet, repeatedSnippet,
                    ZeroFlawCli.fixFor(com.amux.zeroflaw.security.SupportedLanguage.JAVA),
                    "Use a parameterized query."));
        }
        ZeroFlawCli.saveScan(project, new ZeroFlawCli.ScanResult("long-scan",
                "acme/long-report", "main", java.time.Instant.now(), 6, findings));
        Path output = project.resolve("multi-page.pdf");

        int exitCode = new CommandLine(new ZeroFlawCli()).execute(
                "report", "--project", project.toString(),
                "--format", "pdf", "--out", output.toString());

        assertThat(exitCode).isZero();
        byte[] bytes = Files.readAllBytes(output);
        assertThat(bytes).startsWith("%PDF-1.4".getBytes(java.nio.charset.StandardCharsets.US_ASCII));
        PdfReader reader = new PdfReader(bytes);
        try {
            assertThat(reader.getNumberOfPages()).isGreaterThan(1);
            StringBuilder text = new StringBuilder();
            for (int page = 1; page <= reader.getNumberOfPages(); page++) {
                text.append(new PdfTextExtractor(reader).getTextFromPage(page)).append('\n');
            }
            assertThat(text.toString()).contains("EXECUTIVE SUMMARY", "REMEDIATION DOSSIER",
                    "src/LongFinding-5.java", "RECOMMENDED PARAMETERIZED FIX");
        } finally {
            reader.close();
        }
    }

    @Test
    void certificateRefusesCachedVulnerableScanWithoutWritingPng() throws Exception {
            Path project = Files.createDirectory(temporary.resolve("vulnerable-certificate"));
            Path output = project.resolve("refused.png");
            ZeroFlawCli.saveScan(project, new ZeroFlawCli.ScanResult("vulnerable-scan",
                    "acme/vulnerable", "main", java.time.Instant.now(), 1,
                    java.util.List.of(new ZeroFlawCli.CliFinding("src/user.js", 8, 1,
                            "JAVASCRIPT", "HIGH", "SQLI-001", "query",
                            "db.query(sql)", "db.query(sql);", "db.query(sql, [id]);",
                            "Use a parameterized query."))));

            int exitCode = new CommandLine(new ZeroFlawCli()).execute(
                    "certificate", "--project", project.toString(), "--out", output.toString());

            assertThat(exitCode).isEqualTo(1);
            assertThat(output).doesNotExist();
        }

    @Test
    void certificateWritesValid1920By1080PngForCleanScan() throws Exception {
            Path project = Files.createDirectory(temporary.resolve("clean-certificate"));
            Path output = project.resolve("zeroflaw-certificate.png");
            ZeroFlawCli.saveScan(project, new ZeroFlawCli.ScanResult("clean-scan",
                    "acme/clean", "main", java.time.Instant.now(), 17, java.util.List.of()));

            int exitCode = new CommandLine(new ZeroFlawCli()).execute(
                    "certificate", "--project", project.toString(), "--out", output.toString());

            assertThat(exitCode).isZero();
            byte[] png = Files.readAllBytes(output);
            assertThat(png).startsWith(new byte[]{(byte) 137, 80, 78, 71, 13, 10, 26, 10});
            assertThat(java.nio.ByteBuffer.wrap(png, 16, 8).getInt()).isEqualTo(1920);
            assertThat(java.nio.ByteBuffer.wrap(png, 20, 4).getInt()).isEqualTo(1080);
        }

        @Test
        void certificateTimeIsFormattedAsUtc() {
            assertThat(CertificatePng.formatCertificateTime(
                    java.time.Instant.parse("2026-12-25T07:38:50Z")))
                    .isEqualTo("2026-12-25 07:38:50 UTC");
        }

        @Test
        void certificateRunsFreshScanWhenNoCacheExists() throws Exception {
            Path project = Files.createDirectory(temporary.resolve("fresh-clean-certificate"));
            Files.writeString(project.resolve("safe.js"),
                    "db.query(\"SELECT * FROM users WHERE id = ?\", [id]);\n");
            Path output = project.resolve("fresh.png");

            int exitCode = new CommandLine(new ZeroFlawCli()).execute(
                    "certificate", "--project", project.toString(), "--out", output.toString());

            assertThat(exitCode).isZero();
            assertThat(ZeroFlawCli.loadScan(project).findings()).isEmpty();
            assertThat(output).exists();
        }

    @Test
    void anonymousTelemetryPayloadOnlyContainsAggregateCounts() {
        java.util.Map<String, Object> payload =
                ZeroFlawCli.telemetryPayload("SCAN", 12, 3, 842);

        assertThat(payload).containsOnlyKeys("event", "files", "findings", "durationMs");
        assertThat(payload).containsEntry("event", "SCAN")
                .containsEntry("files", 12L)
                .containsEntry("findings", 3L)
                .containsEntry("durationMs", 842L);
        assertThat(ZeroFlawCli.telemetryPayload("REPORT", -1, -2, -3))
                .containsEntry("files", 0L)
                .containsEntry("findings", 0L)
                .containsEntry("durationMs", 0L);
    }

    @Test
    void telemetryNeverThrowsWhenBackendIsUnreachable() {
        // Must be a silent no-op regardless of network state or ZEROFLAW_API_URL.
        ZeroFlawCli.sendAnonymousTelemetry("SCAN", 1, 0, 10);
    }

    @Test
    void telemetryBaseUrlPrefersConnectedConfigThenCorrectedDefault() throws Exception {
        String previousHome = System.getProperty("zeroflaw.home");
        Path home = Files.createTempDirectory("zeroflaw-home");
        try {
            System.setProperty("zeroflaw.home", home.toString());
            // No saved config and no env override -> the corrected production host.
            assertThat(ZeroFlawCli.telemetryBaseUrl())
                    .isEqualTo("https://zeroflaw-core.onrender.com");

            // A saved connect config wins so telemetry reaches the connected backend.
            ZeroFlawCli.saveConfig(new ZeroFlawCli.Config(
                    "https://example.onrender.com", "token", "owner/repo",
                    "https://github.com/owner/repo.git", "main",
                    java.time.Instant.parse("2026-01-01T00:00:00Z")));
            assertThat(ZeroFlawCli.telemetryBaseUrl())
                    .isEqualTo("https://example.onrender.com");
        } finally {
            if (previousHome == null) {
                System.clearProperty("zeroflaw.home");
            } else {
                System.setProperty("zeroflaw.home", previousHome);
            }
        }
    }

    @Test
    void cliExportersContainNoDesktopOrAwtDependencies() throws Exception {
            Path cliSources = Path.of("src", "main", "java", "com", "amux", "zeroflaw", "cli");
            try (var sourceFiles = Files.list(cliSources)) {
                for (Path sourceFile : sourceFiles.filter(path -> path.toString().endsWith(".java")).toList()) {
                    String source = Files.readString(sourceFile);
                    assertThat(source).doesNotContain("java.awt", "javax.imageio", "java.desktop");
            }
        }
    }

    private static void runGit(Path directory, String... args) throws Exception {
        java.util.ArrayList<String> command = new java.util.ArrayList<>();
        command.add("git");
        command.addAll(java.util.List.of(args));
        Process process = new ProcessBuilder(command).directory(directory.toFile())
                .redirectErrorStream(true).start();
        String output = new String(process.getInputStream().readAllBytes());
        if (process.waitFor() != 0) throw new IllegalStateException("git failed: " + output);
    }
}
