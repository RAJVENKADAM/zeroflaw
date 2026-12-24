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
    void exportsCachedReportAsMarkdownHtmlAndPdf() throws Exception {
        Path project = Files.createDirectory(temporary.resolve("report-project"));
        ZeroFlawCli.ScanResult result = new ZeroFlawCli.ScanResult("scan-id",
                "acme/sample", "main", java.time.Instant.now(), 1,
                java.util.List.of(new ZeroFlawCli.CliFinding("src/user.js", 12, 1,
                        "JAVASCRIPT", "HIGH", "SQLI-001", "query",
                        "db.query(sql)", "db.query(sql);",
                        ZeroFlawCli.fixFor(com.amux.zeroflaw.security.SupportedLanguage.JAVASCRIPT),
                        "Use a prepared query with bound values.")));
        ZeroFlawCli.saveScan(project, result);

        for (String format : java.util.List.of("md", "html", "pdf")) {
            Path output = project.resolve("audit." + (format.equals("md") ? "md" : format));
            int exitCode = new CommandLine(new ZeroFlawCli()).execute(
                    "report", "--project", project.toString(),
                    "--format", format, "--out", output.toString());
            assertThat(exitCode).isZero();
            assertThat(Files.size(output)).isPositive();
            if (format.equals("md")) assertThat(Files.readString(output)).contains("Security Audit Report");
            if (format.equals("html")) assertThat(Files.readString(output)).contains("<html");
            if (format.equals("pdf")) {
                byte[] bytes = Files.readAllBytes(output);
                assertThat(bytes).startsWith("%PDF".getBytes());
                PdfReader reader = new PdfReader(bytes);
                try {
                    String text = new PdfTextExtractor(reader).getTextFromPage(1);
                    assertThat(text).contains("acme/sample", "main", "SECURITY SCORE",
                            "85/100 (B)", "HIGH", "12");
                } finally {
                    reader.close();
                }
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
