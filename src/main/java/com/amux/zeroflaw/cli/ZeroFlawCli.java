package com.amux.zeroflaw.cli;

import com.amux.zeroflaw.security.RawFinding;
import com.amux.zeroflaw.security.SupportedLanguage;
import com.amux.zeroflaw.security.sqli.TreeSitterSqliAnalyzer;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;
import picocli.CommandLine.Parameters;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileVisitResult;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.SimpleFileVisitor;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclEntryPermission;
import java.nio.file.attribute.AclEntryType;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.UserPrincipal;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

@Command(name = "zeroflaw", mixinStandardHelpOptions = true, version = "ZeroFlaw 0.1.0",
        description = "Local-first SQL injection scanner.",
        subcommands = {ZeroFlawCli.Connect.class, ZeroFlawCli.Scan.class,
                ZeroFlawCli.Report.class})
public final class ZeroFlawCli implements Runnable {
    static final ObjectMapper JSON = new ObjectMapper().findAndRegisterModules()
            .enable(SerializationFeature.INDENT_OUTPUT);
    static final Set<String> IGNORED_DIRECTORIES = Set.of(
            ".git", "node_modules", "target", "build", "dist", ".zeroflaw");
    static final int MAX_FILE_BYTES = 1_048_576;
    static final Pattern REPOSITORY_SLUG =
            Pattern.compile("github\\.com[:/]([^/\\s]+/[^/\\s]+?)(?:\\.git)?/?$");

    @Override
    public void run() {
        CommandLine.usage(this, System.out);
    }

    public static void main(String[] args) {
        CommandLine command = new CommandLine(new ZeroFlawCli());
        command.setExecutionExceptionHandler((exception, line, parseResult) -> {
            System.err.println(red("Error: ") + exception.getMessage());
            return 2;
        });
        System.exit(command.execute(args));
    }

    @Command(name = "connect", description = "Link this repository to a ZeroFlaw account.")
    public static final class Connect implements Callable<Integer> {
        @Option(names = "--path", description = "Repository path (default: current directory).")
        private Path repositoryPath = Path.of(".");

        @Option(names = "--token", description = "Use an existing ZeroFlaw bearer token.")
        private String token;

        @Option(names = "--api-url", description = "ZeroFlaw API base URL.")
        private String apiUrl;

        @Override
        public Integer call() throws Exception {
            Path project = repositoryPath.toRealPath();
            GitRepository repo = GitRepository.detect(project);
            if (repo.remoteUrl() == null) {
                throw new IllegalStateException("No Git origin remote was found in " + project);
            }
            String baseUrl = apiUrl != null ? apiUrl
                    : System.getenv().getOrDefault("ZEROFLAW_API_URL", "http://localhost:8080");
            String bearer = token == null || token.isBlank()
                    ? authorizeDevice(baseUrl) : token.trim();
            Config config = new Config(baseUrl, bearer, repo.slug(), repo.remoteUrl(),
                    repo.branch(), Instant.now());
            saveConfig(config);
            System.out.println(green("Connected") + "  " + repo.slug() + "  " + repo.branch());
            System.out.println("Credentials saved to " + userConfig());
            return 0;
        }

        private String authorizeDevice(String baseUrl) throws Exception {
            HttpClient client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).build();
            Map<?, ?> device = postJson(client, baseUrl + "/api/cli/device/code", Map.of());
            String deviceCode = requiredString(device, "deviceCode");
            String userCode = requiredString(device, "userCode");
            String verificationUri = requiredString(device, "verificationUri");
            long expiresIn = number(device.get("expiresIn"), 600);
            long interval = Math.max(2, number(device.get("interval"), 5));
            System.out.println(box("ZeroFlaw device authorization"));
            System.out.println("Open " + verificationUri + " and enter code " + bold(userCode));
            System.out.println("Open the verification URL in a browser to continue.");
            long deadline = System.nanoTime() + Duration.ofSeconds(expiresIn).toNanos();
            while (System.nanoTime() < deadline) {
                HttpRequest request = HttpRequest.newBuilder(URI.create(baseUrl + "/api/cli/device/token"))
                        .timeout(Duration.ofSeconds(10))
                        .header("Content-Type", "application/json")
                        .POST(HttpRequest.BodyPublishers.ofString(
                                JSON.writeValueAsString(Map.of("deviceCode", deviceCode))))
                        .build();
                HttpResponse<String> response = client.send(request, HttpResponse.BodyHandlers.ofString());
                if (response.statusCode() == 200) {
                    return requiredString(JSON.readValue(response.body(), Map.class), "accessToken");
                }
                if (response.statusCode() != 428) {
                    throw new IOException("Device authorization failed with HTTP " + response.statusCode());
                }
                Thread.sleep(Duration.ofSeconds(interval));
            }
            throw new IOException("Device authorization expired; run `zeroflaw connect` again");
        }
    }

    @Command(name = "scan", description = "Scan source files locally.")
    public static final class Scan implements Callable<Integer> {
        @Parameters(index = "0", arity = "0..1", description = "Project directory (default: current directory).")
        private Path targetPath = Path.of(".");

        @Option(names = "--file", description = "Scan one file.")
        private Path file;

        @Option(names = "--lines", description = "Limit reported findings to START-END.")
        private String lines;

        @Override
        public Integer call() throws Exception {
            Path projectRoot = targetPath.toRealPath();
            int[] range = parseRange(lines);
            if (range != null && file == null) throw new IllegalArgumentException("--lines requires --file");

            List<Path> files = file == null ? collectFiles(projectRoot)
                    : List.of(resolveFile(projectRoot, file));
            List<CliFinding> findings = new ArrayList<>();
            int scannedFiles = 0;
            TreeSitterSqliAnalyzer analyzer = new TreeSitterSqliAnalyzer();
            for (Path sourceFile : files) {
                long size = Files.size(sourceFile);
                if (size > MAX_FILE_BYTES) {
                    System.err.println(yellow("Skipped large file: ") + projectRoot.relativize(sourceFile));
                    continue;
                }
                scannedFiles++;
                String source = Files.readString(sourceFile, StandardCharsets.UTF_8);
                SupportedLanguage language = SupportedLanguage.fromFileName(sourceFile.getFileName().toString());
                List<String> sourceLines = source.lines().toList();
                for (RawFinding finding : analyzer.analyze(source, language)) {
                    if (range != null && (finding.line() < range[0] || finding.line() > range[1])) continue;
                    String relativePath = sourceFile.startsWith(projectRoot)
                            ? projectRoot.relativize(sourceFile).toString().replace('\\', '/')
                            : sourceFile.getFileName().toString();
                    String snippet = finding.line() > 0 && finding.line() <= sourceLines.size()
                            ? sourceLines.get(finding.line() - 1).strip() : finding.vulnerableExpression();
                    findings.add(new CliFinding(relativePath, finding.line(), finding.column(),
                            language.name(), "HIGH", finding.ruleId(), finding.sink(),
                            finding.vulnerableExpression(), snippet, fixFor(language),
                            "Use parameterized SQL with bound values."));
                }
                source = null;
            }

            GitRepository repo = GitRepository.inspect(projectRoot);
            ScanResult result = new ScanResult(UUID.randomUUID().toString(),
                    repo.slug(), repo.branch(), Instant.now(), scannedFiles, findings);
            ZeroFlawCli.saveScan(projectRoot, result);
            printScan(result);
            syncMetadata(projectRoot, result);
            return findings.isEmpty() ? 0 : 1;
        }

        private static List<Path> collectFiles(Path root) throws IOException {
            List<Path> files = new ArrayList<>();
            Files.walkFileTree(root, new SimpleFileVisitor<>() {
                @Override
                public FileVisitResult preVisitDirectory(Path directory, BasicFileAttributes attrs) {
                    if (!directory.equals(root)
                            && IGNORED_DIRECTORIES.contains(directory.getFileName().toString())) {
                        return FileVisitResult.SKIP_SUBTREE;
                    }
                    return FileVisitResult.CONTINUE;
                }

                @Override
                public FileVisitResult visitFile(Path path, BasicFileAttributes attrs) {
                    if (!attrs.isRegularFile()) return FileVisitResult.CONTINUE;
                    if (SupportedLanguage.fromFileName(path.getFileName().toString())
                            != SupportedLanguage.UNSUPPORTED_LANGUAGE) files.add(path);
                    return FileVisitResult.CONTINUE;
                }
            });
            return files;
        }

        private static Path resolveFile(Path root, Path requested) throws IOException {
            Path path = (requested.isAbsolute() ? requested : root.resolve(requested)).toRealPath();
            if (!Files.isRegularFile(path)
                    || SupportedLanguage.fromFileName(path.getFileName().toString())
                    == SupportedLanguage.UNSUPPORTED_LANGUAGE) {
                throw new IllegalArgumentException("File is missing or its language is unsupported: " + requested);
            }
            return path;
        }

        private static int[] parseRange(String value) {
            if (value == null) return null;
            Matcher matcher = Pattern.compile("^(\\d+)-(\\d+)$").matcher(value);
            if (!matcher.matches()) throw new IllegalArgumentException("--lines must use START-END format");
            int start = Integer.parseInt(matcher.group(1));
            int end = Integer.parseInt(matcher.group(2));
            if (start < 1 || end < start) throw new IllegalArgumentException("Invalid line range: " + value);
            return new int[]{start, end};
        }
    }

    @Command(name = "report", description = "Export the latest local scan report.")
    public static final class Report implements Callable<Integer> {
        @Option(names = "--format", required = true, description = "Report format: pdf, html, or md.")
        private String format;

        @Option(names = "--project", description = "Project directory (default: current directory).")
        private Path project = Path.of(".");

        @Option(names = "--out", description = "Output file path.")
        private Path output;

        @Override
        public Integer call() throws Exception {
            Path root = project.toRealPath();
            ScanResult result = ZeroFlawCli.loadScan(root);
            String normalized = format.toLowerCase(Locale.ROOT);
            String extension = switch (normalized) {
                case "pdf" -> "pdf";
                case "html" -> "html";
                case "md" -> "md";
                default -> throw new IllegalArgumentException("Supported report formats: pdf, html, md");
            };
            Path destination = output == null
                    ? root.resolve("zeroflaw-security-report." + extension) : output.toAbsolutePath();
            Files.createDirectories(destination.getParent());
            switch (normalized) {
                case "pdf" -> writePdf(result, destination);
                case "html" -> Files.writeString(destination, renderHtml(result), StandardCharsets.UTF_8);
                case "md" -> Files.writeString(destination, renderMarkdown(result), StandardCharsets.UTF_8);
                default -> throw new IllegalStateException("Unreachable report format");
            }
            System.out.println(green("Report saved: ") + destination);
            return 0;
        }
    }

    static int[] parseLineRange(String value) {
        return Scan.parseRange(value);
    }

    static List<Path> collectSourceFiles(Path root) throws IOException {
        return Scan.collectFiles(root);
    }

    static void syncMetadata(Path root, ScanResult result) throws Exception {
        Path configPath = userConfig();
        if (!Files.exists(configPath)) {
            System.out.println(yellow("Local-only scan; connect a repository to sync metadata."));
            return;
        }
        Config config = JSON.readValue(configPath.toFile(), Config.class);
        if (config.token() == null || config.token().isBlank()) {
            System.out.println(yellow("Local-only scan; no CLI token is configured."));
            return;
        }
        if (result.repoName() == null || !result.repoName().equalsIgnoreCase(config.repoName())) {
            System.out.println(yellow("Metadata was not synced: this repository is not the connected project."));
            return;
        }
        List<Map<String, Object>> findings = result.findings().stream().map(finding -> {
            Map<String, Object> metadata = new LinkedHashMap<>();
            metadata.put("filePath", finding.filePath());
            metadata.put("lineNumber", finding.lineNumber());
            metadata.put("language", finding.language());
            metadata.put("severity", finding.severity());
            metadata.put("ruleId", finding.ruleId());
            metadata.put("remediationSummary", finding.remediationSummary());
            return metadata;
        }).toList();
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("repoName", result.repoName());
        payload.put("branch", result.branch());
        payload.put("commitHash", GitRepository.commitHash(root));
        payload.put("scannedFilesCount", result.scannedFilesCount());
        payload.put("securityScore", score(result.findings().size()));
        payload.put("findings", findings);
        HttpRequest request = HttpRequest.newBuilder(URI.create(config.apiUrl() + "/api/cli/scans"))
                .timeout(Duration.ofSeconds(15))
                .header("Authorization", "Bearer " + config.token())
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(JSON.writeValueAsString(payload)))
                .build();
        HttpResponse<String> response = HttpClient.newHttpClient()
                .send(request, HttpResponse.BodyHandlers.ofString());
        if (response.statusCode() < 200 || response.statusCode() >= 300) {
            throw new IOException("Metadata sync failed with HTTP " + response.statusCode());
        }
        System.out.println(green("Metadata synced; no source or snippets were sent."));
    }

    static void saveConfig(Config config) throws IOException {
        Path userConfig = userConfig();
        Files.createDirectories(userConfig.getParent());
        JSON.writeValue(userConfig.toFile(), config);
        try {
            Files.setPosixFilePermissions(userConfig,
                    EnumSet.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE));
        } catch (UnsupportedOperationException ignored) {
            AclFileAttributeView acl = Files.getFileAttributeView(userConfig, AclFileAttributeView.class);
            if (acl == null) throw new IOException("Unable to restrict permissions on " + userConfig);
            UserPrincipal owner = Files.getOwner(userConfig);
            AclEntry ownerAccess = AclEntry.newBuilder()
                    .setType(AclEntryType.ALLOW)
                    .setPrincipal(owner)
                    .setPermissions(EnumSet.allOf(AclEntryPermission.class))
                    .build();
            acl.setAcl(List.of(ownerAccess));
        }
    }

    static void saveScan(Path root, ScanResult result) throws IOException {
        Path cache = root.resolve(".zeroflaw/last-scan.json");
        Files.createDirectories(cache.getParent());
        JSON.writeValue(cache.toFile(), result);
    }

    static ScanResult loadScan(Path root) throws IOException {
        Path cache = root.resolve(".zeroflaw/last-scan.json");
        if (!Files.isRegularFile(cache)) throw new IllegalStateException("No local scan cache. Run `zeroflaw scan` first.");
        return JSON.readValue(cache.toFile(), ScanResult.class);
    }

    static Path userConfig() {
        return Path.of(System.getProperty("zeroflaw.home", System.getProperty("user.home")),
                ".zeroflaw", "config.json");
    }

    static void printScan(ScanResult result) {
        int count = result.findings().size();
        System.out.println(box("ZeroFlaw Local Security Scan"));
        System.out.printf("%-24s %-15s %-12s %-12s%n", "REPOSITORY", "BRANCH", "FILES", "FINDINGS");
        System.out.printf("%-24s %-15s %-12d %-12d%n", trim(result.repoName(), 24),
                trim(result.branch(), 15), result.scannedFilesCount(), count);
        if (count == 0) {
            System.out.println(green("  Clean: no SQL injection findings."));
            return;
        }
        System.out.println();
        System.out.printf("%-4s %-38s %-7s %-9s %-20s%n", "SEV", "FILE", "LINE", "RULE", "SINK");
        for (CliFinding finding : result.findings()) {
            System.out.printf("%-4s %-38s %-7d %-9s %-20s%n",
                    red(finding.severity()), trim(finding.filePath(), 38), finding.lineNumber(),
                    finding.ruleId(), trim(finding.sink(), 20));
            System.out.println("     " + finding.snippet());
            System.out.println(yellow("     Suggested parameterized pattern:"));
            for (String line : finding.parameterizedFix().split("\\R")) System.out.println("       " + line);
        }
        System.out.println(yellow("  Review each recommendation for your database driver and query."));
    }

    static String renderMarkdown(ScanResult result) {
        StringBuilder report = new StringBuilder("# ZeroFlaw Security Audit Report\n\n");
        report.append("| Project | Branch | Timestamp | Score | Grade |\n|---|---|---|---:|:---:|\n");
        report.append("| ").append(md(result.repoName())).append(" | ").append(md(result.branch()))
                .append(" | ").append(result.scannedAt()).append(" | ")
                .append(score(result.findings().size())).append(" | ")
                .append(grade(score(result.findings().size()))).append(" |\n\n");
        report.append("Scanned files: ").append(result.scannedFilesCount())
                .append(" · Findings: ").append(result.findings().size()).append("\n\n");
        report.append("## Severity Summary\n\n| Severity | Count |\n|---|---:|\n");
        report.append("| HIGH | ").append(result.findings().size()).append(" |\n\n## Findings\n");
        for (CliFinding finding : result.findings()) {
            report.append("\n### ").append(md(finding.filePath())).append(':').append(finding.lineNumber())
                    .append(" — ").append(md(finding.ruleId())).append("\n\n")
                    .append("- Language: ").append(md(finding.language())).append("\n")
                    .append("- Sink: ").append(md(finding.sink())).append("\n\n")
                    .append("```").append(languageFence(finding.language())).append('\n')
                    .append(finding.snippet()).append("\n```\n\n")
                    .append("Recommended parameterized pattern:\n\n```")
                    .append(languageFence(finding.language())).append('\n')
                    .append(finding.parameterizedFix()).append("\n```\n");
        }
        return report.toString();
    }

    static String renderHtml(ScanResult result) {
        StringBuilder html = new StringBuilder("""
                <!doctype html><html lang="en"><head><meta charset="utf-8">
                <meta name="viewport" content="width=device-width,initial-scale=1">
                <title>ZeroFlaw Security Audit</title>
                <style>body{font:15px/1.6 system-ui,sans-serif;max-width:1000px;margin:40px auto;padding:0 24px;color:#171923}
                h1{color:#1d4ed8}table{border-collapse:collapse;width:100%;margin:16px 0 28px}
                th,td{border:1px solid #d1d5db;padding:9px;text-align:left}th{background:#eff6ff}
                pre{white-space:pre-wrap;background:#111827;color:#f9fafb;padding:14px;border-radius:6px;overflow-wrap:anywhere}
                .high{color:#b91c1c;font-weight:bold}.meta{color:#4b5563}</style></head><body>
                """);
        html.append("<h1>ZeroFlaw Security Audit Report</h1><p class=\"meta\">Project: ")
                .append(escape(result.repoName())).append(" · Branch: ").append(escape(result.branch()))
                .append(" · Scan: ").append(escape(result.scannedAt().toString()))
                .append("</p><h2>Score: ").append(score(result.findings().size())).append("/100 (")
                .append(grade(score(result.findings().size()))).append(")</h2><table><tr><th>Severity</th><th>Findings</th></tr>")
                .append("<tr><td>HIGH</td><td>").append(result.findings().size())
                .append("</td></tr></table><h2>File and line breakdown</h2>");
        for (CliFinding finding : result.findings()) {
            html.append("<article><h3>").append(escape(finding.filePath())).append(':')
                    .append(finding.lineNumber()).append(" <span class=\"high\">")
                    .append(escape(finding.severity())).append("</span></h3><p>")
                    .append(escape(finding.remediationSummary())).append("</p><pre>")
                    .append(escape(finding.snippet())).append("</pre><h4>Parameterized query pattern</h4><pre>")
                    .append(escape(finding.parameterizedFix())).append("</pre></article>");
        }
        return html.append("</body></html>").toString();
    }

    static void writePdf(ScanResult result, Path output) throws IOException {
        PdfCanvas canvas = new PdfCanvas();
        canvas.startPage();
        canvas.heading("Executive Summary");
        canvas.metadata(result);
        canvas.heading("Severity Summary");
        canvas.severitySummary(result.findings());
        canvas.heading("Detailed Findings");
        if (result.findings().isEmpty()) {
            canvas.paragraph("No findings were reported.", 90, "F1", 10, PdfCanvas.DARK);
        } else {
            for (int index = 0; index < result.findings().size(); index++) {
                canvas.finding(index + 1, result.findings().get(index));
            }
        }
        Files.write(output, serializePdf(canvas.finish()));
    }

    private static byte[] serializePdf(List<String> pageStreams) throws IOException {
        int objectCount = 5 + pageStreams.size() * 2;
        List<byte[]> objects = new ArrayList<>(objectCount + 1);
        objects.add(null);
        for (int i = 0; i < objectCount; i++) objects.add(null);
        objects.set(1, ascii("<< /Type /Catalog /Pages 2 0 R >>"));

        StringBuilder kids = new StringBuilder("[");
        for (int index = 0; index < pageStreams.size(); index++) {
            kids.append(6 + index * 2).append(" 0 R ");
        }
        kids.append(']');
        objects.set(2, ascii("<< /Type /Pages /Kids " + kids
                + " /Count " + pageStreams.size() + " >>"));
        objects.set(3, ascii("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica "
                + "/Encoding /WinAnsiEncoding >>"));
        objects.set(4, ascii("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold "
                + "/Encoding /WinAnsiEncoding >>"));
        objects.set(5, ascii("<< /Type /Font /Subtype /Type1 /BaseFont /Courier "
                + "/Encoding /WinAnsiEncoding >>"));

        for (int index = 0; index < pageStreams.size(); index++) {
            int pageObject = 6 + index * 2;
            int contentObject = pageObject + 1;
            objects.set(pageObject, ascii("<< /Type /Page /Parent 2 0 R "
                    + "/MediaBox [0 0 595 842] "
                    + "/Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> "
                    + "/Contents " + contentObject + " 0 R >>"));
            byte[] stream = ascii(pageStreams.get(index));
            ByteArrayOutputStream content = new ByteArrayOutputStream();
            content.write(ascii("<< /Length " + stream.length + " >>\nstream\n"));
            content.write(stream);
            content.write(ascii("\nendstream"));
            objects.set(contentObject, content.toByteArray());
        }

        ByteArrayOutputStream pdf = new ByteArrayOutputStream();
        pdf.write(ascii("%PDF-1.4\n"));
        long[] offsets = new long[objects.size()];
        for (int objectId = 1; objectId < objects.size(); objectId++) {
            offsets[objectId] = pdf.size();
            pdf.write(ascii(objectId + " 0 obj\n"));
            pdf.write(objects.get(objectId));
            pdf.write(ascii("\nendobj\n"));
        }
        long xrefOffset = pdf.size();
        pdf.write(ascii("xref\n0 " + objects.size() + "\n"));
        pdf.write(ascii("0000000000 65535 f \n"));
        for (int objectId = 1; objectId < objects.size(); objectId++) {
            pdf.write(ascii(String.format(Locale.ROOT, "%010d 00000 n \n", offsets[objectId])));
        }
        pdf.write(ascii("trailer\n<< /Size " + objects.size() + " /Root 1 0 R >>\n"
                + "startxref\n" + xrefOffset + "\n%%EOF\n"));
        return pdf.toByteArray();
    }

    private static byte[] ascii(String value) {
        return value.getBytes(StandardCharsets.US_ASCII);
    }

    private static String pdfLiteral(String value) {
        String text = pdfText(value);
        StringBuilder escaped = new StringBuilder(text.length());
        for (int i = 0; i < text.length(); i++) {
            char character = text.charAt(i);
            if (character == '(' || character == ')' || character == '\\') {
                escaped.append('\\').append(character);
            } else {
                escaped.append(character);
            }
        }
        return escaped.toString();
    }

    private static String pdfText(String value) {
        StringBuilder text = new StringBuilder(value.length());
        for (int i = 0; i < value.length(); i++) {
            char character = value.charAt(i);
            if (character == '\t') {
                text.append("    ");
            } else if (character >= 32 && character <= 126) {
                text.append(character);
            } else {
                text.append('?');
            }
        }
        return text.toString();
    }

    private static List<String> wrapPdfText(String value, int maxCharacters) {
        List<String> lines = new ArrayList<>();
        for (String sourceLine : (value == null ? "" : value).split("\\R", -1)) {
            String remaining = pdfText(sourceLine);
            if (remaining.isEmpty()) {
                lines.add("");
                continue;
            }
            while (remaining.length() > maxCharacters) {
                int split = remaining.lastIndexOf(' ', maxCharacters);
                if (split <= 0) split = maxCharacters;
                lines.add(remaining.substring(0, split));
                remaining = remaining.substring(split).stripLeading();
            }
            lines.add(remaining);
        }
        return lines;
    }

    private static String pdfValue(String value) {
        return value == null || value.isBlank() ? "(none)" : value;
    }

    private static final class PdfCanvas {
        private static final float PAGE_WIDTH = 595;
        private static final float LEFT = 42;
        private static final float CONTENT_WIDTH = PAGE_WIDTH - LEFT * 2;
        private static final float BOTTOM = 52;
        private static final String BLUE = "0.114 0.306 0.847";
        private static final String DARK = "0.08 0.09 0.12";
        private static final String GRAY = "0.28 0.30 0.34";
        private static final String LIGHT = "0.95 0.96 0.98";
        private static final String BORDER = "0.76 0.79 0.84";
        private static final String WHITE = "1 1 1";

        private final List<String> pages = new ArrayList<>();
        private StringBuilder stream;
        private float y;
        private int pageNumber;

        private void startPage() {
            pageNumber++;
            stream = new StringBuilder();
            if (pageNumber == 1) {
                rectangle(0, 770, PAGE_WIDTH, 72, BLUE, null);
                text("F2", 18, LEFT, 808, WHITE, "ZeroFlaw Security Audit Report");
                text("F1", 9, LEFT, 787, WHITE, "EXECUTIVE SECURITY AUDIT");
                y = 750;
            } else {
                rectangle(0, 804, PAGE_WIDTH, 38, BLUE, null);
                text("F2", 11, LEFT, 818, WHITE, "ZeroFlaw Security Audit Report");
                text("F1", 8, 460, 818, WHITE, "CONTINUED");
                y = 784;
            }
        }

        private List<String> finish() {
            finishPage();
            return List.copyOf(pages);
        }

        private void finishPage() {
            if (stream == null) return;
            line(LEFT, 40, PAGE_WIDTH - LEFT, 40, BORDER);
            text("F1", 7, LEFT, 26, GRAY, "ZeroFlaw Local Security Audit");
            text("F1", 7, PAGE_WIDTH - LEFT - 42, 26, GRAY, "Page " + pageNumber);
            pages.add(stream.toString());
            stream = null;
        }

        private void ensureSpace(float height) {
            if (y - height < BOTTOM) {
                finishPage();
                startPage();
            }
        }

        private void heading(String title) {
            ensureSpace(28);
            text("F2", 12, LEFT, y, BLUE, title);
            y -= 18;
            line(LEFT, y + 5, PAGE_WIDTH - LEFT, y + 5, BORDER);
            y -= 8;
        }

        private void metadata(ScanResult result) {
            String score = score(result.findings().size()) + "/100 ("
                    + grade(score(result.findings().size())) + ")";
            String[][] rows = {
                    {"Repository Name", pdfValue(result.repoName()),
                            "Branch", pdfValue(result.branch())},
                    {"Scan Timestamp", result.scannedAt().toString(),
                            "Files Scanned", Integer.toString(result.scannedFilesCount())},
                    {"Security Score & Grade", score,
                            "Total Findings", Integer.toString(result.findings().size())}
            };
            float cellWidth = CONTENT_WIDTH / 2;
            for (String[] row : rows) {
                List<String> leftLines = wrapPdfText(row[1], 42);
                List<String> rightLines = wrapPdfText(row[3], 42);
                int valueLines = Math.max(leftLines.size(), rightLines.size());
                float height = 23 + valueLines * 11;
                ensureSpace(height + 6);
                float top = y;
                drawMetadataCell(LEFT, top - height, cellWidth, height, row[0], leftLines);
                drawMetadataCell(LEFT + cellWidth, top - height, cellWidth, height,
                        row[2], rightLines);
                y = top - height - 6;
            }
            y -= 4;
        }

        private void drawMetadataCell(float x, float bottom, float width, float height,
                                      String label, List<String> valueLines) {
            rectangle(x, bottom, width, height, LIGHT, BORDER);
            text("F2", 7, x + 8, bottom + height - 10, GRAY, label.toUpperCase(Locale.ROOT));
            for (int index = 0; index < valueLines.size(); index++) {
                text("F3", 9, x + 8, bottom + height - 22 - index * 11, DARK,
                        valueLines.get(index));
            }
        }

        private void severitySummary(List<CliFinding> findings) {
            long high = findings.stream().filter(f -> "HIGH".equalsIgnoreCase(f.severity())).count();
            long medium = findings.stream().filter(f -> "MEDIUM".equalsIgnoreCase(f.severity())).count();
            long low = findings.stream().filter(f -> "LOW".equalsIgnoreCase(f.severity())).count();
            String[] labels = {"Severity", "HIGH", "MEDIUM", "LOW", "TOTAL"};
            String[] counts = {"Count", Long.toString(high), Long.toString(medium),
                    Long.toString(low), Integer.toString(findings.size())};
            float columnWidth = CONTENT_WIDTH / labels.length;
            float rowHeight = 24;
            ensureSpace(rowHeight * 2 + 8);
            float top = y;
            for (int column = 0; column < labels.length; column++) {
                float x = LEFT + column * columnWidth;
                rectangle(x, top - rowHeight, columnWidth, rowHeight, BLUE, WHITE);
                text("F2", 8, x + 7, top - 15, WHITE, labels[column]);
                rectangle(x, top - rowHeight * 2, columnWidth, rowHeight, LIGHT, BORDER);
                text("F1", 9, x + 7, top - rowHeight - 15, DARK, counts[column]);
            }
            y = top - rowHeight * 2 - 12;
        }

        private void finding(int number, CliFinding finding) {
            gap(4);
            String severityColor = switch (finding.severity() == null
                    ? "" : finding.severity().toUpperCase(Locale.ROOT)) {
                case "HIGH", "CRITICAL" -> "0.75 0.12 0.12";
                case "MEDIUM" -> "0.70 0.36 0.05";
                case "LOW" -> "0.05 0.48 0.36";
                default -> GRAY;
            };
            paragraph("Finding " + number + " - " + pdfValue(finding.severity()),
                    88, "F2", 11, severityColor);
            paragraph("File Path: " + pdfValue(finding.filePath()),
                    88, "F1", 9, DARK);
            paragraph("Line Number: " + finding.lineNumber(),
                    88, "F1", 9, DARK);
            paragraph("Rule ID: " + pdfValue(finding.ruleId()),
                    88, "F1", 9, DARK);
            paragraph("Sink: " + pdfValue(finding.sink()),
                    88, "F1", 9, DARK);
            paragraph("Vulnerable Snippet:", 88, "F2", 9, DARK);
            paragraph(pdfValue(finding.snippet()), 94, "F3", 8, GRAY);
            paragraph("Parameterized Query Remediation:", 88, "F2", 9, DARK);
            paragraph(pdfValue(finding.parameterizedFix()), 94, "F3", 8, GRAY);
            gap(5);
            line(LEFT, y, PAGE_WIDTH - LEFT, y, BORDER);
            gap(10);
        }

        private void paragraph(String value, int maxCharacters, String font,
                               float size, String color) {
            float leading = size + 4;
            for (String line : wrapPdfText(value, maxCharacters)) {
                ensureSpace(leading);
                text(font, size, LEFT, y, color, line);
                y -= leading;
            }
        }

        private void gap(float amount) {
            y -= amount;
            ensureSpace(0);
        }

        private void text(String font, float size, float x, float y,
                          String color, String value) {
            stream.append("BT /").append(font).append(' ').append(size)
                    .append(" Tf ").append(color).append(" rg ")
                    .append(x).append(' ').append(y).append(" Td (")
                    .append(pdfLiteral(value)).append(") Tj ET\n");
        }

        private void rectangle(float x, float bottom, float width, float height,
                               String fill, String stroke) {
            stream.append(fill).append(" rg ")
                    .append(x).append(' ').append(bottom).append(' ')
                    .append(width).append(' ').append(height).append(" re f\n");
            if (stroke != null) {
                stream.append(stroke).append(" RG ")
                        .append(x).append(' ').append(bottom).append(' ')
                        .append(width).append(' ').append(height).append(" re S\n");
            }
        }

        private void line(float x1, float y1, float x2, float y2, String color) {
            stream.append(color).append(" RG ")
                    .append(x1).append(' ').append(y1).append(" m ")
                    .append(x2).append(' ').append(y2).append(" l S\n");
        }
    }

    static String fixFor(SupportedLanguage language) {
        return switch (language) {
            case JAVA -> """
                    String sql = "SELECT * FROM table_name WHERE id = ?";
                    PreparedStatement statement = connection.prepareStatement(sql);
                    statement.setObject(1, id);""";
            case PYTHON -> """
                    cursor.execute(
                        "SELECT * FROM table_name WHERE id = %s",
                        (id,)
                    )""";
            case JAVASCRIPT, TYPESCRIPT -> """
                    const sql = "SELECT * FROM table_name WHERE id = ?";
                    await db.query(sql, [id]);""";
            case PHP -> """
                    $statement = $pdo->prepare("SELECT * FROM table_name WHERE id = :id");
                    $statement->execute(['id' => $id]);""";
            case CSHARP -> """
                    command.CommandText = "SELECT * FROM table_name WHERE id = @id";
                    command.Parameters.AddWithValue("@id", id);""";
            case GO -> """
                    rows, err := db.Query("SELECT * FROM table_name WHERE id = $1", id)""";
            default -> "Use a prepared statement with bound values.";
        };
    }

    static int score(int count) {
        return Math.max(0, 100 - count * 15);
    }

    static String grade(int score) {
        if (score >= 90) return "A";
        if (score >= 80) return "B";
        if (score >= 70) return "C";
        if (score >= 60) return "D";
        return "F";
    }

    static String escape(String text) {
        return text == null ? "" : text.replace("&", "&amp;").replace("<", "&lt;")
                .replace(">", "&gt;").replace("\"", "&quot;").replace("'", "&#39;");
    }

    static String md(String text) {
        return text == null ? "" : text.replace("|", "\\|").replace("\n", " ");
    }

    private static String languageFence(String language) {
        return switch (language.toUpperCase(Locale.ROOT)) {
            case "JAVASCRIPT" -> "javascript";
            case "TYPESCRIPT" -> "typescript";
            case "CSHARP" -> "csharp";
            case "PYTHON" -> "python";
            case "PHP" -> "php";
            case "GO" -> "go";
            default -> "java";
        };
    }

    private static String trim(String value, int maxLength) {
        if (value == null) return "";
        return value.length() <= maxLength ? value : value.substring(0, maxLength - 1) + "…";
    }

    private static Map<?, ?> postJson(HttpClient client, String url, Object payload) throws Exception {
        HttpRequest request = HttpRequest.newBuilder(URI.create(url)).timeout(Duration.ofSeconds(10))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(JSON.writeValueAsString(payload))).build();
        HttpResponse<String> response = client.send(request, HttpResponse.BodyHandlers.ofString());
        if (response.statusCode() < 200 || response.statusCode() >= 300) {
            throw new IOException("Device authorization request failed with HTTP " + response.statusCode());
        }
        return JSON.readValue(response.body(), Map.class);
    }

    private static String requiredString(Map<?, ?> data, String key) {
        Object value = data.get(key);
        if (!(value instanceof String text) || text.isBlank()) {
            throw new IllegalStateException("Device authorization response omitted " + key);
        }
        return text;
    }

    private static long number(Object value, long fallback) {
        return value instanceof Number number ? number.longValue() : fallback;
    }

    private static String red(String text) { return "\u001B[31m" + text + "\u001B[0m"; }
    private static String green(String text) { return "\u001B[32m" + text + "\u001B[0m"; }
    private static String yellow(String text) { return "\u001B[33m" + text + "\u001B[0m"; }
    private static String bold(String text) { return "\u001B[1m" + text + "\u001B[0m"; }
    private static String box(String title) { return "┌─ " + title + " " + "─".repeat(Math.max(1, 42 - title.length())) + "┐"; }

    public record Config(String apiUrl, String token, String repoName, String repoUrl,
                         String branch, Instant connectedAt) {}

    public record ScanResult(String scanId, String repoName, String branch, Instant scannedAt,
                             int scannedFilesCount, List<CliFinding> findings) {
        public ScanResult {
            findings = List.copyOf(findings);
        }
    }

    public record CliFinding(String filePath, int lineNumber, int column, String language,
                             String severity, String ruleId, String sink,
                             String vulnerableExpression, String snippet,
                             String parameterizedFix, String remediationSummary) {}

    public record GitRepository(String slug, String remoteUrl, String branch) {
        static GitRepository detect(Path workingDirectory) throws Exception {
            GitRepository repository = inspect(workingDirectory);
            if (repository.slug() == null || repository.remoteUrl() == null) {
                throw new IllegalStateException("Git origin must identify a GitHub owner/repository URL");
            }
            return repository;
        }

        static GitRepository inspect(Path workingDirectory) throws Exception {
            String remote = git(workingDirectory, "remote", "get-url", "origin");
            String branch = git(workingDirectory, "rev-parse", "--abbrev-ref", "HEAD");
            Matcher matcher = REPOSITORY_SLUG.matcher(remote == null ? "" : remote);
            String slug = matcher.find() ? matcher.group(1) : null;
            return new GitRepository(slug, remote,
                    branch == null || branch.isBlank() ? "unknown" : branch);
        }

        static String commitHash(Path root) throws Exception {
            String commit = git(root, "rev-parse", "HEAD");
            return commit == null ? "" : commit;
        }

        private static String git(Path root, String... args) throws Exception {
            List<String> command = new ArrayList<>();
            command.add("git");
            command.addAll(List.of(args));
            Process process = new ProcessBuilder(command).directory(root.toFile())
                    .redirectErrorStream(true).start();
            if (!process.waitFor(5, java.util.concurrent.TimeUnit.SECONDS)) {
                process.destroyForcibly();
                throw new IOException("Git command timed out: " + String.join(" ", command));
            }
            String output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8).strip();
            if (process.exitValue() != 0) return null;
            return output;
        }
    }
}
