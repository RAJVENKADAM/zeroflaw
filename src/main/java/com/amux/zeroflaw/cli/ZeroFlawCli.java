package com.amux.zeroflaw.cli;

import com.amux.zeroflaw.model.FindingDetail;
import com.amux.zeroflaw.model.ScanRecord;
import com.amux.zeroflaw.model.VulnerabilityReport;
import com.amux.zeroflaw.report.pdf.PdfReportService;
import com.amux.zeroflaw.security.RawFinding;
import com.amux.zeroflaw.security.SupportedLanguage;
import com.amux.zeroflaw.security.sqli.TreeSitterSqliAnalyzer;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;
import picocli.CommandLine.Parameters;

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
        List<FindingDetail> details = result.findings().stream().map(finding ->
                new FindingDetail(finding.lineNumber(), finding.column(), finding.sink(),
                        finding.ruleId(), finding.severity(), finding.remediationSummary(),
                        "No exploit payload is stored in this local report.",
                        finding.parameterizedFix(), finding.filePath())).toList();
        String id = result.scanId();
        ScanRecord record = new ScanRecord(id, null, null, "SQLI_GUARD", "MULTI",
                ScanRecord.InputType.REPOSITORY,
                result.findings().isEmpty() ? ScanRecord.Status.SAFE : ScanRecord.Status.VULNERABLE,
                result.findings().size(), 0, result.scannedAt(), result.repoName(),
                result.branch(), null, result.scannedFilesCount(),
                result.findings().stream().map(CliFinding::filePath).distinct().toList(),
                null, score(result.findings().size()), List.of());
        VulnerabilityReport report = new VulnerabilityReport(UUID.randomUUID().toString(), id,
                result.findings().size() + " SQL injection finding(s) require review.",
                details, "local-only", result.scannedAt(), result.repoName(), result.scannedFilesCount());
        Files.write(output, new PdfReportService().generateCli(id, record, report));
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
