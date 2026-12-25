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
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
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
            long scanStarted = System.nanoTime();
            System.out.printf("[ZeroFlaw by AMUX] Discovered %d source files. Starting local AST & taint analysis...%n",
                    files.size());
            boolean interactive = System.console() != null;
            int processedFiles = 0;
            TreeSitterSqliAnalyzer analyzer = new TreeSitterSqliAnalyzer();
            for (Path sourceFile : files) {
                long size = Files.size(sourceFile);
                if (size > MAX_FILE_BYTES) {
                    System.err.println("Skipped large file: " + relativePath(projectRoot, sourceFile));
                    processedFiles++;
                    renderProgress(projectRoot, sourceFile, processedFiles, files.size(),
                            scanStarted, findings.size(), interactive);
                    continue;
                }
                String source = Files.readString(sourceFile, StandardCharsets.UTF_8);
                SupportedLanguage language = SupportedLanguage.fromFileName(sourceFile.getFileName().toString());
                List<String> sourceLines = source.lines().toList();
                for (RawFinding finding : analyzer.analyze(source, language)) {
                    if (range != null && (finding.line() < range[0] || finding.line() > range[1])) continue;
                    String relativePath = sourceFile.startsWith(projectRoot)
                            ? projectRoot.relativize(sourceFile).toString().replace('\\', '/')
                            : sourceFile.getFileName().toString();
                    String snippet = finding.line() > 0 && finding.line() <= sourceLines.size()
                            ? sourceLines.get(finding.line() - 1) : finding.vulnerableExpression();
                    findings.add(new CliFinding(relativePath, finding.line(), finding.column(),
                            language.name(), "HIGH", finding.ruleId(), finding.sink(),
                            finding.vulnerableExpression(), snippet, fixFor(language),
                            "Use parameterized SQL with bound values."));
                }
                scannedFiles++;
                processedFiles++;
                source = null;
                renderProgress(projectRoot, sourceFile, processedFiles, files.size(),
                        scanStarted, findings.size(), interactive);
            }
            if (interactive) System.out.print("\r" + " ".repeat(110) + "\r");
            long elapsedMillis = Duration.ofNanos(System.nanoTime() - scanStarted).toMillis();
            System.out.printf("[ZeroFlaw by AMUX] Scan complete: %d files analyzed in %.1fs.%n",
                    scannedFiles, elapsedMillis / 1000.0);

            GitRepository repo = GitRepository.inspect(projectRoot);
            ScanResult result = new ScanResult(UUID.randomUUID().toString(),
                    repo.slug(), repo.branch(), Instant.now(), scannedFiles, findings, elapsedMillis);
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

        private static void renderProgress(Path root, Path file, int processed, int total,
                                           long started, int findings, boolean interactive) {
            if (!interactive && processed % 25 != 0 && processed != total) return;
            int percent = total == 0 ? 100 : processed * 100 / total;
            int filled = total == 0 ? 20 : processed * 20 / total;
            String bar = "[" + "#".repeat(filled) + "-".repeat(20 - filled) + "]";
            double elapsed = (System.nanoTime() - started) / 1_000_000_000.0;
            String relative = relativePath(root, file);
            String[] spinnerFrames = {"|", "/", "-", "\\"};
            String spinner = spinnerFrames[processed % spinnerFrames.length];
            String prefix = spinner + " " + bar + " " + percent + "% [" + processed + "/" + total + "] | "
                    + String.format(Locale.ROOT, "%.1fs", elapsed) + " | Findings: " + findings
                    + " | Scanning: ";
            int pathLimit = Math.max(12, 108 - prefix.length());
            String line = prefix + truncatePath(relative, pathLimit);
            if (interactive) {
                System.out.printf("\r%-110s", line);
            } else {
                System.out.println(line);
            }
        }

        private static String relativePath(Path root, Path file) {
            return (file.startsWith(root) ? root.relativize(file) : file.getFileName())
                    .toString().replace('\\', '/');
        }

        private static String truncatePath(String path, int maxLength) {
            if (path.length() <= maxLength) return path;
            if (maxLength <= 3) return path.substring(path.length() - maxLength);
            return "..." + path.substring(path.length() - maxLength + 3);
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
        int securityScore = score(count);
        System.out.println(box("ZeroFlaw Security Scan by AMUX"));
        System.out.println("Tool       : ZeroFlaw CLI by AMUX");
        System.out.println("Repository : " + valueOrNone(result.repoName()));
        System.out.println("Branch     : " + valueOrNone(result.branch()));
        System.out.printf(Locale.ROOT, "Scanned    : %d files (%.1fs)%n",
                result.scannedFilesCount(), result.scanDurationMillis() / 1000.0);
        System.out.println("Findings   : " + count + " issues");
        System.out.println("Score      : " + securityScore + "/100 (Grade " + grade(securityScore) + ")");
        if (count == 0) {
            System.out.println("+----------------------------------------------------------------------+");
            System.out.println("[PASS] Zero SQL Injection vulnerabilities detected. Verified by ZeroFlaw (AMUX).");
            System.out.println("+----------------------------------------------------------------------+");
            return;
        }
        for (CliFinding finding : result.findings()) {
            System.out.println();
            System.out.println("+----------------------------------------------------------------------+");
            System.out.printf("| [%s] RULE: %s | SINK: %s%n",
                    valueOrNone(finding.severity()), valueOrNone(finding.ruleId()),
                    valueOrNone(finding.sink()));
            System.out.println("+----------------------------------------------------------------------+");
            System.out.println("  File     : " + valueOrNone(finding.filePath())
                    + " (Line " + finding.lineNumber() + ")");
            printWrapped("Issue", "Untrusted input may influence SQL executed by "
                    + valueOrNone(finding.sink())
                    + " without parameterized bindings, allowing query logic to be altered.");
            System.out.println("  Code     :");
            String[] codeLines = valueOrNone(finding.snippet()).split("\\R", -1);
            for (int line = 0; line < codeLines.length; line++) {
                System.out.println("    " + (line == 0 ? finding.lineNumber() : "      ")
                        + " | " + codeLines[line]);
            }
            System.out.println("  Fix      : Replace dynamic query building with a parameterized statement:");
            for (String line : valueOrNone(finding.parameterizedFix()).split("\\R", -1)) {
                System.out.println("    " + line);
            }
        }
        System.out.println();
        System.out.println("Review each recommendation for your database driver and query.");
    }

    private static void printWrapped(String label, String value) {
        int width = 78;
        String prefix = "  " + label + "    : ";
        String continuation = "               ";
        String line = prefix;
        for (String word : value.split("\\s+")) {
            if (line.length() > prefix.length() && line.length() + 1 + word.length() > width) {
                System.out.println(line);
                line = continuation + word;
            } else {
                line += (line.length() > prefix.length() ? " " : "") + word;
            }
        }
        System.out.println(line);
    }

    private static String valueOrNone(String value) {
        return value == null || value.isBlank() ? "(none)" : value;
    }

    static String renderMarkdown(ScanResult result) {
        StringBuilder report = new StringBuilder("# ZeroFlaw Security Audit Report\n\n");
        report.append("| Project | Branch | Timestamp | Score | Grade |\n|---|---|---|---:|:---:|\n");
        report.append("| ").append(md(result.repoName())).append(" | ").append(md(result.branch()))
                .append(" | ").append(result.scannedAt()).append(" | ")
                .append(score(result.findings().size())).append(" | ")
                .append(grade(score(result.findings().size()))).append(" |\n\n");
        report.append("Scanned files: ").append(result.scannedFilesCount())
                .append(" | Findings: ").append(result.findings().size()).append("\n\n");
        report.append("## Severity Summary\n\n| Severity | Count |\n|---|---:|\n");
        report.append("| HIGH | ").append(result.findings().size()).append(" |\n\n## Findings\n");
        for (CliFinding finding : result.findings()) {
            report.append("\n### ").append(md(finding.filePath())).append(':').append(finding.lineNumber())
                    .append(" - ").append(md(finding.ruleId())).append("\n\n")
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
        int findings = result.findings().size();
        int securityScore = score(findings);
        boolean clean = findings == 0;
        String status = clean ? "VERIFIED CLEAN - ZERO SQLI FLAWS"
                : "ACTION REQUIRED - REMEDIATION REPORT";
        StringBuilder html = new StringBuilder("""
                <!doctype html><html lang="en"><head><meta charset="utf-8">
                <meta name="viewport" content="width=device-width,initial-scale=1">
                <title>ZeroFlaw by AMUX | Application Security Audit Certificate</title>
                <style>
                :root{color-scheme:light;--navy:#0B1120;--indigo:#4F46E5;--gold:#D97706;--ink:#172033;--muted:#64748B}
                *{box-sizing:border-box}body{margin:0;padding:32px;background:#E9EDF5;color:var(--ink);font:15px/1.55 Inter,Segoe UI,Arial,sans-serif}
                .page{position:relative;max-width:1050px;margin:0 auto 28px;padding:20px;background:#fff;box-shadow:0 18px 55px #0b112033}
                .frame{border:7px solid var(--navy);padding:6px}.inner{border:2px solid var(--indigo);min-height:720px}
                .certificate{border-color:var(--gold)}.banner{display:flex;justify-content:space-between;gap:24px;padding:30px 34px;background:var(--navy);color:#fff}
                .brand{font-size:30px;line-height:1;font-weight:850;letter-spacing:.13em}.powered{margin-top:9px;font-size:11px;letter-spacing:.25em;color:#C7D2FE}
                .badge{text-align:right;font-size:13px;font-weight:750;letter-spacing:.12em}.badge small{display:block;margin-top:8px;font-weight:400;letter-spacing:0;color:#CBD5E1}
                .body{padding:30px 38px}.statement{max-width:760px;margin:0 auto 25px;text-align:center;color:#475569;font-size:15px}
                .repo{text-align:center;font-size:30px;line-height:1.2;overflow-wrap:anywhere;margin:8px 0}.branch{text-align:center;color:var(--muted);margin:8px 0 18px}
                .status{width:max-content;max-width:100%;margin:0 auto 28px;padding:9px 16px;border-radius:999px;color:#fff;text-align:center;font-size:12px;font-weight:800;letter-spacing:.05em}
                .clean{background:#059669}.action{background:#B45309}
                .cards{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px;margin:25px 0}
                .card{min-height:112px;padding:16px 12px;border:1px solid #CBD5E1;border-top:4px solid var(--indigo);background:#F8FAFC;text-align:center}
                .card label{display:block;font-size:10px;font-weight:800;letter-spacing:.1em;color:var(--muted)}.value{display:block;margin-top:10px;font-size:22px;font-weight:800}
                .sub{display:block;color:var(--muted);font-size:12px}.section-title{margin:28px 0 10px;font-size:14px;letter-spacing:.08em}
                table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:10px;border-bottom:1px solid #E2E8F0}th{background:var(--navy);color:#fff;font-size:11px;letter-spacing:.08em}
                tbody tr:nth-child(even){background:#F8FAFC}.seal{margin:26px 0 4px;padding:16px;border:1px solid #CBD5E1;text-align:center;color:#475569;font-size:12px}
                .finding{margin:20px 0;padding:18px;border:1px solid #CBD5E1;border-radius:10px;break-inside:avoid;background:#fff}
                .finding-head{margin:-18px -18px 14px;padding:12px 16px;background:var(--navy);color:white;border-radius:9px 9px 0 0;font-weight:750}
                .field{margin:9px 0;overflow-wrap:anywhere}.field strong{color:#334155}.impact{white-space:pre-wrap}
                pre{margin:8px 0 12px;padding:13px;border-radius:6px;white-space:pre-wrap;overflow-wrap:anywhere;font:12px/1.5 ui-monospace,SFMono-Regular,Consolas,monospace}
                .vulnerable{background:#FEF2F2;color:#7F1D1D}.fix{background:#ECFDF5;color:#064E3B}
                .footer{margin-top:24px;padding:12px;border-top:1px solid #CBD5E1;text-align:center;color:var(--muted);font-size:11px}
                @media(max-width:720px){body{padding:10px}.page{padding:9px}.frame{border-width:4px}.banner{padding:22px;display:block}.badge{text-align:left;margin-top:20px}
                .body{padding:20px 16px}.cards{grid-template-columns:repeat(2,minmax(0,1fr))}.repo{font-size:23px}}
                @media print{body{padding:0;background:white}.page{max-width:none;margin:0;padding:0;box-shadow:none;page-break-after:always}.page:last-child{page-break-after:auto}
                .finding{break-inside:avoid}.inner{min-height:0}}
                </style></head><body>
                """);
        html.append("<main class=\"page\"><div class=\"frame certificate\"><div class=\"inner\">")
                .append("<header class=\"banner\"><div><div class=\"brand\">ZEROFLAW</div>")
                .append("<div class=\"powered\">POWERED BY AMUX</div></div><div class=\"badge\">CERTIFICATE OF SECURITY AUDIT")
                .append("<small>Audit ID: ").append(escape(auditId(result))).append("<br>UTC: ")
                .append(escape(DateTimeFormatter.ISO_INSTANT.format(result.scannedAt()))).append("</small></div></header>")
                .append("<section class=\"body\"><p class=\"statement\">This certifies that the application repository below underwent local static AST &amp; taint-flow SQL Injection security verification using the ZeroFlaw Engine by AMUX.</p>")
                .append("<h1 class=\"repo\">").append(escape(valueOrNone(result.repoName()))).append("</h1>")
                .append("<p class=\"branch\">Branch: ").append(escape(valueOrNone(result.branch()))).append("</p>")
                .append("<div class=\"status ").append(clean ? "clean" : "action").append("\">")
                .append(status).append("</div><div class=\"cards\">")
                .append("<div class=\"card\"><label>SECURITY GRADE</label><span class=\"value\">")
                .append(grade(securityScore)).append("</span><span class=\"sub\">").append(securityScore).append("/100</span></div>")
                .append("<div class=\"card\"><label>FILES ANALYZED</label><span class=\"value\">")
                .append(result.scannedFilesCount()).append("</span><span class=\"sub\">Source Files</span></div>")
                .append("<div class=\"card\"><label>SQLI VULNERABILITIES</label><span class=\"value\">")
                .append(findings).append("</span><span class=\"sub\">Detected</span></div>")
                .append("<div class=\"card\"><label>ENGINE COVERAGE</label><span class=\"value\">7</span><span class=\"sub\">Language AST + Taint</span></div></div>")
                .append("<h2 class=\"section-title\">SEVERITY BREAKDOWN</h2><table><thead><tr><th>Severity</th><th>Count</th><th>Status</th></tr></thead><tbody>");
        for (String severity : List.of("CRITICAL", "HIGH", "MEDIUM", "LOW")) {
            long count = result.findings().stream()
                    .filter(finding -> severity.equalsIgnoreCase(finding.severity())).count();
            html.append("<tr><td>").append(severity).append("</td><td>").append(count)
                    .append("</td><td>").append(count == 0 ? "None detected" : "Review required")
                    .append("</td></tr>");
        }
        html.append("<tr><td><strong>TOTAL</strong></td><td><strong>").append(findings)
                .append("</strong></td><td>").append(findings == 0 ? "Verified clean" : "Remediation required")
                .append("</td></tr></tbody></table><div class=\"seal\">Verified Locally with Zero Code Retention | ZeroFlaw Security Engine by AMUX</div>")
                .append("<div class=\"footer\">ZeroFlaw by AMUX | Official Application Security Audit | Page 1 of ")
                .append(findings + 1).append("</div></section></div></div></main>");
        for (int index = 0; index < result.findings().size(); index++) {
            CliFinding finding = result.findings().get(index);
            html.append("<article class=\"page\"><div class=\"frame\"><div class=\"inner dossier\">")
                    .append("<h2 class=\"section-title\">DETAILED REMEDIATION DOSSIER</h2><section class=\"finding\"><div class=\"finding-head\">")
                    .append(escape(valueOrNone(finding.severity()))).append(" | Rule: ")
                    .append(escape(valueOrNone(finding.ruleId()))).append(" | Sink: ")
                    .append(escape(valueOrNone(finding.sink()))).append("</div><div class=\"field\"><strong>File:</strong> ")
                    .append(escape(valueOrNone(finding.filePath()))).append(" (Line ")
                    .append(finding.lineNumber()).append(")</div><div class=\"field impact\"><strong>Impact:</strong> ")
                    .append(escape(issueExplanation(finding))).append("</div><div class=\"field\"><strong>Vulnerable Code</strong></div><pre class=\"vulnerable\">")
                    .append(escape(valueOrNone(finding.snippet()))).append("</pre><div class=\"field\"><strong>Parameterized Fix</strong></div><pre class=\"fix\">")
                    .append(escape(valueOrNone(finding.parameterizedFix()))).append("</pre></section>")
                    .append("<div class=\"footer\">ZeroFlaw by AMUX | Official Application Security Audit | Page ")
                    .append(index + 2).append(" of ").append(findings + 1).append("</div>")
                    .append("</div></div></article>");
        }
        return html.append("</body></html>").toString();
    }

    static void writePdf(ScanResult result, Path output) throws IOException {
        PdfCanvas canvas = new PdfCanvas();
        canvas.certificate(result);
        for (int index = 0; index < result.findings().size(); index++) {
            canvas.finding(index + 1, result.findings().get(index));
        }
        Files.write(output, serializePdf(canvas.finish()));
    }

    private static String issueExplanation(CliFinding finding) {
        return "Untrusted input may influence SQL executed by " + valueOrNone(finding.sink())
                + " without parameterized bindings, allowing query logic to be altered.";
    }

    private static String auditId(ScanResult result) {
        String date = DateTimeFormatter.ofPattern("yyyyMMdd").withZone(ZoneOffset.UTC)
                .format(result.scannedAt());
        int suffix = Math.floorMod(result.scanId() == null ? 0 : result.scanId().hashCode(), 65536);
        return "ZF-" + date + "-" + String.format(Locale.ROOT, "%04X", suffix);
    }

    private static byte[] serializePdf(List<String> pageStreams) throws IOException {
        int objectCount = 6 + pageStreams.size() * 2;
        List<byte[]> objects = new ArrayList<>(objectCount + 1);
        objects.add(null);
        for (int i = 0; i < objectCount; i++) objects.add(null);
        objects.set(1, ascii("<< /Type /Catalog /Pages 2 0 R >>"));

        StringBuilder kids = new StringBuilder("[");
        for (int index = 0; index < pageStreams.size(); index++) {
            kids.append(7 + index * 2).append(" 0 R ");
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
        objects.set(6, ascii("<< /Type /Font /Subtype /Type1 /BaseFont /Courier-Bold "
                + "/Encoding /WinAnsiEncoding >>"));

        for (int index = 0; index < pageStreams.size(); index++) {
            int pageObject = 7 + index * 2;
            int contentObject = pageObject + 1;
            objects.set(pageObject, ascii("<< /Type /Page /Parent 2 0 R "
                    + "/MediaBox [0 0 595 842] "
                    + "/Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R /F4 6 0 R >> >> "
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
        private static final float BOTTOM = 58;
        private static final float LEADING = 11;
        private static final String NAVY = "0.043 0.067 0.125";
        private static final String INDIGO = "0.310 0.275 0.898";
        private static final String GOLD = "0.851 0.467 0.024";
        private static final String DARK = "0.090 0.125 0.200";
        private static final String GRAY = "0.278 0.333 0.412";
        private static final String LIGHT = "0.973 0.980 0.988";
        private static final String RED_TINT = "0.996 0.949 0.949";
        private static final String GREEN_TINT = "0.925 0.992 0.961";
        private static final String EMERALD = "0.020 0.588 0.412";
        private static final String AMBER = "0.706 0.325 0.047";
        private static final String BORDER = "0.796 0.835 0.882";
        private static final String WHITE = "1 1 1";

        private final List<String> pages = new ArrayList<>();
        private StringBuilder stream;
        private float y;
        private int pageNumber;

        private void certificate(ScanResult result) {
            startPage(false);
            frame(GOLD);
            rectangle(28, 744, 539, 70, NAVY, null);
            text("F2", 24, 44, 786, WHITE, "ZEROFLAW");
            text("F1", 8, 46, 766, "0.78 0.82 0.90", "P O W E R E D   B Y   A M U X");
            text("F1", 6, 46, 751, "0.78 0.82 0.90", "ZeroFlaw Security Audit Report");
            text("F2", 9, 365, 790, WHITE, "CERTIFICATE OF SECURITY AUDIT");
            text("F1", 7, 365, 773, "0.78 0.82 0.90", "Audit ID: " + auditId(result));
            text("F1", 7, 365, 760, "0.78 0.82 0.90",
                    "UTC: " + DateTimeFormatter.ISO_INSTANT.format(result.scannedAt()));

            centered("F1", 9, 700, GRAY,
                    "This certifies that the application repository below underwent local");
            centered("F1", 9, 686, GRAY,
                    "static AST & taint-flow SQL Injection security verification using the");
            centered("F1", 9, 672, GRAY, "ZeroFlaw Engine by AMUX.");
            centered("F2", 21, 638, NAVY, pdfValue(result.repoName()));
            centered("F1", 10, 620, GRAY, "Branch: " + pdfValue(result.branch()));

            boolean clean = result.findings().isEmpty();
            String status = clean ? "VERIFIED CLEAN - ZERO SQLI FLAWS"
                    : "ACTION REQUIRED - REMEDIATION REPORT";
            rectangle(130, 578, 335, 25, clean ? EMERALD : AMBER, null);
            centered("F2", 9, 587, WHITE, status);

            scorecard(result);
            severityTable(result);
            rectangle(55, 225, 485, 44, LIGHT, BORDER);
            centered("F2", 8, 251, DARK, "VERIFIED LOCALLY WITH ZERO CODE RETENTION");
            centered("F1", 8, 236, GRAY, "ZeroFlaw Security Engine by AMUX");
            centered("F1", 7, 205, GRAY,
                    "Local static analysis certificate | Scan duration: "
                            + String.format(Locale.ROOT, "%.1fs", result.scanDurationMillis() / 1000.0));
            y = 250;
            finishPage();
        }

        private void scorecard(ScanResult result) {
            String[] labels = {"SECURITY GRADE", "FILES ANALYZED",
                    "SQLI VULNERABILITIES", "ENGINE COVERAGE"};
            String[] values = {grade(score(result.findings().size())),
                    Integer.toString(result.scannedFilesCount()),
                    Integer.toString(result.findings().size()), "7-Language"};
            String[] details = {score(result.findings().size()) + "/100 ("
                    + grade(score(result.findings().size())) + ")", "Source Files",
                    "Detected", "AST + Taint"};
            float gap = 8;
            float width = (CONTENT_WIDTH - gap * 3) / 4;
            for (int index = 0; index < labels.length; index++) {
                float x = LEFT + index * (width + gap);
                rectangle(x, 455, width, 91, LIGHT, BORDER);
                rectangle(x, 541, width, 5, INDIGO, null);
                centeredAt("F2", 6.5f, x + width / 2, 525, GRAY, labels[index]);
                centeredAt("F2", index == 3 ? 11 : 20, x + width / 2, 497, NAVY, values[index]);
                centeredAt("F1", 8, x + width / 2, 477, GRAY, details[index]);
            }
        }

        private void severityTable(ScanResult result) {
            float top = 432;
            float rowHeight = 20;
            float[] widths = {160, 80, CONTENT_WIDTH - 240};
            String[] headers = {"Severity", "Count", "Status"};
            float x = LEFT;
            for (int column = 0; column < headers.length; column++) {
                rectangle(x, top - rowHeight, widths[column], rowHeight, NAVY, WHITE);
                text("F2", 8, x + 8, top - 15, WHITE, headers[column]);
                x += widths[column];
            }
            String[] severities = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "TOTAL"};
            for (int row = 0; row < severities.length; row++) {
                String severity = severities[row];
                long count = severity.equals("TOTAL") ? result.findings().size()
                        : result.findings().stream()
                        .filter(finding -> severity.equalsIgnoreCase(finding.severity())).count();
                float bottom = top - rowHeight * (row + 2);
                String fill = row % 2 == 0 ? WHITE : LIGHT;
                x = LEFT;
                String[] cells = {severity, Long.toString(count),
                        severity.equals("TOTAL") ? (count == 0 ? "Verified clean" : "Review required")
                                : count == 0 ? "None detected" : "Review required"};
                for (int column = 0; column < cells.length; column++) {
                    rectangle(x, bottom, widths[column], rowHeight, fill, BORDER);
                    text("F1", 8, x + 8, bottom + 9, DARK, cells[column]);
                    x += widths[column];
                }
            }
        }

        private void finding(int number, CliFinding finding) {
            startPage(true);
            String severity = valueOrNone(finding.severity()).toUpperCase(Locale.ROOT);
            String color = switch (severity) {
                case "HIGH", "CRITICAL" -> "0.690 0.102 0.102";
                case "MEDIUM" -> AMBER;
                case "LOW" -> EMERALD;
                default -> GRAY;
            };
            List<String> headerLines = wrapPdfText("[" + severity + "] FINDING " + number
                    + " | RULE: " + pdfValue(finding.ruleId())
                    + " | SINK: " + pdfValue(finding.sink()), 92);
            float headerHeight = Math.max(28, headerLines.size() * 11 + 12);
            rectangle(LEFT, y - headerHeight, CONTENT_WIDTH, headerHeight, color, null);
            for (int line = 0; line < headerLines.size(); line++) {
                text("F2", 8, LEFT + 10, y - 13 - line * 10, WHITE, headerLines.get(line));
            }
            y -= headerHeight + 10;
            drawParagraph("File Path: " + pdfValue(finding.filePath()), "F2", 9, DARK, 94);
            drawParagraph("Line Number: " + finding.lineNumber(), "F1", 9, DARK, 94);
            drawParagraph("Rule ID: " + pdfValue(finding.ruleId())
                    + " | Sink: " + pdfValue(finding.sink()), "F1", 9, DARK, 94);
            drawParagraph("Impact: " + issueExplanation(finding), "F1", 9, DARK, 94);
            drawCodeBox("VULNERABLE CODE", pdfValue(finding.snippet()), RED_TINT);
            drawCodeBox("PARAMETERIZED QUERY REMEDIATION / FIX",
                    pdfValue(finding.parameterizedFix()), GREEN_TINT);
            finishPage();
        }

        private void drawParagraph(String value, String font, float size,
                                   String color, int maxCharacters) {
            List<String> lines = wrapPdfText(value, maxCharacters);
            for (String line : lines) {
                ensureSpace(LEADING + 3);
                text(font, size, LEFT + 8, y, color, line);
                y -= LEADING;
            }
            y -= 4;
        }

        private void drawCodeBox(String label, String value, String fill) {
            List<String> lines = wrapPdfText(value, 86);
            int index = 0;
            boolean continuation = false;
            while (index < lines.size()) {
                float available = y - BOTTOM - 39;
                int lineCapacity = (int) Math.floor((available - 21) / 10);
                if (lineCapacity < 1) {
                    finishPage();
                    startPage(true);
                    continuation = true;
                    continue;
                }
                int count = Math.min(lineCapacity, lines.size() - index);
                float height = 20 + count * 10;
                rectangle(LEFT + 4, y - height, CONTENT_WIDTH - 8, height, fill, BORDER);
                text("F2", 7, LEFT + 12, y - 13, GRAY,
                        continuation ? label + " (CONTINUED)" : label);
                for (int line = 0; line < count; line++) {
                    text("F3", 7, LEFT + 12, y - 27 - line * 10, DARK, lines.get(index++));
                }
                y -= height + 10;
                if (index < lines.size()) {
                    finishPage();
                    startPage(true);
                    continuation = true;
                }
            }
        }

        private void startPage(boolean dossier) {
            pageNumber++;
            stream = new StringBuilder();
            if (dossier) {
                frame(INDIGO);
                rectangle(28, 792, 539, 40, NAVY, null);
                text("F2", 11, LEFT, 808, WHITE, "ZEROFLAW BY AMUX | REMEDIATION DOSSIER");
                text("F1", 8, 434, 808, "0.82 0.86 0.92", "OFFICIAL SECURITY AUDIT");
                y = 770;
            }
        }

        private List<String> finish() {
            finishPage();
            return pages.stream().map(page -> page.replace("{{TOTAL}}",
                    Integer.toString(pages.size()))).toList();
        }

        private void finishPage() {
            if (stream == null) return;
            line(LEFT, 43, PAGE_WIDTH - LEFT, 43, BORDER);
            text("F1", 7, LEFT, 29, GRAY,
                    "ZeroFlaw by AMUX | Official Application Security Audit");
            text("F1", 7, PAGE_WIDTH - LEFT - 88, 29, GRAY,
                    "Page " + pageNumber + " of {{TOTAL}}");
            pages.add(stream.toString());
            stream = null;
        }

        private void ensureSpace(float height) {
            if (y - height < BOTTOM) {
                finishPage();
                startPage(true);
            }
        }

        private void frame(String accent) {
            rectangle(12, 12, 571, 818, "1 1 1", NAVY);
            rectangle(20, 20, 555, 802, "1 1 1", accent);
            rectangle(25, 25, 545, 792, "1 1 1", GOLD);
        }

        private void centered(String font, float size, float baseline, String color, String value) {
            centeredAt(font, size, PAGE_WIDTH / 2, baseline, color, value);
        }

        private void centeredAt(String font, float size, float centerX, float baseline,
                                String color, String value) {
            float estimatedWidth = pdfText(value).length() * size * 0.52f;
            text(font, size, Math.max(LEFT, centerX - estimatedWidth / 2),
                    baseline, color, value);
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
        if (score >= 100) return "A+";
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
    private static String box(String title) {
        return "+-- " + title + " " + "-".repeat(Math.max(1, 64 - title.length())) + "+";
    }

    public record Config(String apiUrl, String token, String repoName, String repoUrl,
                         String branch, Instant connectedAt) {}

    public record ScanResult(String scanId, String repoName, String branch, Instant scannedAt,
                             int scannedFilesCount, List<CliFinding> findings,
                             long scanDurationMillis) {
        public ScanResult(String scanId, String repoName, String branch, Instant scannedAt,
                         int scannedFilesCount, List<CliFinding> findings) {
            this(scanId, repoName, branch, scannedAt, scannedFilesCount, findings, 0);
        }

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
