package com.amux.zeroflaw.github;

import com.amux.zeroflaw.security.SupportedLanguage;
import com.amux.zeroflaw.security.SourcePathPolicy;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.annotation.JsonProperty;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.io.InputStream;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

@Service
public class GitHubService {
    private static final Set<String> LOCKFILES = Set.of(
            "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lockb", "bun.lock",
            "composer.lock", "poetry.lock", "pipfile.lock", "cargo.lock", "go.sum",
            "gemfile.lock", "mix.lock", "pom.xml.lock");
    private static final List<String> NOISE_SEGMENTS = List.of(
            "node_modules", ".git", "dist", "build", "target", ".next", "vendor",
            "__pycache__", ".idea", ".vscode", "assets");
    private static final Set<String> SOURCE_EXTENSIONS = Set.of(
            "java", "py", "js", "jsx", "ts", "tsx", "php", "cs", "go");
    private static final List<String> PRIORITY_SEGMENTS = List.of(
            "src", "api", "controllers", "routes", "dao", "repository", "services");

    private final HttpClient httpClient;
    private final ObjectMapper objectMapper;
    private final String clientId;
    private final String clientSecret;
    private final String redirectUri;
    private final String encryptionSecret;
    private final int maxFiles;
    private final int maxFileBytes;
    private final int maxTotalBytes;
    private final String apiBase;
    private final String rawBase;

    public record RepoAddress(String owner, String repo, String branch, String subpath) {}
    public static final class SourceFile {
        private final String path;
        private final SupportedLanguage language;
        private byte[] content;

        public SourceFile(String path, SupportedLanguage language, byte[] content) {
            this.path = path;
            this.language = language;
            this.content = content;
        }
        public String path() { return path; }
        public SupportedLanguage language() { return language; }
        public byte[] content() { return content; }
        public void clear() {
            if (content != null) {
                java.util.Arrays.fill(content, (byte) 0);
                content = null;
            }
        }
    }
    public record Repository(String fullName, String defaultBranch,
                             @JsonProperty("private") boolean privateRepo,
                             String language, String updatedAt) {}

    @Autowired
    public GitHubService(ObjectMapper objectMapper,
                         @Value("${github.oauth.client-id:}") String clientId,
                         @Value("${github.oauth.client-secret:}") String clientSecret,
                         @Value("${github.oauth.redirect-uri:http://localhost:5173/github/callback}") String redirectUri,
                         @Value("${zeroflaw.jwt.secret}") String encryptionSecret,
                         @Value("${zeroflaw.repo.max-files:25}") int maxFiles,
                         @Value("${zeroflaw.repo.max-file-bytes:512000}") int maxFileBytes,
                         @Value("${zeroflaw.repo.max-total-bytes:10485760}") int maxTotalBytes) {
        this(objectMapper, clientId, clientSecret, redirectUri, encryptionSecret,
                maxFiles, maxFileBytes, maxTotalBytes, HttpClient.newBuilder()
                        .connectTimeout(Duration.ofSeconds(10)).build(),
                "https://api.github.com", "https://raw.githubusercontent.com");
    }

    GitHubService(ObjectMapper objectMapper, String clientId, String clientSecret,
                  String redirectUri, String encryptionSecret, int maxFiles,
                  int maxFileBytes, int maxTotalBytes, HttpClient httpClient,
                  String apiBase, String rawBase) {
        this.objectMapper = objectMapper;
        this.clientId = clientId;
        this.clientSecret = clientSecret;
        this.redirectUri = redirectUri;
        this.encryptionSecret = encryptionSecret;
        this.maxFiles = maxFiles;
        this.maxFileBytes = maxFileBytes;
        this.maxTotalBytes = maxTotalBytes;
        this.httpClient = httpClient;
        this.apiBase = apiBase;
        this.rawBase = rawBase;
    }

    public RepoAddress parseRepoUrl(String repoUrl) {
        try {
            URI uri = URI.create(repoUrl == null ? "" : repoUrl.trim());
            if (!"https".equalsIgnoreCase(uri.getScheme())
                    || !"github.com".equalsIgnoreCase(uri.getHost())
                    || uri.getRawUserInfo() != null
                    || (uri.getPort() != -1 && uri.getPort() != 443)
                    || uri.getRawQuery() != null || uri.getRawFragment() != null) {
                throw new IllegalArgumentException("Only HTTPS GitHub repository URLs are allowed");
            }
            String[] parts = uri.getPath().split("/");
            if (parts.length < 3 || !parts[0].isEmpty()
                    || !parts[1].matches("[A-Za-z0-9_.-]+")
                    || !parts[2].matches("[A-Za-z0-9_.-]+")) {
                throw new IllegalArgumentException("GitHub URL must include an owner and repository");
            }
            if (parts.length > 3 && !parts[3].isEmpty() && !"tree".equals(parts[3])) {
                throw new IllegalArgumentException("Only repository and branch URLs are supported");
            }
            String repo = parts[2].replaceFirst("\\.git$", "");
            if (repo.isBlank() || ".".equals(repo) || "..".equals(repo)) {
                throw new IllegalArgumentException("Invalid GitHub repository URL");
            }
            String branch = null;
            String subpath = "";
            if (parts.length > 3 && "tree".equals(parts[3])) {
                if (parts.length < 5 || parts[4].isBlank()) {
                    throw new IllegalArgumentException("Repository branch is missing");
                }
                branch = parts[4];
                if (parts.length > 5) subpath = String.join("/", java.util.Arrays.copyOfRange(parts, 5, parts.length));
            }
            return new RepoAddress(parts[1], repo, branch, subpath);
        } catch (IllegalArgumentException exception) {
            throw exception;
        } catch (Exception exception) {
            throw new IllegalArgumentException("Invalid GitHub repository URL");
        }
    }

    public List<SourceFile> fetchFilteredSourceFiles(String owner, String repo,
                                                       String branch, String accessToken) {
        return fetchFilteredSourceFiles(owner, repo, branch, "", accessToken);
    }

    public String resolveDefaultBranch(String owner, String repo, String accessToken) {
        validateIdentifier(owner);
        validateIdentifier(repo);
        return requiredText(getJson(apiBase + "/repos/" + owner + "/" + repo, accessToken),
                "default_branch");
    }

    public List<SourceFile> fetchFilteredSourceFiles(String owner, String repo, String branch,
                                                       String subpath, String accessToken) {
        validateIdentifier(owner);
        validateIdentifier(repo);
        final String resolvedBranch = branch == null || branch.isBlank()
                ? resolveDefaultBranch(owner, repo, accessToken) : branch;
        validateBranch(resolvedBranch);
        String treeUrl = apiBase + "/repos/" + owner + "/" + repo + "/git/trees/"
                + enc(resolvedBranch) + "?recursive=1";
        JsonNode tree = getJson(treeUrl, accessToken);
        if (tree.path("truncated").asBoolean(false)) {
            throw new IllegalArgumentException("Repository tree exceeds GitHub's recursive tree limit");
        }
        String normalizedSubpath = subpath == null ? "" : subpath.replace('\\', '/').replaceAll("^/+|/+$", "");
        List<JsonNode> candidates = new ArrayList<>();
        for (JsonNode node : tree.path("tree")) {
            if (!"blob".equals(node.path("type").asText())) continue;
            String path = node.path("path").asText();
            if (!normalizedSubpath.isEmpty() && !path.startsWith(normalizedSubpath + "/")) continue;
            int size = node.path("size").asInt(Integer.MAX_VALUE);
            if (isEligibleSourcePath(path, size, maxFileBytes)) candidates.add(node);
        }
        candidates.sort(Comparator
                .comparing((JsonNode node) -> !isPriorityPath(node.path("path").asText()))
                .thenComparing(node -> node.path("path").asText()));
        List<JsonNode> selected = new ArrayList<>();
        int plannedBytes = 0;
        for (JsonNode node : candidates) {
            int size = node.path("size").asInt(Integer.MAX_VALUE);
            if (selected.size() >= maxFiles || (long) plannedBytes + size > maxTotalBytes) continue;
            selected.add(node);
            plannedBytes += size;
        }

        ExecutorService executor = Executors.newFixedThreadPool(Math.min(4, Math.max(1, selected.size())));
        try {
            java.util.concurrent.atomic.AtomicBoolean retainResults =
                    new java.util.concurrent.atomic.AtomicBoolean(true);
            List<CompletableFuture<SourceFile>> futures = selected.stream().map(node ->
                    CompletableFuture.supplyAsync(() -> {
                        String path = node.path("path").asText();
                        int expectedSize = node.path("size").asInt(Integer.MAX_VALUE);
                        byte[] bytes = getBytes(rawBase + "/" + owner + "/" + repo + "/"
                                + enc(resolvedBranch) + "/" + encodePath(path), accessToken);
                        if (bytes.length > maxFileBytes || bytes.length > expectedSize) {
                            java.util.Arrays.fill(bytes, (byte) 0);
                            return null;
                        }
                        return new SourceFile(path, SupportedLanguage.fromFileName(path), bytes);
                    }, executor).whenComplete((file, error) -> {
                        if (file != null && !retainResults.get()) file.clear();
                    })).toList();
            List<SourceFile> files = new ArrayList<>();
            int totalBytes = 0;
            try {
                for (CompletableFuture<SourceFile> future : futures) {
                    SourceFile file = future.get(10, TimeUnit.SECONDS);
                    if (file == null) continue;
                    if ((long) totalBytes + file.content().length > maxTotalBytes) {
                        file.clear();
                        continue;
                    }
                    totalBytes += file.content().length;
                    files.add(file);
                }
            } catch (Exception exception) {
                retainResults.set(false);
                futures.stream().filter(CompletableFuture::isDone)
                        .filter(future -> !future.isCompletedExceptionally())
                        .map(future -> future.getNow(null))
                        .filter(java.util.Objects::nonNull)
                        .filter(file -> !files.contains(file))
                        .forEach(SourceFile::clear);
                throw exception;
            }
            return files;
        } catch (Exception exception) {
            throw new IllegalStateException("Unable to fetch GitHub source files", exception);
        } finally {
            executor.shutdownNow();
        }
    }

    public String buildOAuthAuthorizeUrl(String state) {
        if (clientId.isBlank()) throw new IllegalStateException("GitHub OAuth is not configured");
        return "https://github.com/login/oauth/authorize?client_id=" + enc(clientId)
                + "&redirect_uri=" + enc(redirectUri) + "&scope=" + enc("repo read:user")
                + "&state=" + enc(state);
    }

    public boolean isOAuthConfigured() {
        return !clientId.isBlank() && !clientSecret.isBlank();
    }

    public String oauthNotConfiguredMessage() {
        return "GitHub OAuth is not configured. Set GITHUB_CLIENT_ID and GITHUB_CLIENT_SECRET.";
    }

    public String exchangeCodeForToken(String code) {
        if (clientId.isBlank() || clientSecret.isBlank()) {
            throw new IllegalStateException("GitHub OAuth is not configured");
        }
        try {
            String body = "client_id=" + enc(clientId) + "&client_secret=" + enc(clientSecret)
                    + "&code=" + enc(code) + "&redirect_uri=" + enc(redirectUri);
            HttpRequest request = HttpRequest.newBuilder(URI.create("https://github.com/login/oauth/access_token"))
                    .timeout(Duration.ofSeconds(10))
                    .header("Accept", "application/json")
                    .header("Content-Type", "application/x-www-form-urlencoded")
                    .POST(HttpRequest.BodyPublishers.ofString(body)).build();
            JsonNode token = objectMapper.readTree(httpClient.send(request, HttpResponse.BodyHandlers.ofString()).body());
            String accessToken = token.path("access_token").asText();
            if (accessToken.isBlank()) throw new IllegalStateException("GitHub did not return an access token");
            return accessToken;
        } catch (Exception exception) {
            throw new IllegalStateException("Unable to complete GitHub OAuth", exception);
        }
    }

    public String getGitHubUsername(String accessToken) {
        return requiredText(getJson(apiBase + "/user", accessToken), "login");
    }

    public List<Repository> listUserRepositories(String accessToken) {
        List<Repository> repositories = new ArrayList<>();
        for (int page = 1; ; page++) {
            JsonNode result = getJson(apiBase + "/user/repos?per_page=100&sort=updated&page=" + page, accessToken);
            if (!result.isArray()) throw new IllegalStateException("GitHub returned an invalid repository list");
            for (JsonNode node : result) {
                repositories.add(new Repository(node.path("full_name").asText(),
                        node.path("default_branch").asText(), node.path("private").asBoolean(),
                        node.path("language").isNull() ? "" : node.path("language").asText(),
                        node.path("updated_at").asText()));
            }
            if (result.size() < 100) break;
        }
        return repositories;
    }

    public String encryptToken(String token) {
        try {
            byte[] iv = new byte[12];
            new SecureRandom().nextBytes(iv);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, tokenKey(), new GCMParameterSpec(128, iv));
            byte[] encrypted = cipher.doFinal(token.getBytes(StandardCharsets.UTF_8));
            byte[] combined = new byte[iv.length + encrypted.length];
            System.arraycopy(iv, 0, combined, 0, iv.length);
            System.arraycopy(encrypted, 0, combined, iv.length, encrypted.length);
            return Base64.getEncoder().encodeToString(combined);
        } catch (Exception exception) {
            throw new IllegalStateException("Unable to protect GitHub access token", exception);
        }
    }

    public String decryptToken(String encryptedToken) {
        if (encryptedToken == null || encryptedToken.isBlank()) return null;
        try {
            byte[] combined = Base64.getDecoder().decode(encryptedToken);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, tokenKey(),
                    new GCMParameterSpec(128, java.util.Arrays.copyOfRange(combined, 0, 12)));
            return new String(cipher.doFinal(java.util.Arrays.copyOfRange(combined, 12, combined.length)),
                    StandardCharsets.UTF_8);
        } catch (Exception exception) {
            throw new IllegalStateException("Unable to decrypt GitHub access token", exception);
        }
    }

    private SecretKeySpec tokenKey() throws Exception {
        return new SecretKeySpec(MessageDigest.getInstance("SHA-256")
                .digest(encryptionSecret.getBytes(StandardCharsets.UTF_8)), "AES");
    }

    private JsonNode getJson(String url, String accessToken) {
        try {
            HttpRequest.Builder builder = HttpRequest.newBuilder(URI.create(url))
                    .timeout(Duration.ofSeconds(10)).header("Accept", "application/vnd.github+json")
                    .header("X-GitHub-Api-Version", "2022-11-28");
            if (accessToken != null && !accessToken.isBlank()) {
                builder.header("Authorization", "Bearer " + accessToken);
            }
            HttpResponse<String> response = httpClient.send(builder.GET().build(),
                    HttpResponse.BodyHandlers.ofString());
            if (response.statusCode() < 200 || response.statusCode() >= 300) {
                throw new IllegalArgumentException("GitHub request failed with status " + response.statusCode());
            }
            return objectMapper.readTree(response.body());
        } catch (IllegalArgumentException exception) {
            throw exception;
        } catch (Exception exception) {
            throw new IllegalStateException("Unable to read GitHub API response", exception);
        }
    }

    private byte[] getBytes(String url, String accessToken) {
        try {
            HttpRequest.Builder builder = HttpRequest.newBuilder(URI.create(url))
                    .timeout(Duration.ofSeconds(10)).header("Accept", "application/vnd.github.raw");
            if (accessToken != null && !accessToken.isBlank()) {
                builder.header("Authorization", "Bearer " + accessToken);
            }
            HttpResponse<InputStream> response = httpClient.send(builder.GET().build(),
                    HttpResponse.BodyHandlers.ofInputStream());
            if (response.statusCode() < 200 || response.statusCode() >= 300) {
                response.body().close();
                throw new IllegalArgumentException("GitHub source request failed with status " + response.statusCode());
            }
            try (InputStream body = response.body()) {
                return body.readNBytes(maxFileBytes + 1);
            }
        } catch (IllegalArgumentException exception) {
            throw exception;
        } catch (Exception exception) {
            throw new IllegalStateException("Unable to fetch GitHub source file", exception);
        }
    }

    static boolean isEligibleSourcePath(String path, int size, int maxFileBytes) {
        if (size < 0 || size > maxFileBytes) return false;
        String normalized = path.toLowerCase(Locale.ROOT).replace('\\', '/');
        if (SourcePathPolicy.isTestSource(normalized)) return false;
        String[] segments = normalized.split("/");
        for (String segment : segments) {
            if (NOISE_SEGMENTS.contains(segment)) return false;
        }
        String filename = segments[segments.length - 1];
        if (LOCKFILES.contains(filename) || filename.endsWith(".lock")) return false;
        int dot = filename.lastIndexOf('.');
        return dot >= 0 && SOURCE_EXTENSIONS.contains(filename.substring(dot + 1));
    }

    private boolean isPriorityPath(String path) {
        String normalized = path.toLowerCase(Locale.ROOT);
        for (String segment : PRIORITY_SEGMENTS) {
            if (normalized.contains(segment + "/")) return true;
        }
        return false;
    }

    private static String requiredText(JsonNode node, String field) {
        String value = node.path(field).asText();
        if (value.isBlank()) throw new IllegalStateException("GitHub response is missing " + field);
        return value;
    }

    private static void validateIdentifier(String value) {
        if (value == null || !value.matches("[A-Za-z0-9_.-]+")
                || ".".equals(value) || "..".equals(value)) {
            throw new IllegalArgumentException("Invalid GitHub repository identifier");
        }
    }

    private static void validateBranch(String branch) {
        if (branch == null || branch.isBlank() || branch.indexOf('\\') >= 0
                || branch.indexOf('?') >= 0 || branch.indexOf('#') >= 0
                || branch.chars().anyMatch(Character::isISOControl)
                || java.util.Arrays.stream(branch.split("/", -1))
                .anyMatch(part -> part.isEmpty() || ".".equals(part) || "..".equals(part))) {
            throw new IllegalArgumentException("Invalid GitHub branch name");
        }
    }

    private static String encodePath(String value) {
        String[] pieces = value.split("/", -1);
        return java.util.Arrays.stream(pieces).map(GitHubService::enc)
                .collect(java.util.stream.Collectors.joining("/"));
    }

    private static String enc(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8).replace("+", "%20");
    }
}
