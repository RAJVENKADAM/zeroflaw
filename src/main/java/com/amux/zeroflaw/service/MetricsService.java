package com.amux.zeroflaw.service;

import com.amux.zeroflaw.model.SystemMetrics;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.annotation.PostConstruct;
import org.bson.Document;
import org.springframework.dao.DataAccessException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.data.mongodb.core.MongoTemplate;
import org.springframework.data.mongodb.core.query.Criteria;
import org.springframework.data.mongodb.core.query.Query;
import org.springframework.data.mongodb.core.query.Update;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.time.Instant;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.atomic.AtomicLong;

@Service
public class MetricsService {
    private static final Logger logger = LoggerFactory.getLogger(MetricsService.class);
    private static final String NPM_DOWNLOADS_URL =
            "https://api.npmjs.org/downloads/point/last-year/zeroflaw";
    private static final String GITHUB_RELEASES_URL =
            "https://api.github.com/repos/RAJVENKADAM/zeroflaw/releases?per_page=100";
    private static final String GITHUB_REPOSITORY_URL =
            "https://api.github.com/repos/RAJVENKADAM/zeroflaw";

    private final MongoTemplate mongoTemplate;
    private final ObjectMapper objectMapper;
    private final HttpClient httpClient;

    public MetricsService(MongoTemplate mongoTemplate, ObjectMapper objectMapper) {
        this.mongoTemplate = mongoTemplate;
        this.objectMapper = objectMapper;
        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(5))
                .build();
    }

    @PostConstruct
    public void initializeExternalMetrics() {
        try {
            refreshExternalMetrics();
        } catch (DataAccessException exception) {
            logger.warn("Unable to persist initial external metrics; the application will continue", exception);
        }
    }

    @Scheduled(fixedRate = 3_600_000)
    public void refreshExternalMetrics() {
        try {
            long npmDownloads = fetchNpmDownloads();
            updateMetrics(new Update().set("npmDownloads", npmDownloads));
        } catch (IOException | InterruptedException | DataAccessException exception) {
            if (exception instanceof InterruptedException) {
                Thread.currentThread().interrupt();
            }
            logger.warn("Unable to refresh npm download metrics; keeping the last cached value", exception);
        }

        try {
            JsonNode releases = getJson(GITHUB_RELEASES_URL);
            JsonNode repository = getJson(GITHUB_REPOSITORY_URL);
            if (!releases.isArray()) {
                throw new IOException("GitHub releases response did not contain a release list");
            }
            long githubStars = requiredNonNegativeLong(
                    repository.get("stargazers_count"), "stargazers_count");
            AtomicLong windowsDownloads = new AtomicLong();
            AtomicLong macDownloads = new AtomicLong();
            AtomicLong linuxDownloads = new AtomicLong();
            String latestReleaseTag = "";

            for (JsonNode release : releases) {
                if (latestReleaseTag.isEmpty()) {
                    JsonNode tag = release.get("tag_name");
                    if (tag == null || !tag.isTextual() || tag.textValue().isBlank()) {
                        throw new IOException("GitHub release did not contain a valid tag name");
                    }
                    latestReleaseTag = tag.textValue();
                }
                JsonNode assets = release.path("assets");
                if (!assets.isArray()) {
                    throw new IOException("GitHub release did not contain an asset list");
                }
                for (JsonNode asset : assets) {
                    long downloads = requiredNonNegativeLong(asset.get("download_count"), "download_count");
                    String name = asset.path("name").asText("").toLowerCase(Locale.ROOT);
                    if (name.contains("windows") || name.contains("win-")) {
                        windowsDownloads.addAndGet(downloads);
                    } else if (name.contains("mac") || name.contains("darwin") || name.contains("osx")) {
                        macDownloads.addAndGet(downloads);
                    } else if (name.contains("linux")) {
                        linuxDownloads.addAndGet(downloads);
                    }
                }
            }

            Update update = new Update()
                    .set("githubWindowsDownloads", windowsDownloads.get())
                    .set("githubMacDownloads", macDownloads.get())
                    .set("githubLinuxDownloads", linuxDownloads.get())
                    .set("githubStars", githubStars)
                    .set("latestReleaseTag", latestReleaseTag);
            updateMetrics(update);
        } catch (IOException | InterruptedException | DataAccessException exception) {
            if (exception instanceof InterruptedException) {
                Thread.currentThread().interrupt();
            }
            logger.warn("Unable to refresh GitHub metrics; keeping the last cached values", exception);
        }
    }

    public void recordScan(long files, long findings, long durationMs) {
        if (files < 0 || findings < 0 || durationMs < 0) {
            throw new IllegalArgumentException("Scan metric values cannot be negative");
        }
        Update update = new Update()
                .inc("totalScans", 1)
                .inc("totalFilesScanned", files)
                .inc("totalVulnerabilitiesCaught", findings)
                .inc("totalScanDurationMs", durationMs)
                .set("lastUpdated", Instant.now());
        if (findings == 0) {
            update.inc("cleanScans", 1);
        }
        updateMetrics(update);
    }

    public void incrementStat(String field) {
        String metricField = switch (field) {
            case "SCAN" -> "totalScans";
            case "REPORT" -> "totalReportsGenerated";
            case "CERTIFICATE" -> "totalCertificatesIssued";
            default -> throw new IllegalArgumentException("Unsupported metric event: " + field);
        };
        updateMetrics(new Update().inc(metricField, 1));
    }

    public SystemMetrics getMetrics() {
        try {
            SystemMetrics metrics = mongoTemplate.findById(
                    SystemMetrics.GLOBAL_ID, SystemMetrics.class);
            return metrics == null ? SystemMetrics.empty() : metrics;
        } catch (RuntimeException exception) {
            // Reading metrics must never take down the public stats endpoint. A stored
            // document written by an older release can fail to map onto this record
            // (missing primitive fields raise MappingException, which is not a
            // DataAccessException), so degrade to safe zero-defaults instead of a 500.
            logger.warn("Unable to read system metrics; returning empty stats", exception);
            return SystemMetrics.empty();
        }
    }

    private long fetchNpmDownloads() throws IOException, InterruptedException {
        return requiredNonNegativeLong(getJson(NPM_DOWNLOADS_URL).get("downloads"), "downloads");
    }

    private JsonNode getJson(String url) throws IOException, InterruptedException {
        HttpRequest request = HttpRequest.newBuilder(URI.create(url))
                .timeout(Duration.ofSeconds(10))
                .header("Accept", "application/vnd.github+json, application/json")
                .header("User-Agent", "ZeroFlaw-Metrics")
                .GET()
                .build();
        HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString());
        if (response.statusCode() < 200 || response.statusCode() >= 300) {
            throw new IOException("Metrics endpoint returned HTTP " + response.statusCode());
        }
        JsonNode json = objectMapper.readTree(response.body());
        if (json == null) {
            throw new IOException("Metrics endpoint returned an empty JSON response");
        }
        return json;
    }

    private static long requiredNonNegativeLong(JsonNode value, String field) throws IOException {
        if (value == null || !value.isIntegralNumber() || !value.canConvertToLong()
                || value.longValue() < 0) {
            throw new IOException("Metrics response did not contain a valid " + field);
        }
        return value.longValue();
    }

    private static final String[] NUMERIC_METRIC_FIELDS = {
            "totalScans", "cleanScans", "totalVulnerabilitiesCaught", "totalFilesScanned",
            "totalScanDurationMs", "totalReportsGenerated", "totalCertificatesIssued",
            "npmDownloads", "githubWindowsDownloads", "githubMacDownloads",
            "githubLinuxDownloads", "githubStars"
    };

    private void updateMetrics(Update update) {
        update.set("lastUpdated", Instant.now());
        // On insert, default every numeric field that this update does not already set.
        // Without this an upserted $inc/$set would create a partial GLOBAL_STATS document
        // whose missing primitive fields fail to map back onto the SystemMetrics record.
        Set<String> touched = new HashSet<>();
        Document modifier = update.getUpdateObject();
        for (String operator : modifier.keySet()) {
            Object clause = modifier.get(operator);
            if (clause instanceof Document fields) {
                touched.addAll(fields.keySet());
            }
        }
        for (String field : NUMERIC_METRIC_FIELDS) {
            if (!touched.contains(field)) {
                update.setOnInsert(field, 0L);
            }
        }
        if (!touched.contains("latestReleaseTag")) {
            update.setOnInsert("latestReleaseTag", "");
        }
        mongoTemplate.upsert(
                Query.query(Criteria.where("_id").is(SystemMetrics.GLOBAL_ID)),
                update,
                SystemMetrics.class);
    }
}
