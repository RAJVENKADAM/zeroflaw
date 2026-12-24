package com.amux.zeroflaw.scan;

import com.amux.zeroflaw.model.*;
import com.amux.zeroflaw.security.EngineRegistry;
import com.amux.zeroflaw.security.RawFinding;
import com.amux.zeroflaw.security.SecurityEngine;
import com.amux.zeroflaw.security.SupportedLanguage;
import com.amux.zeroflaw.github.GitHubService;
import com.amux.zeroflaw.github.GitHubService.RepoAddress;
import com.amux.zeroflaw.github.GitHubService.SourceFile;
import org.springframework.stereotype.Service;
import org.springframework.beans.factory.annotation.Autowired;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.HexFormat;
import java.util.List;
import java.util.UUID;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.Set;

@Service
public class ScanService {
    public static final int MAX_BYTES = 5 * 1024 * 1024;

    private final EngineRegistry engineRegistry;
    private final ScanRecordRepository scanRecords;
    private final SubscriptionRepository subscriptions;
    private final VulnerabilityReportRepository reports;
    private final RemediationProvider remediationProvider;
    private GitHubService githubService;
    private UserRepository users;
    private SecurityEngineConfigRepository engineConfigs;

    public ScanService(EngineRegistry engineRegistry,
                       ScanRecordRepository scanRecords,
                       SubscriptionRepository subscriptions,
                       VulnerabilityReportRepository reports,
                       RemediationProvider remediationProvider) {
        this.engineRegistry = engineRegistry;
        this.scanRecords = scanRecords;
        this.subscriptions = subscriptions;
        this.reports = reports;
        this.remediationProvider = remediationProvider;
    }

    @Autowired
    public ScanService(EngineRegistry engineRegistry,
                       ScanRecordRepository scanRecords,
                       SubscriptionRepository subscriptions,
                       VulnerabilityReportRepository reports,
                       RemediationProvider remediationProvider,
                       SecurityEngineConfigRepository engineConfigs,
                       GitHubService githubService,
                       UserRepository users) {
        this(engineRegistry, scanRecords, subscriptions, reports, remediationProvider);
        this.engineConfigs = engineConfigs;
        this.githubService = githubService;
        this.users = users;
    }

    public ScanResponse validateCode(String sourceCode, String language, String fileName,
                                     ScanRecord.InputType inputType, String userId,
                                     String guestIp) {
        if (sourceCode == null || sourceCode.getBytes(StandardCharsets.UTF_8).length > MAX_BYTES) {
            throw new IllegalArgumentException("Source payload exceeds the 5 MB limit");
        }

        SupportedLanguage detected = language != null
                ? SupportedLanguage.fromName(language)
                : SupportedLanguage.fromFileName(fileName);

        String scanId = UUID.randomUUID().toString();
        long started = System.nanoTime();

        if (detected == SupportedLanguage.UNSUPPORTED_LANGUAGE) {
            saveRecord(scanId, userId, guestIp, detected.name(),
                    inputType, ScanRecord.Status.UNSUPPORTED_LANGUAGE, 0, started);
            sourceCode = null;
            return new ScanResponse(scanId, "UNSUPPORTED_LANGUAGE", 0, false, List.of());
        }

        SecurityEngine engine = engineRegistry.get("SQLI_GUARD")
                .orElseThrow(() -> new IllegalStateException("SQLI_GUARD engine unavailable"));
        requireEngineActive();
        List<RawFinding> findings = engine.analyze(sourceCode, detected);
        ScanRecord.Status status = findings.isEmpty()
                ? ScanRecord.Status.SAFE
                : ScanRecord.Status.VULNERABLE;

        saveRecord(scanId, userId, guestIp, detected.name(),
                inputType, status, findings.size(), started);

        if (findings.isEmpty()) {
            sourceCode = null;
            return new ScanResponse(scanId, "SAFE", 0, true, List.of());
        }

        if (hasActiveQuota(userId)) {
            String filePath = inputType == ScanRecord.InputType.FILE && fileName != null && !fileName.isBlank()
                    ? fileName : "snippet";
            List<FindingDetail> details = remediationProvider.remediations(findings).stream()
                    .map(finding -> withFilePath(finding, filePath)).toList();
            savePaidReport(scanId, details);
            consumeQuota(userId);
            sourceCode = null;
            return new ScanResponse(scanId, "VULNERABLE", findings.size(), true, details);
        }

        sourceCode = null;
        return new ScanResponse(scanId, "VULNERABLE", findings.size(), false, List.of());
    }

    public RepoScanResponse validateRepository(RepoScanRequest request, String userId, String guestIp) {
        requireRepositoryServices();
        RepoAddress address = githubService.parseRepoUrl(request.repoUrl());
        String branch = request.branch() == null || request.branch().isBlank()
                ? address.branch() : request.branch().trim();
        String accessToken = connectedToken(userId, request.useConnectedGithub());
        if (branch == null || branch.isBlank()) {
            branch = githubService.resolveDefaultBranch(address.owner(), address.repo(), accessToken);
        }
        List<SourceFile> files = githubService.fetchFilteredSourceFiles(
                address.owner(), address.repo(), branch, address.subpath(), accessToken);
        String scanId = UUID.randomUUID().toString();
        long started = System.nanoTime();
        List<RawFinding> rawFindings = new ArrayList<>();
        List<FindingDetail> details = new ArrayList<>();
        List<RepoScanResponse.FindingPreview> previews = new ArrayList<>();
        Set<String> vulnerableFiles = new LinkedHashSet<>();
        boolean paid = hasActiveQuota(userId);
        try {
            SecurityEngine engine = engineRegistry.get("SQLI_GUARD")
                    .orElseThrow(() -> new IllegalStateException("SQLI_GUARD engine unavailable"));
            requireEngineActive();
            for (SourceFile file : files) {
                String source = new String(file.content(), StandardCharsets.UTF_8);
                try {
                    List<RawFinding> fileFindings = engine.analyze(source, file.language());
                    if (!fileFindings.isEmpty()) {
                        vulnerableFiles.add(file.path());
                        rawFindings.addAll(fileFindings);
                        if (!paid) {
                            for (RawFinding finding : fileFindings) {
                                previews.add(new RepoScanResponse.FindingPreview(
                                        file.path(), null, finding.sink(), "[REDACTED]", "[REDACTED]"));
                            }
                        } else {
                            for (FindingDetail finding : remediationProvider.remediations(fileFindings)) {
                                details.add(withFilePath(finding, file.path()));
                            }
                        }
                    }
                } finally {
                    source = null;
                    file.clear();
                }
            }
            ScanRecord.Status status = rawFindings.isEmpty()
                    ? ScanRecord.Status.SAFE : ScanRecord.Status.VULNERABLE;
            ScanRecord record = new ScanRecord(scanId, userId,
                    userId == null ? sha256(guestIp == null ? "unknown" : guestIp) : null,
                    "SQLI_GUARD", "MULTI", ScanRecord.InputType.REPOSITORY, status,
                    rawFindings.size(),
                    Math.max(0, (System.nanoTime() - started) / 1_000_000),
                    Instant.now(), address.owner() + "/" + address.repo(), branch, address.subpath(),
                    files.size(), List.copyOf(vulnerableFiles));
            scanRecords.save(record);
            if (paid) {
                if (!details.isEmpty()) savePaidReport(scanId, details);
                consumeQuota(userId);
            }
            return new RepoScanResponse(scanId, status.name(), record.repoFullName(),
                    files.size(), List.copyOf(vulnerableFiles), paid,
                    paid ? List.copyOf(details) : List.of(),
                    paid ? List.of() : List.copyOf(previews), record.scanDurationMs());
        } finally {
            files.forEach(SourceFile::clear);
        }
    }

    public VulnerabilityReport unlockRepositoryReport(String scanId, String userId) {
        requireRepositoryServices();
        if (scanId == null || scanId.isBlank()) throw new IllegalArgumentException("scanId is required");
        ScanRecord existing = scanRecords.findById(scanId)
                .orElseThrow(() -> new IllegalArgumentException("Scan not found"));
        if (existing.repoFullName() == null || existing.repoBranch() == null) {
            throw new IllegalArgumentException("Scan is not a repository scan");
        }
        if (existing.userId() != null && !existing.userId().equals(userId)) {
            throw new SecurityException("Report does not belong to this developer");
        }
        VulnerabilityReport existingReport = reports.findByScanId(scanId).orElse(null);
        if (existingReport != null && userId != null && userId.equals(existing.userId())) {
            return existingReport;
        }
        if (!hasActiveQuota(userId)) {
            throw new SecurityException("An active subscription with remaining quota is required");
        }
        String[] parts = existing.repoFullName().split("/", 2);
        if (parts.length != 2) throw new IllegalArgumentException("Repository scan metadata is invalid");
        String accessToken = availableToken(userId);
        List<SourceFile> files = githubService.fetchFilteredSourceFiles(
                parts[0], parts[1], existing.repoBranch(), existing.repoSubpath(), accessToken);
        try {
            SecurityEngine engine = engineRegistry.get("SQLI_GUARD")
                    .orElseThrow(() -> new IllegalStateException("SQLI_GUARD engine unavailable"));
            requireEngineActive();
            List<FindingDetail> details = new ArrayList<>();
            for (SourceFile file : files) {
                String source = new String(file.content(), StandardCharsets.UTF_8);
                try {
                    List<RawFinding> findings = engine.analyze(source, file.language());
                    for (FindingDetail finding : remediationProvider.remediations(findings)) {
                        details.add(withFilePath(finding, file.path()));
                    }
                } finally {
                    source = null;
                    file.clear();
                }
            }
            VulnerabilityReport report = savePaidReport(scanId, details);
            if (existing.userId() == null) {
                scanRecords.save(new ScanRecord(existing.id(), userId, null, existing.engineCode(),
                        existing.language(), existing.inputType(), existing.status(),
                        existing.vulnerabilityCount(), existing.scanDurationMs(), existing.createdAt(),
                        existing.repoFullName(), existing.repoBranch(), existing.repoSubpath(), existing.filesScanned(),
                        existing.vulnerableFiles()));
            }
            consumeQuota(userId);
            return report;
        } finally {
            files.forEach(SourceFile::clear);
        }
    }

    public VulnerabilityReport unlockReport(String scanId, UnlockRequest request, String userId) {
        if (scanId == null || scanId.isBlank()) {
            throw new IllegalArgumentException("scanId is required");
        }
        if (!hasActiveQuota(userId)) {
            throw new SecurityException("An active subscription with remaining quota is required");
        }
        ScanRecord existingScan = scanRecords.findById(scanId).orElse(null);
        if (existingScan != null && existingScan.repoFullName() != null) {
            throw new IllegalArgumentException("Repository scans must be unlocked with the repository report endpoint");
        }
        if (request.sourceCode() == null
                || request.sourceCode().getBytes(StandardCharsets.UTF_8).length > MAX_BYTES) {
            throw new IllegalArgumentException("Source payload exceeds the 5 MB limit");
        }

        SupportedLanguage language = request.language() != null
                ? SupportedLanguage.fromName(request.language())
                : SupportedLanguage.fromFileName(request.fileName());
        if (language == SupportedLanguage.UNSUPPORTED_LANGUAGE) {
            throw new IllegalArgumentException("Unsupported source language");
        }

        SecurityEngine engine = engineRegistry.get("SQLI_GUARD")
                .orElseThrow(() -> new IllegalStateException("SQLI_GUARD engine unavailable"));
        requireEngineActive();
        List<RawFinding> findings = engine.analyze(request.sourceCode(), language);
        String filePath = request.fileName() == null || request.fileName().isBlank()
                ? "snippet" : request.fileName();
        List<FindingDetail> details = remediationProvider.remediations(findings).stream()
                .map(finding -> withFilePath(finding, filePath)).toList();
        VulnerabilityReport report = savePaidReport(scanId, details);
        ScanRecord existing = scanRecords.findById(scanId).orElse(null);
        if (existing != null && existing.userId() == null) {
            scanRecords.save(new ScanRecord(
                    existing.id(), userId, null, existing.engineCode(),
                    existing.language(), existing.inputType(), existing.status(),
                    existing.vulnerabilityCount(), existing.scanDurationMs(),
                    existing.createdAt(), existing.repoFullName(), existing.repoBranch(),
                    existing.repoSubpath(), existing.filesScanned(), existing.vulnerableFiles()));
        }
        consumeQuota(userId);
        request = null;
        return report;
    }

    public VulnerabilityReport getReport(String scanId, String userId) {
        ScanRecord record = scanRecords.findById(scanId)
                .orElseThrow(() -> new IllegalArgumentException("Scan not found"));
        if (userId == null || record.userId() == null || !record.userId().equals(userId)) {
            throw new SecurityException("Report does not belong to this developer");
        }
        return reports.findByScanId(scanId)
                .orElseThrow(() -> new IllegalArgumentException("Unlocked report not found"));
    }

    public ScanRecord getScanRecord(String scanId) {
        return scanRecords.findById(scanId)
                .orElseThrow(() -> new IllegalArgumentException("Scan not found"));
    }

    private void requireEngineActive() {
        if (engineConfigs == null) {
            return;
        }
        boolean active = engineConfigs.findByEngineCode("SQLI_GUARD")
                .map(SecurityEngineConfig::isActive)
                .orElse(false);
        if (!active) {
            throw new EngineUnavailableException("SQLI_GUARD engine unavailable");
        }
    }

    public static class EngineUnavailableException extends RuntimeException {
        public EngineUnavailableException(String message) {
            super(message);
        }
    }

    private boolean hasActiveQuota(String userId) {
        if (userId == null || userId.isBlank()) {
            return false;
        }
        return subscriptions.findByUserId(userId)
                .filter(subscription -> subscription.status() == Subscription.Status.ACTIVE)
                .filter(subscription -> subscription.expiresAt() == null
                        || subscription.expiresAt().isAfter(Instant.now()))
                .filter(subscription -> subscription.scansUsedThisCycle()
                        < subscription.monthlyScanQuota())
                .isPresent();
    }

    private void consumeQuota(String userId) {
        if (userId == null) {
            return;
        }
        subscriptions.findByUserId(userId).ifPresent(subscription ->
                subscriptions.save(new Subscription(
                        subscription.id(), subscription.userId(), subscription.engineCode(),
                        subscription.planAmountInr(), subscription.planAmountUsd(),
                        subscription.currency(), subscription.status(),
                        subscription.monthlyScanQuota(),
                        subscription.scansUsedThisCycle() + 1,
                        subscription.razorpaySubId(), subscription.startsAt(),
                        subscription.expiresAt())));
    }

    private VulnerabilityReport savePaidReport(String scanId, List<FindingDetail> findings) {
        String reportId = reports.findByScanId(scanId)
                .map(VulnerabilityReport::id)
                .orElseGet(() -> UUID.randomUUID().toString());
        String verificationHash = sha256(scanId + ":" + findings.toString());
        ScanRecord scanRecord = scanRecords.findById(scanId).orElse(null);
        VulnerabilityReport report = new VulnerabilityReport(
                reportId, scanId,
                findings.isEmpty()
                        ? "No SQL injection vulnerabilities were detected."
                        : findings.size() + " deterministic SQL injection finding(s) require remediation.",
                List.copyOf(findings), verificationHash, Instant.now(),
                scanRecord == null ? null : scanRecord.repoFullName(),
                scanRecord == null ? 0 : scanRecord.filesScanned());
        return reports.save(report);
    }

    private String connectedToken(String userId, boolean requested) {
        if (!requested) return null;
        if (userId == null || users == null) {
            throw new SecurityException("Connect a GitHub account to scan private repositories");
        }
        User user = users.findById(userId)
                .orElseThrow(() -> new SecurityException("Developer account not found"));
        if (user.githubAccessToken() == null || user.githubAccessToken().isBlank()) {
            throw new SecurityException("Connect a GitHub account to scan private repositories");
        }
        return githubService.decryptToken(user.githubAccessToken());
    }

    private String availableToken(String userId) {
        if (userId == null || users == null) return null;
        return users.findById(userId)
                .map(User::githubAccessToken)
                .filter(token -> !token.isBlank())
                .map(githubService::decryptToken)
                .orElse(null);
    }

    private void requireRepositoryServices() {
        if (githubService == null || users == null) {
            throw new IllegalStateException("GitHub repository scanning is unavailable");
        }
    }

    private static FindingDetail withFilePath(FindingDetail finding, String filePath) {
        return new FindingDetail(finding.line(), finding.column(), finding.sink(), finding.ruleId(),
                finding.severity(), finding.whyItIsUnsafe(), finding.exploitExample(),
                finding.secureCodeFix(), filePath);
    }

    private void saveRecord(String scanId, String userId, String guestIp,
                            String language, ScanRecord.InputType inputType,
                            ScanRecord.Status status, int vulnerabilityCount,
                            long startedNanos) {
        scanRecords.save(new ScanRecord(
                scanId,
                userId,
                userId == null ? sha256(guestIp == null ? "unknown" : guestIp) : null,
                "SQLI_GUARD",
                language,
                inputType == null ? ScanRecord.InputType.PASTE : inputType,
                status,
                vulnerabilityCount,
                Math.max(0, (System.nanoTime() - startedNanos) / 1_000_000),
                Instant.now()
        ));
    }

    private static String sha256(String value) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(digest.digest(value.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception exception) {
            throw new IllegalStateException("SHA-256 unavailable");
        }
    }
}
