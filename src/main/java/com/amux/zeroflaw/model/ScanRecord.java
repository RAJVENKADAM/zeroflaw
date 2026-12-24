package com.amux.zeroflaw.model;

import org.springframework.data.annotation.Id;
import org.springframework.data.mongodb.core.mapping.Document;

import java.time.Instant;

@Document("scan_records")
public record ScanRecord(
        @Id String id,
        String userId,
        String guestIpHash,
        String engineCode,
        String language,
        InputType inputType,
        Status status,
        int vulnerabilityCount,
        long scanDurationMs,
        Instant createdAt,
        String repoFullName,
        String repoBranch,
        String repoSubpath,
        int filesScanned,
        java.util.List<String> vulnerableFiles,
        String commitHash,
        int securityScore,
        java.util.List<CliFindingMetadata> cliFindings
) {
    public ScanRecord {
        vulnerableFiles = vulnerableFiles == null ? java.util.List.of() : java.util.List.copyOf(vulnerableFiles);
        cliFindings = cliFindings == null ? java.util.List.of() : java.util.List.copyOf(cliFindings);
    }

    public ScanRecord(String id, String userId, String guestIpHash, String engineCode,
                      String language, InputType inputType, Status status,
                      int vulnerabilityCount, long scanDurationMs, Instant createdAt,
                      String repoFullName, String repoBranch, String repoSubpath,
                      int filesScanned, java.util.List<String> vulnerableFiles) {
        this(id, userId, guestIpHash, engineCode, language, inputType, status,
                vulnerabilityCount, scanDurationMs, createdAt, repoFullName, repoBranch,
                repoSubpath, filesScanned, vulnerableFiles, null, 0, java.util.List.of());
    }

    public ScanRecord(String id, String userId, String guestIpHash, String engineCode,
                      String language, InputType inputType, Status status,
                      int vulnerabilityCount, long scanDurationMs, Instant createdAt) {
        this(id, userId, guestIpHash, engineCode, language, inputType, status,
                vulnerabilityCount, scanDurationMs, createdAt, null, null, null, 0,
                java.util.List.of(), null, 0, java.util.List.of());
    }

    public enum InputType { PASTE, FILE, REPOSITORY }
    public enum Status { SAFE, VULNERABLE, UNSUPPORTED_LANGUAGE }
}
