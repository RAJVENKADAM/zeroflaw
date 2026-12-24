package com.amux.zeroflaw.model;

public record CliFindingMetadata(
        String filePath,
        int lineNumber,
        String language,
        String severity,
        String ruleId,
        String remediationSummary
) {
}
