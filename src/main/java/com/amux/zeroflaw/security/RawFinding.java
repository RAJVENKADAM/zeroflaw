package com.amux.zeroflaw.security;

public record RawFinding(
        String engineId,
        SupportedLanguage language,
        int line,
        int column,
        String sink,
        String vulnerableExpression,
        String ruleId
) {
}
