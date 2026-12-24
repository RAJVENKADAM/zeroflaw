package com.amux.zeroflaw.security;

import java.util.Locale;

public enum SupportedLanguage {
    JAVA,
    PYTHON,
    JAVASCRIPT,
    TYPESCRIPT,
    PHP,
    CSHARP,
    GO,
    UNSUPPORTED_LANGUAGE;

    public static SupportedLanguage fromFileName(String fileName) {
        if (fileName == null) {
            return UNSUPPORTED_LANGUAGE;
        }
        String lower = fileName.trim().toLowerCase(Locale.ROOT);
        int dot = lower.lastIndexOf('.');
        if (dot < 0) {
            return UNSUPPORTED_LANGUAGE;
        }
        return switch (lower.substring(dot + 1)) {
            case "java" -> JAVA;
            case "py" -> PYTHON;
            case "js", "jsx", "mjs", "cjs" -> JAVASCRIPT;
            case "ts", "tsx" -> TYPESCRIPT;
            case "php", "phtml" -> PHP;
            case "cs" -> CSHARP;
            case "go" -> GO;
            default -> UNSUPPORTED_LANGUAGE;
        };
    }

    public static SupportedLanguage fromName(String name) {
        if (name == null) {
            return UNSUPPORTED_LANGUAGE;
        }
        return switch (name.trim().toLowerCase(Locale.ROOT)) {
            case "java" -> JAVA;
            case "python", "py" -> PYTHON;
            case "javascript", "js" -> JAVASCRIPT;
            case "typescript", "ts" -> TYPESCRIPT;
            case "php" -> PHP;
            case "c#", "csharp", "cs" -> CSHARP;
            case "go", "golang" -> GO;
            default -> UNSUPPORTED_LANGUAGE;
        };
    }
}
