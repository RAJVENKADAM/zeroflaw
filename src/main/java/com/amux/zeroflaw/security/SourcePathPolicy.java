package com.amux.zeroflaw.security;

import java.util.Locale;

public final class SourcePathPolicy {
    private SourcePathPolicy() {
    }

    public static boolean isTestSource(String path) {
        if (path == null || path.isBlank()) {
            return false;
        }
        String normalized = path.toLowerCase(Locale.ROOT).replace('\\', '/');
        String fileName = normalized.substring(normalized.lastIndexOf('/') + 1);
        return normalized.startsWith("src/test/")
                || normalized.contains("/src/test/")
                || fileName.endsWith("_test.go")
                || (fileName.startsWith("test_") && fileName.endsWith(".py"))
                || fileName.endsWith(".spec.ts")
                || fileName.endsWith(".test.js");
    }
}
