package com.amux.zeroflaw.security;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class SupportedLanguageTest {
    @Test
    void resolvesAllSupportedExtensions() {
        assertThat(SupportedLanguage.fromFileName("Main.java")).isEqualTo(SupportedLanguage.JAVA);
        assertThat(SupportedLanguage.fromFileName("service.py")).isEqualTo(SupportedLanguage.PYTHON);
        assertThat(SupportedLanguage.fromFileName("app.js")).isEqualTo(SupportedLanguage.JAVASCRIPT);
        assertThat(SupportedLanguage.fromFileName("app.ts")).isEqualTo(SupportedLanguage.TYPESCRIPT);
        assertThat(SupportedLanguage.fromFileName("index.php")).isEqualTo(SupportedLanguage.PHP);
        assertThat(SupportedLanguage.fromFileName("Program.cs")).isEqualTo(SupportedLanguage.CSHARP);
        assertThat(SupportedLanguage.fromFileName("main.go")).isEqualTo(SupportedLanguage.GO);
        assertThat(SupportedLanguage.fromFileName("script.rb")).isEqualTo(SupportedLanguage.UNSUPPORTED_LANGUAGE);
    }
}
