package com.amux.zeroflaw.security;

import java.util.List;
import java.util.Set;

public interface SecurityEngine {
    String engineId();

    String displayName();

    Set<SupportedLanguage> supportedLanguages();

    List<RawFinding> analyze(String sourceCode, SupportedLanguage language);
}
