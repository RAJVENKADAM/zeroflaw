package com.amux.zeroflaw.config;

import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.web.cors.CorsConfiguration;

import static org.assertj.core.api.Assertions.assertThat;

class SecurityConfigTest {
    private final SecurityConfig securityConfig = new SecurityConfig();

    @Test
    void publicStatsAndScannerAllowCrossOriginDashboardRequestsWithoutCredentials() {
        CorsConfiguration stats = corsFor("/api/v1/public/stats");
        CorsConfiguration scanner = corsFor("/api/v1/scans/validate");

        assertThat(stats.checkOrigin("https://amux.github.io")).isEqualTo("https://amux.github.io");
        assertThat(scanner.checkOrigin("https://amux.github.io")).isEqualTo("https://amux.github.io");
        assertThat(stats.getAllowCredentials()).isFalse();
        assertThat(scanner.getAllowCredentials()).isFalse();
    }

    @Test
    void otherApiRoutesKeepTheExistingRestrictedCorsPolicy() {
        CorsConfiguration cors = corsFor("/api/v1/account");

        assertThat(cors.checkOrigin("http://localhost:5173")).isEqualTo("http://localhost:5173");
        assertThat(cors.checkOrigin("https://amux.in")).isEqualTo("https://amux.in");
        assertThat(cors.checkOrigin("https://" + "zeroflaw.amux.in")).isEqualTo("https://" + "zeroflaw.amux.in");
        assertThat(cors.checkOrigin("https://" + "amux-tech.github.io")).isEqualTo("https://" + "amux-tech.github.io");
        assertThat(cors.checkOrigin("https://evil.example.com")).isNull();
    }

    private CorsConfiguration corsFor(String path) {
        return securityConfig.corsConfigurationSource()
                .getCorsConfiguration(new MockHttpServletRequest("GET", path));
    }
}
