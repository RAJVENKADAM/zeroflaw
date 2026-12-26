package com.amux.zeroflaw.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.header.writers.ReferrerPolicyHeaderWriter;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsConfigurationSource;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;

import java.util.List;
import com.amux.zeroflaw.auth.JwtAuthenticationFilter;

@Configuration
public class SecurityConfig {
    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http,
                                                   GuestRateLimitFilter rateLimitFilter,
                                                   JwtAuthenticationFilter jwtAuthenticationFilter) throws Exception {
        http
                .cors(Customizer.withDefaults())
                .csrf(csrf -> csrf.disable())
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers("/api/v1/auth/**",
                                "/api/v1/health",
                                "/api/v1/public/**",
                                "/api/v1/scans/validate",
                                "/api/v1/scans/validate-repo",
                                "/api/v1/scans/*/pdf",
                                "/", "/index.html", "/styles.css", "/app.js",
                                "/api-config.js", "/favicon.ico", "/.nojekyll",
                                "/api/cli/device/code",
                                "/api/cli/device/token").permitAll()
                        .requestMatchers("/api/cli/device/approve",
                                "/api/cli/scans", "/api/cli/scans/**").hasRole("DEVELOPER")
                        .requestMatchers("/api/v1/admin/**").hasRole("ADMIN")
                        .requestMatchers("/api/v1/github/**",
                                "/api/v1/scans/*/unlock-repo-report").hasRole("DEVELOPER")
                        .requestMatchers("/api/v1/billing/**",
                                "/api/v1/developer/**",
                                "/api/v1/scans/*/unlock-report",
                                "/api/v1/scans/*/report").hasAnyRole("DEVELOPER", "ADMIN")
                        .anyRequest().authenticated())
                .headers(headers -> headers
                        .frameOptions(frame -> frame.deny())
                        .contentTypeOptions(Customizer.withDefaults())
                        .contentSecurityPolicy(csp -> csp.policyDirectives(
                                "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'"))
                        .referrerPolicy(referrer -> referrer.policy(
                                ReferrerPolicyHeaderWriter.ReferrerPolicy.NO_REFERRER)));
        http.addFilterBefore(rateLimitFilter,
                UsernamePasswordAuthenticationFilter.class);
        http.addFilterBefore(jwtAuthenticationFilter,
                UsernamePasswordAuthenticationFilter.class);
        return http.build();
    }

    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }

    @Bean
    public CorsConfigurationSource corsConfigurationSource() {
        CorsConfiguration configuration = new CorsConfiguration();
        configuration.setAllowedOrigins(List.of(
                "http://localhost:5173",
                "https://amux.in",
                "https://" + "zeroflaw.amux.in",
                "https://" + "amux-tech.github.io"));
        configuration.setAllowedMethods(List.of("GET", "POST", "PATCH", "DELETE", "OPTIONS"));
        configuration.setAllowedHeaders(List.of("Content-Type", "X-User-Id", "Authorization"));
        configuration.setExposedHeaders(List.of("Retry-After"));
        configuration.setAllowCredentials(true);
        UrlBasedCorsConfigurationSource source = new UrlBasedCorsConfigurationSource();
        CorsConfiguration publicConfiguration = new CorsConfiguration();
        publicConfiguration.setAllowedOriginPatterns(List.of("*"));
        publicConfiguration.setAllowedMethods(List.of("GET", "POST", "OPTIONS"));
        publicConfiguration.setAllowedHeaders(List.of("Content-Type", "Authorization"));
        publicConfiguration.setExposedHeaders(List.of("Retry-After"));
        publicConfiguration.setAllowCredentials(false);
        source.registerCorsConfiguration("/api/v1/public/**", publicConfiguration);
        source.registerCorsConfiguration("/api/v1/scans/validate", publicConfiguration);
        source.registerCorsConfiguration("/api/**", configuration);
        return source;
    }
}
