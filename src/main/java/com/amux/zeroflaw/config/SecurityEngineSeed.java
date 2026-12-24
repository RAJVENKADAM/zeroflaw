package com.amux.zeroflaw.config;

import com.amux.zeroflaw.model.SecurityEngineConfig;
import com.amux.zeroflaw.model.SecurityEngineConfigRepository;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.stereotype.Component;

import java.time.Instant;

@Component
public class SecurityEngineSeed implements ApplicationRunner {
    private final SecurityEngineConfigRepository repositories;

    public SecurityEngineSeed(SecurityEngineConfigRepository repositories) {
        this.repositories = repositories;
    }

    @Override
    public void run(ApplicationArguments args) {
        if (repositories.findByEngineCode("SQLI_GUARD").isEmpty()) {
            repositories.save(new SecurityEngineConfig(
                    null,
                    "SQLI_GUARD",
                    "SQL Injection Guard",
                    "Deterministic Tree-sitter SQL injection verification",
                    true,
                    "1.0.0",
                    Instant.now()
            ));
        }
    }
}
