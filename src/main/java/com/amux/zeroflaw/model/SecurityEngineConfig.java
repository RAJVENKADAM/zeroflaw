package com.amux.zeroflaw.model;

import org.springframework.data.annotation.Id;
import org.springframework.data.mongodb.core.index.Indexed;
import org.springframework.data.mongodb.core.mapping.Document;

import java.time.Instant;

@Document("security_engines")
public record SecurityEngineConfig(
        @Id String id,
        @Indexed(unique = true) String engineCode,
        String name,
        String description,
        boolean isActive,
        String version,
        Instant createdAt
) {
}
