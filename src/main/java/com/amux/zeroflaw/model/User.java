package com.amux.zeroflaw.model;

import org.springframework.data.annotation.Id;
import org.springframework.data.mongodb.core.index.Indexed;
import org.springframework.data.mongodb.core.mapping.Document;

import java.time.Instant;

@Document("users")
public record User(
        @Id String id,
        @Indexed(unique = true) String email,
        String passwordHash,
        String fullName,
        Role role,
        String countryCode,
        Instant createdAt,
        String githubAccessToken,
        String githubUsername
) {
    public User(String id, String email, String passwordHash, String fullName,
                Role role, String countryCode, Instant createdAt) {
        this(id, email, passwordHash, fullName, role, countryCode, createdAt, null, null);
    }

    public enum Role { DEVELOPER, ADMIN }
}
