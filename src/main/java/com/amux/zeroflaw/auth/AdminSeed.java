package com.amux.zeroflaw.auth;

import com.amux.zeroflaw.model.User;
import com.amux.zeroflaw.model.UserRepository;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;

import java.time.Instant;
import java.util.UUID;

@Component
public class AdminSeed implements ApplicationRunner {
    private final UserRepository users;
    private final PasswordEncoder passwordEncoder;
    private final String email;
    private final String password;

    public AdminSeed(UserRepository users,
                     PasswordEncoder passwordEncoder,
                     @Value("${zeroflaw.admin.email:admin@zeroflaw.local}") String email,
                     @Value("${zeroflaw.admin.password:Admin@123}") String password) {
        this.users = users;
        this.passwordEncoder = passwordEncoder;
        this.email = email;
        this.password = password;
    }

    @Override
    public void run(ApplicationArguments args) {
        String normalized = email.trim().toLowerCase();
        if (users.findByEmail(normalized).isPresent()) {
            return;
        }
        users.save(new User(
                UUID.randomUUID().toString(), normalized,
                passwordEncoder.encode(password), "ZeroFlaw Administrator",
                User.Role.ADMIN, "IN", Instant.now()));
    }
}
