package org.example.javajwt;

import lombok.RequiredArgsConstructor;
import org.example.javajwt.entity.User;
import org.example.javajwt.repository.UserRepository;
import org.springframework.boot.CommandLineRunner;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;

@Component
@RequiredArgsConstructor
public class DataLoader implements CommandLineRunner {

    private final UserRepository users;
    private final PasswordEncoder encoder;

    @Override
    public void run(String... args) {
        if (users.findByUsername("user").isEmpty()) {
            users.save(User.builder()
                    .username("user")
                    .password(encoder.encode("P@ssw0rd"))
                    .build());
        }
    }

    }

