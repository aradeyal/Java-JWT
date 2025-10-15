package org.example.javajwt.services;

import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.Map;
import java.util.concurrent.*;

@Service
@Slf4j
public class TokenBlacklistService {

    private final ConcurrentMap<String, Instant> blacklist = new ConcurrentHashMap<>();
    private final ScheduledExecutorService cleaner = Executors.newSingleThreadScheduledExecutor();

    public TokenBlacklistService() {
        cleaner.scheduleAtFixedRate(this::cleanup, 60, 60, TimeUnit.SECONDS);
    }

    public void blacklist(String jti, Instant expiresAt, String reason) {
        if (jti == null || expiresAt == null) return;
        blacklist.put(jti, expiresAt);
        log.info("Blacklisted jti={} until {} ({})", jti, expiresAt, reason);
    }

    public boolean isBlacklisted(String jti) {
        Instant exp = blacklist.get(jti);
        if (exp == null) return false;
        if (exp.isBefore(Instant.now())) {
            blacklist.remove(jti);
            return false;
        }
        return true;
    }

    private void cleanup() {
        Instant now = Instant.now();
        for (Map.Entry<String, Instant> e : blacklist.entrySet()) {
            if (e.getValue().isBefore(now)) {
                blacklist.remove(e.getKey());
            }
        }
    }
}
