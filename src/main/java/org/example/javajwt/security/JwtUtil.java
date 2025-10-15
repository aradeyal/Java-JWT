package org.example.javajwt.security;

import io.jsonwebtoken.*;
import io.jsonwebtoken.security.Keys;
import jakarta.annotation.PostConstruct;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;

import java.security.Key;
import java.time.Instant;
import java.util.Date;
import java.util.UUID;

@Component
@RequiredArgsConstructor
public class JwtUtil {

    private final JwtProperties props;
    private Key key;

    @PostConstruct
    void init() {
        this.key = Keys.hmacShaKeyFor(java.util.Base64.getDecoder().decode(props.getSecret()));
    }

    public String generateAccessToken(String username) {
        Instant now = Instant.now();
        Instant exp = now.plusSeconds(props.getAccessExpMinutes() * 60);
        return Jwts.builder()
                .setId(UUID.randomUUID().toString())
                .setSubject(username)
                .setIssuedAt(Date.from(now))
                .setExpiration(Date.from(exp))
                .claim("typ", "access")
                .signWith(key, SignatureAlgorithm.HS256)
                .compact();
    }

    public String generateRefreshToken(String username) {
        Instant now = Instant.now();
        Instant exp = now.plusSeconds(props.getRefreshExpDays() * 24 * 60 * 60);
        return Jwts.builder()
                .setId(UUID.randomUUID().toString())
                .setSubject(username)
                .setIssuedAt(Date.from(now))
                .setExpiration(Date.from(exp))
                .claim("typ", "refresh")
                .signWith(key, SignatureAlgorithm.HS256)
                .compact();
    }

    public Jws<Claims> parse(String token) {
        return Jwts.parserBuilder().setSigningKey(key).build().parseClaimsJws(token);
    }

    public String getType(String token)    { return (String) parse(token).getBody().get("typ"); }
    public String getSubject(String token) { return parse(token).getBody().getSubject(); }
    public String getJti(String token)     { return parse(token).getBody().getId(); }
    public Instant getExpiry(String token) { return parse(token).getBody().getExpiration().toInstant(); }
}
