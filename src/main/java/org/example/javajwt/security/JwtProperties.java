package org.example.javajwt.security;

import lombok.Getter;
import lombok.Setter;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

@Component
@ConfigurationProperties(prefix = "app.jwt")
@Getter @Setter
public class JwtProperties {
    private String secret;            // Base64 256-bit
    private long accessExpMinutes;    // לדוגמה 15
    private long refreshExpDays;      // לדוגמה 7
    private String header = "Authorization";
    private String tokenPrefix = "Bearer ";
}
