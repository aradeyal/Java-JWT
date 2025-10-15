package org.example.javajwt.services;

import io.jsonwebtoken.JwtException;
import lombok.RequiredArgsConstructor;
import org.example.javajwt.security.JwtUtil;
import org.example.javajwt.dto.AuthenticationResponse;
import org.springframework.stereotype.Service;

@Service
@RequiredArgsConstructor
public class RefreshTokenService {

    private final JwtUtil jwt;
    private final TokenBlacklistService blacklist;

    public AuthenticationResponse refresh(String refreshToken) {
        if (!"refresh".equals(jwt.getType(refreshToken)))
            throw new JwtException("Not a refresh token");

        // rotation: הוסף את ה-refresh הישן ל-blacklist
        blacklist.blacklist(jwt.getJti(refreshToken), jwt.getExpiry(refreshToken), "rotation");

        String username = jwt.getSubject(refreshToken);
        String newAccess = jwt.generateAccessToken(username);
        String newRefresh = jwt.generateRefreshToken(username);
        return new AuthenticationResponse(newAccess, newRefresh);
    }
}
