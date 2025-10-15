package org.example.javajwt.services;

import lombok.RequiredArgsConstructor;
import org.example.javajwt.security.JwtProperties;
import org.example.javajwt.security.JwtUtil;
import org.springframework.security.web.authentication.logout.LogoutHandler;
import org.springframework.stereotype.Component;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

@Component
@RequiredArgsConstructor
public class CustomLogoutHandler implements LogoutHandler {

    private final JwtProperties props;
    private final JwtUtil jwt;
    private final TokenBlacklistService blacklist;

    @Override
    public void logout(HttpServletRequest request, HttpServletResponse response,
                       org.springframework.security.core.Authentication authentication) {

        String header = request.getHeader(props.getHeader());
        if (header != null && header.startsWith(props.getTokenPrefix())) {
            String access = header.substring(props.getTokenPrefix().length());
            blacklist.blacklist(jwt.getJti(access), jwt.getExpiry(access), "logout");
        }
    }
}
