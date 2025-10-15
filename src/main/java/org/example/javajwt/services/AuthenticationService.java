package org.example.javajwt.services;

import lombok.RequiredArgsConstructor;
import org.example.javajwt.security.JwtUtil;
import org.example.javajwt.dto.AuthenticationRequest;
import org.example.javajwt.dto.AuthenticationResponse;
import org.springframework.security.authentication.*;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Service;

@Service
@RequiredArgsConstructor
public class AuthenticationService {

    private final AuthenticationManager authManager;
    private final JwtUtil jwt;

    public AuthenticationResponse login(AuthenticationRequest req) {
        Authentication a = authManager.authenticate(
                new UsernamePasswordAuthenticationToken(req.getUsername(), req.getPassword()));

        String access = jwt.generateAccessToken(req.getUsername());
        String refresh = jwt.generateRefreshToken(req.getUsername());
        return new AuthenticationResponse(access, refresh);
    }
}
