package org.example.javajwt.controller;

import lombok.RequiredArgsConstructor;
import org.example.javajwt.dto.AuthenticationRequest;
import org.example.javajwt.dto.AuthenticationResponse;
import org.example.javajwt.dto.RefreshTokenRequest;
import org.example.javajwt.services.AuthenticationService;
import org.example.javajwt.services.RefreshTokenService;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

@RestController
@RequiredArgsConstructor
public class AuthenticationController {

    private final AuthenticationService authService;
    private final RefreshTokenService refreshService;

    @PostMapping("/login")
    public ResponseEntity<AuthenticationResponse> login(@RequestBody AuthenticationRequest req) {
        return ResponseEntity.ok(authService.login(req));
    }

    @PostMapping("/refresh-token")
    public ResponseEntity<AuthenticationResponse> refresh(@RequestBody RefreshTokenRequest req) {
        return ResponseEntity.ok(refreshService.refresh(req.getRefreshToken()));
    }
}
