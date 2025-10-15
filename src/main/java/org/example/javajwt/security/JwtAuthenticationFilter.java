package org.example.javajwt.security;

import io.jsonwebtoken.JwtException;
import lombok.RequiredArgsConstructor;
import org.example.javajwt.services.TokenBlacklistService;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;

@Component
@RequiredArgsConstructor
public class JwtAuthenticationFilter extends OncePerRequestFilter {

    // הקבועים במקום JwtProperties בפילטר (פשוט ונקי)
    private static final String AUTH_HEADER  = "Authorization";
    private static final String TOKEN_PREFIX = "Bearer ";

    // שים לב: JwtUtil נמצא באותה חבילה (org.example.javajwt.security) — לא צריך import
    private final JwtUtil jwt;

    private final UserDetailsService uds;
    private final TokenBlacklistService blacklist;

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        String p = request.getRequestURI();
        // נסקור גם נתיבים עם prefix וגם סלאש בסוף
        return p.endsWith("/login") || p.endsWith("/login/")
                || p.endsWith("/refresh-token") || p.endsWith("/refresh-token/");
    }



    @Override
    protected void doFilterInternal(HttpServletRequest req,
                                    HttpServletResponse res,
                                    FilterChain chain) throws ServletException, IOException {

        String header = req.getHeader(AUTH_HEADER);

        if (header != null && header.startsWith(TOKEN_PREFIX)) {
            String token = header.substring(TOKEN_PREFIX.length());

            try {
                // ודא שזה access token
                if (!"access".equals(jwt.getType(token))) {
                    throw new JwtException("Not an access token");
                }

                // בדיקת Blacklist לפי JTI
                String jti = jwt.getJti(token);
                if (jti != null && blacklist.isBlacklisted(jti)) {
                    throw new JwtException("Access token is blacklisted");
                }

                // אימות משתמש
                String username = jwt.getSubject(token);
                if (username != null && SecurityContextHolder.getContext().getAuthentication() == null) {
                    UserDetails ud = uds.loadUserByUsername(username);
                    var auth = new UsernamePasswordAuthenticationToken(ud, null, ud.getAuthorities());
                    auth.setDetails(new WebAuthenticationDetailsSource().buildDetails(req));
                    SecurityContextHolder.getContext().setAuthentication(auth);
                }
            } catch (JwtException ex) {
                // אפשר לוג עדין; לא חוסמים כאן — ה-controller יחזיר 401/403 בהתאם
                // log.debug("JWT rejected: {}", ex.getMessage());
            }
        }

        chain.doFilter(req, res);
    }
}
