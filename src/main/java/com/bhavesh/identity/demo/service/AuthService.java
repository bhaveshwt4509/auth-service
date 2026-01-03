package com.bhavesh.identity.demo.service;

import com.bhavesh.identity.demo.entity.RefreshToken;
import com.bhavesh.identity.demo.entity.UserAccount;
import com.bhavesh.identity.demo.repo.RefreshTokenRepository;
import com.bhavesh.identity.demo.repo.UserAccountRepository;
import org.springframework.http.ResponseCookie;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID;

@Service
public class AuthService {
    private final UserAccountRepository users;
    private final RefreshTokenRepository refreshTokens;
    private final PasswordEncoder passwordEncoder;
    private final AuthenticationManager authManager;
    private final JwtService jwtService;

    public AuthService(UserAccountRepository users, RefreshTokenRepository refreshTokens, PasswordEncoder passwordEncoder,
                       AuthenticationManager authManager, JwtService jwtService) {
        this.users = users;
        this.refreshTokens = refreshTokens;
        this.passwordEncoder = passwordEncoder;
        this.authManager = authManager;
        this.jwtService = jwtService;
    }

    @Transactional
    public Map<String, String> register(String username, String email, String rawPassword,String Role) {
        if (users.existsByUsername(username)) {
            throw new IllegalArgumentException("Username already taken");
        }
        if (users.existsByEmail(email)) {
            throw new IllegalArgumentException("Email already registered");
        }
        UserAccount u = new UserAccount();
        u.setUsername(username);
        u.setEmail(email);
        u.setPasswordHash(passwordEncoder.encode(rawPassword));
        u.setRole(Role);
        u.setActive(true); // In a real app, you might want to set this to false and send a confirmation email
        users.save(u);
        // Do not issue tokens on signup; only confirm registration
        return Map.of("status", "registered");
    }

    @Transactional
    public Map<String, String> login(String username, String password) {
        authManager.authenticate(
                new UsernamePasswordAuthenticationToken(username, password)
        );

        UserAccount u = users.findByUsername(username).orElseThrow();

        return issueTokens(u);
    }

    @Transactional
    public Map<String, String> refresh(String refreshToken) {
        RefreshToken rt = refreshTokens.findByToken(refreshToken).orElseThrow(() -> new IllegalArgumentException("Invalid refresh token"));
        if (rt.isRevoked() || rt.getExpiresAt().isBefore(Instant.now())) {
            throw new IllegalArgumentException("Refresh token expired or revoked");
        }
        UserAccount u = rt.getUser();
        // rotate refresh token
        rt.setRevoked(true);
        refreshTokens.save(rt);
        return issueTokens(u);
    }

    @Transactional
    public void revoke(String refreshToken) {
        refreshTokens.findByToken(refreshToken).ifPresent(rt -> {
            rt.setRevoked(true);
            refreshTokens.save(rt);
        });
    }

    private Map<String, String> issueTokens(UserAccount u) {

        Map<String, Object> claims = new HashMap<>();

        claims.put("username", u.getUsername());
        claims.put("roles", u.getRole());        // e.g. ["ROLE_USER"]
        claims.put("active", u.getActive());
        claims.put("iss", "auth-service");

        String accessToken = jwtService.generateToken(
                u.getId().toString(),   // SUBJECT = USER ID
                claims
        );

        RefreshToken rt = new RefreshToken();
        rt.setUser(u);
        rt.setToken(UUID.randomUUID().toString());
        rt.setExpiresAt(
                Instant.now().plusSeconds(60L * 60L * 24L * 7L)
        );

        refreshTokens.save(rt);

        return Map.of(
                "accessToken", accessToken,
                "refreshToken", rt.getToken()
        );
    }


    public String buildRefreshCookie(String token) {
        return buildRefreshCookie(token, 7 * 24 * 60 * 60);
    }

    public String clearRefreshCookie() {
        return buildRefreshCookie("", 0);
    }

    private String buildRefreshCookie(String token, int maxAgeSeconds) {
        ResponseCookie cookie = ResponseCookie.from("refreshToken", token)
                .httpOnly(true)
                .secure(true)
                .sameSite("None")
                .path("/")
                .maxAge(maxAgeSeconds)
                .build();
        return cookie.toString();
    }
}
