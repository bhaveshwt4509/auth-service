package com.bhavesh.identity.demo.web;

import com.bhavesh.identity.demo.service.AuthService;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import org.springframework.http.ResponseCookie;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import jakarta.servlet.http.HttpServletResponse;
import java.util.Map;

@RestController
@RequestMapping("/api/auth")
public class AuthController {
    private final AuthService authService;

    public AuthController(AuthService authService) {
        this.authService = authService;
    }

    public static record RegisterRequest(@NotBlank String username, @Email String email, @NotBlank String password,@NotBlank String role) {}
    public static record LoginRequest(@NotBlank String username, @NotBlank String password) {}
    public static record RefreshRequest(@NotBlank String refreshToken) {}

    @PostMapping("/register")
    public ResponseEntity<Map<String, String>> register(@RequestBody RegisterRequest req) {
        return ResponseEntity.ok(authService.register(req.username(), req.email(), req.password(),req.role()));
    }

    @PostMapping("/login")
    public ResponseEntity<Map<String, String>> login(@RequestBody LoginRequest req, HttpServletResponse resp) {
        Map<String, String> tokens = authService.login(req.username(), req.password());
        String accessToken = tokens.get("accessToken");
        String refreshToken = tokens.get("refreshToken");
        resp.addHeader("Set-Cookie", authService.buildRefreshCookie(refreshToken));
        return ResponseEntity.ok(Map.of("accessToken", accessToken));
    }

    @PostMapping("/refresh")
    public ResponseEntity<Map<String, String>> refresh(@CookieValue(name = "refreshToken", required = false) String cookieRt,
                                                       @RequestBody(required = false) RefreshRequest req,
                                                       HttpServletResponse resp) {
        String rt = cookieRt != null ? cookieRt : (req != null ? req.refreshToken() : null);
        Map<String, String> tokens = authService.refresh(rt);
        String accessToken = tokens.get("accessToken");
        String newRefresh = tokens.get("refreshToken");
        resp.addHeader("Set-Cookie", authService.buildRefreshCookie(newRefresh));
        return ResponseEntity.ok(Map.of("accessToken", accessToken));
    }

    @PostMapping("/revoke")
    public ResponseEntity<Void> revoke(@CookieValue(name = "refreshToken", required = false) String cookieRt,
                                       @RequestBody(required = false) RefreshRequest req,
                                       HttpServletResponse resp) {
        String rt = cookieRt != null ? cookieRt : (req != null ? req.refreshToken() : null);
        if (rt != null) authService.revoke(rt);
        resp.addHeader("Set-Cookie", authService.clearRefreshCookie());
        return ResponseEntity.noContent().build();
    }
}
