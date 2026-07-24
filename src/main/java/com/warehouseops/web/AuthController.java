package com.warehouseops.web;

import com.warehouseops.config.DbSeeder;
import com.warehouseops.model.User;
import com.warehouseops.repo.UserDao;
import com.warehouseops.security.JwtService;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

@RestController
@RequestMapping("/api/auth")
public class AuthController {

    private final UserDao users;
    private final JwtService jwt;

    public AuthController(UserDao users, JwtService jwt) {
        this.users = users;
        this.jwt = jwt;
    }

    /** POST /api/auth/login  {"username":"alice","password":"alice-pass"} -> {"token":"..."} */
    @PostMapping("/login")
    public ResponseEntity<?> login(@RequestBody Map<String, String> body) {
        String username = body.getOrDefault("username", "");
        String password = body.getOrDefault("password", "");
        User u = users.findByUsername(username);
        if (u == null || !u.passwordHash.equals(DbSeeder.sha256(password))) {
            return ResponseEntity.status(401).body(Map.of("error", "invalid credentials"));
        }
        return ResponseEntity.ok(Map.of(
                "token", jwt.issue(u.id, u.username, u.role),
                "role", u.role));
    }
}
