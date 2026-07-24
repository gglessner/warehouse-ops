package com.warehouseops.web;

import com.warehouseops.model.User;
import com.warehouseops.repo.UserDao;
import com.warehouseops.security.CurrentUser;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.LinkedHashMap;
import java.util.Map;

@RestController
@RequestMapping("/api/account")
public class AccountController {

    private final UserDao users;

    public AccountController(UserDao users) {
        this.users = users;
    }

    @GetMapping
    public ResponseEntity<?> me(HttpServletRequest req) {
        CurrentUser me = (CurrentUser) req.getAttribute(CurrentUser.ATTR);
        if (me == null) return ResponseEntity.status(401).body(Map.of("error", "authentication required"));
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("id", me.id);
        out.put("username", me.username);
        out.put("role", me.role);
        return ResponseEntity.ok(out);
    }

    /**
     * PATCH /api/account  — update your own profile.
     *
     * VULN #2 — MASS ASSIGNMENT / PRIVILEGE ESCALATION.
     * The endpoint is meant to let a user change their email. Instead it copies EVERY field in the
     * JSON body onto the user record, with no allow-list. A user can therefore send
     * {"email":"x@y.z","role":"ADMIN"} and promote themselves — the `role` write reaches UserDao.
     * On the next request JwtAuthFilter re-reads the role from the DB, so the escalation sticks and
     * unlocks the admin-only endpoints.
     *
     * The fix: bind ONLY the intended field(s) — e.g. read `email` explicitly and ignore the rest.
     */
    @PatchMapping
    public ResponseEntity<?> update(@RequestBody Map<String, Object> body, HttpServletRequest req) {
        CurrentUser me = (CurrentUser) req.getAttribute(CurrentUser.ATTR);
        if (me == null) return ResponseEntity.status(401).body(Map.of("error", "authentication required"));

        User u = users.findById(me.id);
        // No field allow-list: whatever the client sends is applied.
        if (body.containsKey("email")) u.email = String.valueOf(body.get("email"));
        if (body.containsKey("role"))  u.role  = String.valueOf(body.get("role"));   // <-- the bug
        users.update(u);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("id", u.id);
        out.put("email", u.email);
        out.put("role", u.role);
        return ResponseEntity.ok(out);
    }
}
