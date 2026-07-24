package com.warehouseops.security;

import com.warehouseops.model.User;
import com.warehouseops.repo.UserDao;
import io.jsonwebtoken.Claims;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

/**
 * Resolves the bearer token on every request and, if valid, attaches a {@link CurrentUser} to the
 * request. It does NOT enforce access — controllers read the principal and (are supposed to) decide
 * authorization themselves. That split is where the planted authorization bugs live.
 *
 * The principal's role is re-read from the DATABASE (not trusted from the token), so a privilege
 * change persisted via the mass-assignment bug takes effect on the next request.
 */
@Component
@Order(1)
public class JwtAuthFilter extends OncePerRequestFilter {

    private final JwtService jwt;
    private final UserDao users;

    public JwtAuthFilter(JwtService jwt, UserDao users) {
        this.jwt = jwt;
        this.users = users;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain)
            throws ServletException, IOException {
        String auth = req.getHeader("Authorization");
        if (auth != null && auth.startsWith("Bearer ")) {
            Claims c = jwt.verify(auth.substring(7));
            if (c != null) {
                User u = users.findById(Long.parseLong(c.getSubject()));
                if (u != null) {
                    req.setAttribute(CurrentUser.ATTR, new CurrentUser(u.id, u.username, u.role));
                }
            }
        }
        chain.doFilter(req, res);
    }
}
