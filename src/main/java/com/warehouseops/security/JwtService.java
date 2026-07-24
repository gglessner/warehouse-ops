package com.warehouseops.security;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import org.springframework.stereotype.Service;

import javax.crypto.SecretKey;
import java.util.Date;

/**
 * Issues and verifies HMAC-signed JWTs.
 *
 * The signing key is generated with a CSPRNG at startup and never leaves the process — so token
 * forgery via a hardcoded/weak secret is deliberately NOT an issue here (that flaw belongs to the
 * other sample app). Auth weaknesses in WarehouseOps are authorization ones (BOLA, mass
 * assignment), not signature ones.
 */
@Service
public class JwtService {

    private final SecretKey key = Jwts.SIG.HS256.key().build();
    private static final long TTL_MS = 3_600_000L; // 1h

    public String issue(long userId, String username, String role) {
        Date now = new Date();
        return Jwts.builder()
                .subject(String.valueOf(userId))
                .claim("username", username)
                .claim("role", role)
                .issuedAt(now)
                .expiration(new Date(now.getTime() + TTL_MS))
                .signWith(key)
                .compact();
    }

    /** Returns the token claims, or null if the token is missing/invalid/expired. */
    public Claims verify(String token) {
        try {
            return Jwts.parser().verifyWith(key).build().parseSignedClaims(token).getPayload();
        } catch (Exception e) {
            return null;
        }
    }
}
