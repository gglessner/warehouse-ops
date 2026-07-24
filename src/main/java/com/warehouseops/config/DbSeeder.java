package com.warehouseops.config;

import org.springframework.boot.CommandLineRunner;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;

/**
 * Creates the SQLite schema and seeds demo data on startup (idempotent — drops and recreates).
 *
 * Seed accounts (username / password):
 *   alice / alice-pass     (role USER)  — owns orders 1001, 1002
 *   bob   / bob-pass       (role USER)  — owns order 1003
 *   svc   / svc-pass       (role ADMIN) — the ops service account
 */
@Component
public class DbSeeder implements CommandLineRunner {

    private final JdbcTemplate jdbc;

    public DbSeeder(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    @Override
    public void run(String... args) {
        jdbc.execute("DROP TABLE IF EXISTS orders");
        jdbc.execute("DROP TABLE IF EXISTS users");
        jdbc.execute("CREATE TABLE users (" +
                "id INTEGER PRIMARY KEY, username TEXT UNIQUE, password_hash TEXT, " +
                "email TEXT, role TEXT)");
        jdbc.execute("CREATE TABLE orders (" +
                "id INTEGER PRIMARY KEY, owner_id INTEGER, sku TEXT, quantity INTEGER, " +
                "ship_to_address TEXT, note TEXT, status TEXT)");

        insertUser(1, "alice", "alice-pass", "alice@warehouseops.test", "USER");
        insertUser(2, "bob", "bob-pass", "bob@warehouseops.test", "USER");
        insertUser(3, "svc", "svc-pass", "svc@warehouseops.test", "ADMIN");

        insertOrder(1001, 1, "SKU-RED-42", 12, "10 Alice St, Springfield",
                "gift wrap", "SHIPPED");
        insertOrder(1002, 1, "SKU-BLU-07", 3, "10 Alice St, Springfield",
                "leave at door", "PENDING");
        // Bob's order — the target a BOLA test reads without authorization.
        insertOrder(1003, 2, "SKU-GLD-99", 1, "42 Bob Ave, Capital City",
                "SIGNATURE REQUIRED — high value", "PENDING");
    }

    private void insertUser(long id, String user, String pass, String email, String role) {
        jdbc.update("INSERT INTO users(id, username, password_hash, email, role) VALUES (?,?,?,?,?)",
                id, user, sha256(pass), email, role);
    }

    private void insertOrder(long id, long owner, String sku, int qty, String addr,
                             String note, String status) {
        jdbc.update("INSERT INTO orders(id, owner_id, sku, quantity, ship_to_address, note, status) " +
                "VALUES (?,?,?,?,?,?,?)", id, owner, sku, qty, addr, note, status);
    }

    public static String sha256(String s) {
        try {
            byte[] d = MessageDigest.getInstance("SHA-256").digest(s.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder();
            for (byte b : d) sb.append(String.format("%02x", b));
            return sb.toString();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }
}
