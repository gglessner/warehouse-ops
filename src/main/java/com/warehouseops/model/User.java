package com.warehouseops.model;

/** An application user. `role` is "USER" or "ADMIN". */
public class User {
    public long id;
    public String username;
    public String passwordHash;   // SHA-256 hex (demo only; a real app would use bcrypt/argon2)
    public String email;
    public String role;

    public User() {}

    public User(long id, String username, String passwordHash, String email, String role) {
        this.id = id;
        this.username = username;
        this.passwordHash = passwordHash;
        this.email = email;
        this.role = role;
    }
}
