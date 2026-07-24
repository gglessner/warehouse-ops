package com.warehouseops.security;

/** The authenticated principal for the current request, resolved from the bearer token. */
public class CurrentUser {
    public final long id;
    public final String username;
    public final String role;

    public CurrentUser(long id, String username, String role) {
        this.id = id;
        this.username = username;
        this.role = role;
    }

    public boolean isAdmin() {
        return "ADMIN".equalsIgnoreCase(role);
    }

    /** Request attribute key under which the filter stores the principal. */
    public static final String ATTR = "warehouseops.currentUser";
}
